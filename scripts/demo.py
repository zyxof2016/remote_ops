"""Loopback monitoring test. Uses an isolated database, broker, HTTP probe and webhook."""
import argparse
import contextlib
import datetime as dt
import http.server
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "debug"
SERVER = BIN / "ops-server"
UTC = dt.timezone.utc


def prepare_tools(*, proxy=False, arm=False, inspect=False):
    if os.geteuid() == 0 or not __debug__:
        raise SystemExit("Run as a regular user with Python assertions enabled")
    # Prefer installed tools. Offline developer builds may cache extracted packages here.
    cache = BIN.parent / "demo-tools"
    locations = [
        ("initdb", Path("/usr/lib/postgresql/16/bin"), None),
        ("initdb", cache / "deps/pgserver/pginstall/bin", cache / "deps/pgserver.libs"),
        ("mosquitto", cache / "broker/usr/sbin", cache / "broker/usr/lib/x86_64-linux-gnu"),
    ]
    required = ["initdb", "pg_ctl", "psql", "mosquitto", "openssl"]
    if proxy:
        locations.append(("haproxy", cache / "ha/usr/sbin", cache / "ha/usr/lib/x86_64-linux-gnu"))
        required.append("haproxy")
    if arm:
        locations.append(("qemu-aarch64", cache / "qemu/usr/bin", None))
        required.append("qemu-aarch64")
    for name, directory, libraries in locations:
        if not shutil.which(name) and (directory / name).is_file():
            for key, folder in (("PATH", directory), ("LD_LIBRARY_PATH", libraries)):
                if folder and folder.is_dir():
                    os.environ[key] = os.pathsep.join(filter(None, (str(folder), os.getenv(key))))
    if inspect:
        return required
    for tool in required:
        if not shutil.which(tool):
            raise SystemExit("Missing executable in PATH: " + tool)
    for tool in (("ops-server",) if os.getenv("OPS_TEST_WORKFLOW") else ("ops-server", "ops-simulator", "ops-agent")):
        if not (BIN / tool).is_file():
            raise SystemExit("Build first with cargo build --workspace --locked")


def temp_parent():
    if "OPS_TMPDIR" in os.environ:
        return os.environ["OPS_TMPDIR"]
    # Keep throwaway data off slow virtual disks if there is plenty of tmpfs space.
    if os.access("/dev/shm", os.W_OK | os.X_OK) and shutil.disk_usage("/dev/shm").free >= 256 * 1024**2:
        return "/dev/shm"
    return None


def run(*args, env=None, **kwargs):
    return subprocess.run(args, env=env, text=True, check=True, **kwargs)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(fn, seconds=12):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            result = fn()
            if result:
                return result
        except (urllib.error.URLError, ConnectionError):
            pass
        time.sleep(0.25)
    raise TimeoutError(f"no result after {seconds}s from {fn}")


def identity(root, name, broker=False):
    crt, key = root / (name + ".crt"), root / (name + ".key")
    csr = root / (name + ".csr")
    ext = root / (name + ".ext")
    ext.write_text("basicConstraints=CA:FALSE\n" + (
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if broker else
        "extendedKeyUsage=clientAuth\n"))
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=" + name, stderr=subprocess.DEVNULL)
    run("openssl", "x509", "-req", "-in", csr, "-CA", root / "ca.crt", "-CAkey", root / "ca.key",
        "-CAcreateserial", "-days", "1", "-out", crt, "-extfile", ext, stderr=subprocess.DEVNULL)
    return {"MQTT_CERT": str(crt), "MQTT_KEY": str(key)}


def broker_files(root, mqtt_port):
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "2", "-keyout", root / "ca.key", "-out", root / "ca.crt",
        "-subj", "/CN=ops-local-test-ca", "-addext", "basicConstraints=critical,CA:TRUE",
        stderr=subprocess.DEVNULL)
    identity(root, "broker", True)
    (root / "acl").write_text("""user ops_server
topic read v1/devices/+/+/presence
topic read v1/devices/+/+/metrics
topic read v1/devices/+/+/events
topic write v1/devices/+/+/receipts
pattern write v1/devices/%u/1/presence
pattern write v1/devices/%u/1/metrics
pattern write v1/devices/%u/1/events
pattern read v1/devices/%u/1/receipts
""")
    (root / "mosquitto.conf").write_text(f"""listener {mqtt_port} 127.0.0.1
allow_anonymous false
require_certificate true
use_identity_as_username true
use_username_as_clientid true
retain_available false
max_packet_size 69632
cafile {root}/ca.crt
certfile {root}/broker.crt
keyfile {root}/broker.key
acl_file {root}/acl
""")


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def contract_checker():
    try:
        import yaml
        from jsonschema import Draft202012Validator
    except ImportError:
        raise SystemExit("--check-contracts requires PyYAML and jsonschema") from None

    spec = yaml.safe_load((ROOT / "docs/contracts/openapi.yaml").read_text())
    schemas = Draft202012Validator(spec, format_checker=Draft202012Validator.FORMAT_CHECKER)
    checked = set()

    def validate(req, result, path, data):
        parts = path.split("?")[0].split("/")
        if len(parts)==6 and parts[1]=="rollouts":
            parts[2], parts[4] = "{id}", "{device_id}"
        elif len(parts)>=4 and parts[1]=="workflow":
            parts[3]="{device_id}" if parts[2]=="probes" else "{id}"
            if parts[2]=="inbox":
                parts[4]="{event_version}"
        elif len(parts) == 5 and parts[1] == "agent-versions":
            parts[2:4] = ["{target}", "{version}"]
        elif len(parts) == 5 and parts[1] == "agent-uploads":
            parts[2], parts[4] = "{id}", "{part}"
        elif len(parts) >= 3 and parts[1] not in ("auth", "enrollment", "organizations"):
            parts[2] = {"devices": "{device_id}", "agent-downloads": "{target}"}.get(parts[1], "{id}")
        route, method = "/".join(parts), req.get_method().lower()
        operation = spec["paths"][route][method]
        responses = operation["responses"]
        response = responses.get(str(result.status))
        if response is None:
            assert result.status >= 400, (route, result.status)
            response = responses["default"]
        if "$ref" in response:
            response = spec["components"]["responses"][response["$ref"].split("/")[-1]]
        if result.status == 204:
            assert not data
        elif result.status == 303:
            assert result.headers["Location"] and result.headers["Set-Cookie"]
        else:
            schema = response["content"][result.headers.get_content_type()]["schema"]
            if schema.get("format") == "binary":
                assert isinstance(data, bytes) and data
            else:
                schemas.evolve(schema=schema).validate(data)
        if result.status >= 400:
            assert data["status"] == result.status and data["trace_id"] == result.headers["X-Trace-Id"]
        checked.add((route, method, result.status))

    return validate, checked


def local_service(stack):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.server.probes.append(time.monotonic())
            self.send_response(200 if self.path == "/health" and self.server.healthy else 503)
            self.end_headers()

        def do_POST(self):
            assert self.path == "/hook"
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert self.headers["Idempotency-Key"] == body["delivery_id"]
            self.server.received.append(body)
            self.send_response(503 if len(self.server.received) == 1 and not getattr(self.server, "accept_first", False) else 202)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.healthy = True
    server.received = []
    server.probes = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server


def demo(root, stack, keep, contracts, quick, systemd, management_only, stage4, stage5, stage6, platforms, preview=False):
    def start(*args, env=None):
        p = subprocess.Popen(args, env=env)
        stack.callback(stop, p)
        return p

    pg = root / "pg"
    run("initdb", "-D", pg, "--no-locale", "-E", "UTF8", "-U", "ops", "-A", "trust",
        "--no-sync", stdout=subprocess.DEVNULL)
    with (pg / "postgresql.conf").open("a") as conf:
        conf.write(f"\nlisten_addresses=''\nunix_socket_directories='{root}'\nunix_socket_permissions=0700\n")
    run("pg_ctl", "-D", pg, "-l", root / "postgres.log", "-t", "180", "-w", "start")
    if stage6:
        from stage6 import stop_database
        stack.callback(stop_database, pg)
        (root / "writer").symlink_to(root, target_is_directory=True)
    else:
        stack.callback(run, "pg_ctl", "-D", pg, "-m", "fast", "-t", "180", "-w", "stop")
    db = f"postgresql://ops@localhost/postgres?host={root}" + ("/writer" if stage6 else "")
    env = dict(os.environ, DATABASE_URL=db, OPS_ORG_ID="org_01", OPS_USER_ID="admin",
               OPS_GROUP_ID="north", OPS_ROLE="device_admin")
    if stage4 and os.getenv("OPS_TEST_REMEDIATION"):
        from distribute import version
        env["OPS_AGENT_VERSION"] = version()
    if stage4 and os.getenv("OPS_TEST_WORKFLOW") and os.getenv("OPS_TEST_AUTO"):
        manifest = Path(os.environ["OPS_TEST_WORKFLOW"]) / "rollback/agent.manifest"
        if manifest.exists():
            env["OPS_AGENT_VERSION"] = manifest.read_text().splitlines()[2]
    run(SERVER, "migrate", env=env)
    run(SERVER, "migrate", env=env)
    run(SERVER, "partitions", env=env)
    run(SERVER, "bootstrap", env=env)
    run(SERVER, "bootstrap", env=dict(env, OPS_ORG_ID="org_02", OPS_ROLE="viewer"))
    run(SERVER, "bootstrap", env=dict(env, OPS_USER_ID="observer", OPS_ROLE="viewer"))
    for user, role in [("admin","monitoring_admin"),("admin","security_admin"),("admin","approver"),("review","approver")]:
        run(SERVER, "bootstrap", env=dict(env, OPS_USER_ID=user, OPS_ROLE=role))
    if stage4 or stage5 or stage6 or platforms or preview:
        for user, role in [("admin", "release_manager"), ("admin", "auditor"), ("backup", "operator"), ("lead", "operator")]:
            run(SERVER, "bootstrap", env=dict(env, OPS_USER_ID=user, OPS_ROLE=role))
        run(SERVER, "route", env=dict(env, OPS_USER_ID="observer"))
    if preview and os.getenv("OPS_TEST_MFA") in ("guide","patrol","messages"):
        # Include both roles to exercise the competing maintenance entry point.
        run(SERVER, "bootstrap", env=dict(env, OPS_USER_ID="admin", OPS_ROLE="operator"))
    passwords = {user:secrets.token_urlsafe(20) for user in ["admin","review","duty","observer"]}
    if os.getenv("OPS_TEST_MFA") and not preview:
        run(SERVER, "bootstrap", env=dict(env, OPS_USER_ID="mfa_qa", OPS_ROLE="viewer"))
        passwords["mfa_qa"] = secrets.token_urlsafe(20)
    for user, password in passwords.items():
        run(SERVER, "passwd", input=password, env=dict(env, OPS_USER_ID=user))
    if preview and os.getenv("OPS_TEST_MFA") == "organizations":
        # Disposable lab: a separate admin with the same name, different credentials.
        run(SERVER, "passwd", input=secrets.token_urlsafe(20), env=dict(env, OPS_ORG_ID="org_02"))
        run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", root, "-U", "ops", "-d", "postgres",
            "-c", """INSERT INTO ops.console_platform_admins(account_id,valid_until)
            SELECT account_id,now()+interval '1 hour' FROM ops.console_accounts
            WHERE home_org='org_01' AND user_id='admin';""")
    if preview and os.getenv("OPS_TEST_MFA") == "signin":
        # Same username, two matching memberships, one unrelated account and one without grants.
        for org in ("org_02", "other", "no_grants"):
            local = dict(env, OPS_ORG_ID=org, OPS_ROLE="viewer")
            if org != "org_02":
                run(SERVER, "bootstrap", env=local)
            run(SERVER, "passwd", input=secrets.token_urlsafe(20) if org == "other" else passwords["admin"], env=local)
        run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", root, "-U", "ops", "-d", "postgres",
            "-c", """UPDATE ops.organizations SET name=CASE org_id WHEN 'org_01' THEN '北区运维中心' ELSE '设备研发中心' END;
                     UPDATE ops.role_bindings SET revoked_at=clock_timestamp() WHERE org_id='no_grants';""")
    # A clock adjustment during VM startup can temporarily put valid_from in the future.
    roles_created_at = float(run("psql","-X","-h",root,"-U","ops","-d","postgres","-qAtc",
        "SELECT extract(epoch FROM max(valid_from)) FROM ops.role_bindings",capture_output=True).stdout)
    service = local_service(stack)
    endpoint = "http://127.0.0.1:" + str(service.server_port)
    mqtt_port, http_port = port(), port()
    while mqtt_port == http_port:
        http_port = port()
    address = "127.0.0.1:" + str(http_port)
    broker_files(root, mqtt_port)
    broker = start("mosquitto", "-c", root / "mosquitto.conf")
    mqtt = dict(os.environ, MQTT_HOST="127.0.0.1", MQTT_PORT=str(mqtt_port), MQTT_CA=str(root / "ca.crt"),
                OPS_PROBES="{}", OPS_PROBE_INTERVAL_SECS="5", OPS_IDENTITY_EPOCH="1")
    sessions = [{"org_id": org, "user_id": user, "token": secrets.token_hex(32), "csrf": secrets.token_hex(32)}
                for org, user in [("org_01", "admin"), ("org_02", "admin"), ("org_01", "observer")]]
    serve_env = {**env, **mqtt, **identity(root, "ops_server"), "OPS_LISTEN": address, "OPS_SESSIONS": json.dumps(sessions)}
    serve_env["OPS_CONSOLE_ORIGIN"] = "http://" + address
    if preview and os.getenv("OPS_TEST_MFA") == "messages":
        from test_messages import fixture
        sinks = fixture(root, stack, serve_env)
    serve_env["OPS_WEBHOOKS"] = json.dumps([{"org_id": "org_01", "group_id": "north", "version": 1, "url": endpoint + "/hook"}])
    if stage4 or stage5 or stage6 or platforms or preview:
        serve_env["OPS_METRICS_TOKEN"] = secrets.token_hex(32)
        serve_env.update(OPS_OBSERVATION_SECS="30", OPS_ESCALATION_UNIT_SECS="1")
        routes = json.loads(serve_env["OPS_WEBHOOKS"])
        routes += [dict(routes[0], recipient=user) for user in ("duty", "backup", "lead")]
        serve_env["OPS_WEBHOOKS"] = json.dumps(routes)
        service.accept_first = True
    if stage4 and (os.getenv("OPS_TEST_WORKFLOW") or os.getenv("OPS_TEST_REMEDIATION")):
        run(SERVER,"bootstrap",env=dict(env,OPS_ROLE="operator"))
        serve_env["OPS_RELEASE_PUBLIC_KEY"] = str(ROOT / "deploy/trust/installer.der")
    if os.getenv("OPS_TEST_MFA"):
        import base64
        # Isolated fixture. No production key or account is used.
        key_file = root / "totp.key"
        key_file.write_bytes(base64.b64encode(secrets.token_bytes(32)))
        key_file.chmod(0o600)
        serve_env["OPS_TOTP_KEY_FILE"] = str(key_file)
        run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", root, "-U", "ops", "-d", "postgres",
            "-f", ROOT / "deploy/console-mfa.sql")
    server = start(SERVER, "serve", env=serve_env)
    url = "http://" + address

    def api(path, body=None, status=200, who=0, key=None, version=None, csrf=True, viewer=False, etag=None, method=None, origin=None):
        headers = {}
        if who is not None:
            if viewer:
                headers["Authorization"] = "Bearer " + sessions[who]["token"]
            else:
                headers["Cookie"] = "ops_session=" + sessions[who]["token"]
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = key or secrets.token_hex(16)
            if csrf and who is not None:
                headers["X-CSRF-Token"] = sessions[who]["csrf"]
        if etag is not None:
            headers["If-Match"] = f'"{etag}"'
        if origin:
            headers["Origin"] = origin
        if version is not None:
            headers["If-Device-Version"] = str(version)
        req = urllib.request.Request(url + "/api/v1" + path, headers=headers, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            result = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            result = exc
        with result:
            data = result.read()
            assert result.status == status, (path, result.status, "redacted" if path.startswith("/auth/") else data)
            assert result.headers.get("X-Trace-Id"), path
            value = json.loads(data)
            if path == "/auth/login" and status == 200:
                cookie = result.headers["Set-Cookie"]
                assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
                sessions.append({"token": cookie.split(";")[0].split("=")[1], "csrf": value["csrf"]})
            if contracts:
                contracts[0](req, result, path, value)
            return value

    def ready():
        if server.poll() is not None:
            raise RuntimeError("ops-server stopped")
        with urllib.request.urlopen(url + "/readyz", timeout=2) as result:
            return result.status == 200

    wait_for(ready, 25)
    wait_for(lambda: time.time() >= roles_created_at, 15)
    register = {"asset_code": "pump-01", "name": "北区泵站网关", "group_id": "north", "owner_id": "admin",
                    "target": "linux_arm64" if os.uname().machine == "aarch64" else "linux_x86_64"}
    api("/devices", who=None, status=401)
    api("/devices", register, status=403, csrf=False)
    api("/devices", register, status=403, who=1)
    api("/devices", register, status=403, who=2, viewer=True)
    api("/devices", status=403, viewer=True)
    assert api("/me", who=2, viewer=True)["roles"] == ["viewer"]
    assert api("/device-groups")["items"][0]["group_id"] == "north"
    pending = api("/devices", register, status=201, key="first-registration")
    assert pending["state"] == "pending"
    assert api("/devices", register, key="first-registration") == pending
    api("/devices", {**register, "name": "Different"}, status=409, key="first-registration")
    dev = pending["device_id"]
    path = "/devices/" + dev
    api(path, who=1, status=404)
    assert api("/devices", who=1)["items"] == []
    enroll = {"action": "enroll", "reason": "Installer verified local device"}
    api(path + "/transitions", enroll, version=1, status=409)
    creds = identity(root, dev)
    serial = run("openssl", "x509", "-in", creds["MQTT_CERT"], "-serial", "-noout",
                 capture_output=True).stdout.strip().split("=")[1]
    device = {"OPS_DEVICE_ID": dev, "OPS_DEPLOYMENT_ID": "deploy_42", "OPS_STATE_DIR": str(root / "state")}
    expiry = dt.datetime.now(UTC) + dt.timedelta(hours=23)
    run(SERVER, "provision", env={**env, **device, "OPS_CERT_SERIAL": serial,
        "OPS_CERT_EXPIRES": expiry.isoformat(), "OPS_TARGET": register["target"]})
    api(path + "/transitions", enroll, version=2, status=412)
    change = api(path + "/transitions", enroll, version=1, status=202, key="first-enroll")
    assert api("/device-changes/" + change["change_id"]) == change
    assert api(path + "/transitions", enroll, version=1, key="first-enroll") == change
    assert api(path)["state"] == "enabled"
    assert api(path, who=2, viewer=True)["state"] == "enabled"
    print("PASS migrations, access checks, org isolation, registration and enrollment", flush=True)
    device_env = {**mqtt, **creds, **device}
    # Management checks run in a second group so the monitoring fixture stays untouched.
    from management import Management
    manager = Management(api, passwords, sessions, run, env, SERVER, root, url, wait_for)
    def show_console(agent):
        accounts = root / "accounts"
        accounts.write_text("".join(f"{user} {password}\n" for user,password in passwords.items()))
        print("管理控制台", url + "/console", "组织 org_01 临时账号请运行 cat", accounts, flush=True)
        token_file = root / "viewer-token"
        token_file.write_text(sessions[2]["token"] + "\n")
        print("运行地址", url, "读取只读令牌请运行 cat", token_file, "按 Ctrl+C 退出", flush=True)
        while server.poll() is None and agent.poll() is None:
            time.sleep(1)

    if preview:
        # Constrain the disposable recording stub to the freshly registered device.
        if os.getenv("OPS_TEST_WORKBENCH_KEY"):
            stop(server)
            run(SERVER, "bootstrap", env=dict(env, OPS_USER_ID="observer", OPS_ROLE="auditor"))
            connector = {"org_id": "org_01", "device_id": dev, "origin": "https://gateway.invalid",
                         "token": os.environ["OPS_TEST_WORKBENCH_KEY"]}
            if os.getenv("OPS_TEST_TERMINAL_ROOT"):
                import hashlib
                connector["sandbox"] = {
                    "root": str((ROOT / "target/gw").resolve()), "actor": "duty",
                    "key_sha256": hashlib.sha256(connector["token"].encode()).hexdigest(),
                }
            if os.getenv("OPS_TEST_TELEPORT"):
                import hashlib
                secret = hashlib.sha256(("audit/" + connector["token"]).encode()).hexdigest()
                serve_env["OPS_TELEPORT_AUDIT"] = json.dumps({
                    "org_id":"org_01", "origin":"https://gateway.invalid", "cluster":"audit.test",
                    "token_sha256":hashlib.sha256(secret.encode()).hexdigest(),
                    "profiles":[{"profile":"pilot", "user":"ops@example.test","login":"maintainer",
                        "node_id":"da40a3e6-8f4f-496b-a284-a08a6a1c77ea","level":"elevated",
                        "operator":"duty","device_id":dev,"deployment_id":device["OPS_DEPLOYMENT_ID"]}]
                })
            if not os.getenv("OPS_TEST_TERMINAL_ROOT"):
                import hashlib
                extra = dict(connector, origin="https://second.invalid",
                             token=hashlib.sha256(("second/" + connector["token"]).encode()).hexdigest())
                provider = {"id":"second","actors":["duty"],"gateway":extra}
                if os.getenv("OPS_TEST_HOST_PUBLIC"):
                    provider["host"] = {
                        "deployment_id": device["OPS_DEPLOYMENT_ID"], "subject": "duty@example.test",
                        "login": "diag", "role": "diagnose", "level": "elevated",
                        "public_key": os.environ["OPS_TEST_HOST_PUBLIC"],
                    }
                serve_env["OPS_ACCESS_PROVIDERS"] = json.dumps([provider])
            serve_env["OPS_AUDITED_TERMINAL"] = json.dumps(connector)
            server = start(SERVER, "serve", env=serve_env)
            wait_for(ready, 35)
        if os.getenv("OPS_TEST_MFA"):
            run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-h", root, "-U", "ops", "-d", "postgres",
                "-c", """INSERT INTO ops.console_inspectors
                SELECT org_id,'observer',device_id,deployment_id,now()+interval '1 day'
                FROM ops.deployments WHERE org_id='org_01' AND deployment_id='deploy_42'""")
        # A local tour starts the collector immediately, without fault-injection or rotation tests.
        from management import stamp
        manager.admin = manager.login("admin")
        manager.reviewer = manager.login("review")
        grant = {
            "user_id": "duty", "role": "operator", "scope": {"scope": "group", "group_id": "north"},
            "valid_from": stamp(-5), "valid_until": stamp(86400),
        }
        api("/role-bindings", manager.approve("bind_role", grant), who=manager.admin, status=201)
        device_env["OPS_PROBES"] = json.dumps({"api": endpoint + "/health"})
        agent = start(BIN / "ops-agent", env=device_env)
        wait_for(lambda: api(path)["link"] == "online", 65)
        run(sys.executable, "-B", ROOT / "scripts/ops.py", "status", "--port", str(http_port), "--metrics",
            env=dict(os.environ, OPS_METRICS_TOKEN=serve_env["OPS_METRICS_TOKEN"]))
        if os.getenv("OPS_TEST_MFA") == "messages" and os.getenv("OPS_TEST_PATROL_API"):
            from test_messages import exercise
            exercise(manager, dev, sinks)
            return
        if os.getenv("OPS_TEST_MFA") == "patrol":
            run("psql", "-Xq", "-h", root, "-U", "ops", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                """INSERT INTO ops.devices(org_id,device_id,group_id,owner_id,asset_code,name,target,state)
                 VALUES('org_01','patrol_empty','north','admin','pump-02','北区备用网关','linux_x86_64','enabled')""")
            if os.getenv("OPS_TEST_PATROL_API"):
                if os.getenv("OPS_TEST_PATROL_API") == "duty":
                    from test_duty import exercise
                else:
                    from test_patrol import exercise
                exercise(manager, dev)
                return
        show_console(agent)
        raise RuntimeError("演示服务或采集器意外停止，请检查上方日志。")
    if stage4 and os.getenv("OPS_TEST_REMEDIATION"):
        from test_remediation import exercise
        manager.admin = manager.login("admin")
        manager.reviewer = manager.login("review")
        exercise(manager, path, device_env, service, start, BIN)
        return
    if stage4 and os.getenv("OPS_TEST_WORKFLOW"):
        from test_workflow import exercise
        manager.admin=manager.login("admin")
        manager.reviewer=manager.login("review")
        agent=exercise(manager, path, device_env, service, start, stop, ROOT)
        if keep:
            show_console(agent)
        return
    if os.getenv("OPS_TEST_MFA"):
        from test_mfa_api import exercise, recovery_drill
        exercise(manager)
        recovery_drill(root,env,SERVER)
    manager.accounts(path, register)
    broker = manager.rotation(path, register, mqtt, broker, identity, start, stop, BIN, ready)
    if platforms:
        from platforms import exercise
        agent = exercise(manager, register, device_env, broker, identity, start, stop, stack, BIN)
        if contracts:
            print("PASS", len(contracts[1]), "OpenAPI response cases")
        if keep:
            show_console(agent)
        return
    if stage6:
        from stage6 import exercise
        agent = exercise(manager, register, device_env, broker, BIN, start, stop, stack, port, identity, serve_env, contracts)
        if contracts:
            print("PASS", len(contracts[1]), "OpenAPI response cases")
        if keep:
            show_console(agent)
        return
    if stage5:
        from stage5 import exercise
        server, agent = exercise(
            manager, path, register, device_env, BIN, service, start, stop, stack, port, serve_env, server, contracts
        )
        if contracts:
            print("PASS", len(contracts[1]), "OpenAPI response cases")
        if keep:
            show_console(agent)
        return
    if stage4:
        from stage4 import exercise
        agent = exercise(manager, path, register, broker, identity, device_env, BIN, service, start, stop)
        if contracts:
            print("PASS", len(contracts[1]), "OpenAPI response cases")
        if keep:
            show_console(agent)
        return
    if management_only:
        if keep:
            agent = start(BIN / "ops-agent", env=device_env)
            wait_for(lambda: api(path)["link"] == "online", 65)
            show_console(agent)
        return
    # A different certificate cannot publish for the enrolled identity.
    other = start(BIN / "ops-agent", env={**device_env, **identity(root, "different_device"),
                  "OPS_STATE_DIR": str(root / "other")})
    wait_for(lambda: (root / "other" / dev / "1/connection.seq").exists())
    wait_for(lambda: int((root / "other" / dev / "1/connection.seq").read_text()) >= 2)
    stop(other)
    assert api(path)["link"] == "unknown"
    print("PASS MQTT cross-device publish denied", flush=True)
    stop(server)
    agent = start(BIN / "ops-agent", env=device_env)
    seq = root / "state" / dev / "1/connection.seq"
    wait_for(lambda: seq.exists() and int(seq.read_text()) >= 2)
    server = start(SERVER, "serve", env=serve_env)
    wait_for(ready, 25)
    wait_for(lambda: api(path)["link"] == "online", 65)
    assert api("/devices?state=enabled")["items"][0]["device_id"] == dev
    print("PASS Agent online via MQTT 5 + mTLS. Waiting for a complete CPU/memory window.", flush=True)

    def history(kind):
        today = dt.datetime.now(UTC)
        stamp = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
        return path + "/" + kind + "?from=" + stamp(today-dt.timedelta(hours=1)) + "&to=" + stamp(today+dt.timedelta(minutes=1))

    def points(metric):
        return api(history("metrics") + "&limit=200&metric=" + metric, who=2, viewer=True)["items"]

    # A partial window and a window spanning the initial reconnect are historical.
    wait_for(lambda: api(path)["freshness"] == "fresh", 110)
    metrics = history("metrics") + "&limit=200"
    assert api(path)["outbox"]["dropped"] == 0
    latest = api(metrics + "&latest=true", who=2, viewer=True)["items"]
    assert latest and len(latest) == len({(v["metric"], v["dimension"]) for v in latest})
    for metric in ("cpu_pct", "memory_pct"):
        point = next(v for v in points(metric) if v["quality"] == "complete")
        assert point["count"] == 6 and 0 <= point["stats"]["mean"] <= 100
        print("PASS", metric, point["stats"], flush=True)
    api(metrics, who=1, status=404)
    for metric in ("net_rx_Bps", "net_tx_Bps", "memory_available_bytes"):
        assert any(p["count"] > 0 and p["stats"]["min"] >= 0 for p in points(metric)), metric
    wait_for(lambda: points("disk_free_bytes"), 70)
    assert all(p["dimension"] and 0 <= p["stats"]["mean"] <= 100 for p in points("disk_free_pct"))
    print("PASS disk, available memory and interface rates", flush=True)
    agent.kill()
    agent.wait()
    wait_for(lambda: api(path)["link"] == "offline")
    run(BIN / "ops-simulator", env=device_env, timeout=35)
    # A committed event receipt is independent of the simulator's later last will.
    wait_for(lambda: api(path)["link"] == "offline", 25)
    simulated_seq = int(seq.read_text())
    events = api(history("events"))["items"]
    assert len(events) == 2, events
    alerts = api("/alerts")["items"]
    assert len(alerts) == 1 and alerts[0]["state"] == "recovered", alerts
    alert_path = "/alerts/" + alerts[0]["alert_id"]
    assert api(alert_path) == alerts[0]
    assert [x["kind"] for x in api(alert_path + "/timeline")["items"]] == ["fired", "recovered"]
    api(alert_path, who=1, status=404)
    run(SERVER, "route", env=dict(env, OPS_USER_ID="observer"))
    device_env["OPS_PROBES"] = json.dumps({"api": endpoint + "/health"})

    def monitored_agent():
        if not systemd:
            return start(BIN / "ops-agent", env=device_env)
        unit = "ops-demo-" + secrets.token_hex(6) + ".service"
        config = root / "agent.env"
        keys = ["OPS_STATE_DIR", "OPS_DEPLOYMENT_ID", "OPS_DEVICE_ID", "OPS_PROBES", "OPS_PROBE_INTERVAL_SECS",
                "MQTT_CA", "MQTT_KEY", "MQTT_CERT", "MQTT_PORT", "MQTT_HOST"]
        config.write_text("".join(f"{k}='{device_env[k]}'\n" for k in keys))
        run("systemd-run", "--user", "--collect", "--unit", unit, "--property", "EnvironmentFile=" + str(config),
            "--property", "NoNewPrivileges=yes", BIN / "ops-agent")

        class Unit:
            def poll(self):
                status = subprocess.run(["systemctl", "--user", "--quiet", "is-active", unit], check=False)
                return None if status.returncode == 0 else 0

            def terminate(self):
                run("systemctl", "--user", "stop", unit)

            def wait(self, timeout):
                assert self.poll() is not None

        p = Unit()
        stack.callback(stop, p)
        return p

    agent = monitored_agent()
    wait_for(lambda: int(seq.read_text()) > simulated_seq, 25)
    wait_for(lambda: api(path)["link"] == "online", 65)
    assert api(path)["agent_version"] != "simulator"
    print("PASS last will, reconnect, deduplication, receipts, alert and recovery", flush=True)
    wait_for(lambda: api(path)["health"] == "healthy")
    if not quick:
        service.healthy = False
        wait_for(lambda: api(path)["health"] == "unhealthy", 15)
        wait_for(lambda: len(service.received) >= 2, 52)
        first, retry = service.received[:2]
        assert first == retry and first["device_id"] == dev and first["kind"] == "fired"
        alert = "/alerts/" + first["alert_id"]
        wait_for(lambda: api(alert)["notification"] == {"status": "submitted", "attempts": 2})
        manager.ack(alert)
        service.healthy = True
        wait_for(lambda: api(path)["health"] == "healthy" and len(service.received) == 3, 18)
        assert service.received[-1]["kind"] == "recovered"
        wait_for(lambda: api(alert + "/timeline")["items"][-1]["notification"]["status"] == "submitted")
        print("PASS HTTP probe, failure, webhook retry with stable delivery ID and recovery", flush=True)

        def queued(kind):
            with contextlib.closing(sqlite3.connect(f"file:{seq.parent}/telemetry.sqlite3?mode=ro", uri=True)) as cache:
                return cache.execute("SELECT count(*) FROM pending WHERE kind=?", (kind,)).fetchone()[0]

        wait_for(lambda: not queued("event") and not queued("metric"))
        stop(broker)
        wait_for(lambda: api(path)["link"] == "unknown")
        service.healthy = False
        wait_for(lambda: queued("event") == 1)
        def offline_window():
            with contextlib.closing(sqlite3.connect(f"file:{seq.parent}/telemetry.sqlite3?mode=ro", uri=True)) as cache:
                for row in cache.execute("SELECT body FROM pending WHERE kind='metric'"):
                    window = json.loads(row[0])
                    if window["window_s"] == 30:
                        return window["window_start"]

        offline_start = wait_for(offline_window, 45)
        stop(agent)
        service.healthy = True
        agent = monitored_agent()
        wait_for(lambda: queued("event") == 2, 18)
        broker = start("mosquitto", "-c", root / "mosquitto.conf")
        wait_for(ready, 40)
        wait_for(lambda: api(path)["link"] == "online" and api(path)["health"] == "healthy", 55)
        wait_for(lambda: not queued("event") and not queued("metric"), 25)
        historical = [e for e in api(history("events"))["items"] if e["historical"]]
        assert [e["summary"] for e in historical] == ["api unhealthy", "api healthy"], historical
        replay = [p for p in points("cpu_pct") if p["window_start"] == offline_start]
        assert len(replay) == 1 and replay[0]["historical"], replay
        assert len(api("/alerts")["items"]) == 2 and len(service.received) == 3
        print("PASS broker outage, offline sampling, agent restart, historical replay, no duplicate alarms", flush=True)
        manager.maintenance(path, service)
    if contracts:
        operations = {(path, method) for path, method, _ in contracts[1]}
        print("PASS OpenAPI responses", len(operations), "operations,", len(contracts[1]), "status cases", flush=True)
    if keep:
        show_console(agent)


if __name__ == "__main__":
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--keep", action="store_true", help="keep the tested environment running until Ctrl+C")
    arg.add_argument("--quick", action="store_true", help="skip the webhook retry and broker outage scenarios")
    arg.add_argument("--systemd", action="store_true", help="use a temporary systemd user unit for service checks")
    arg.add_argument("--check-contracts", action="store_true", help="validate API responses using PyYAML and jsonschema")
    arg.add_argument("--management-only", action="store_true", help="only check login, grants, groups and credential changes")
    stages = arg.add_mutually_exclusive_group()
    stages.add_argument("--preview", action="store_true", help="start a temporary console without outage tests, stop with Ctrl+C")
    stages.add_argument("--stage4", action="store_true", help="verify signed releases, rules, duty escalation and audit")
    stages.add_argument("--stage5", action="store_true", help="verify enterprise MFA, failover, recovery, retention, backup and load")
    stages.add_argument("--stage6", action="store_true", help="exercise standby promotion, broker replacement and a fleet of real Agents")
    stages.add_argument("--platforms", action="store_true", help="upgrade local archived agents using release bundles")
    options = arg.parse_args()
    sys.dont_write_bytecode = True
    if options.stage6 and not 1 <= int(os.getenv("OPS_TEST_DEVICES","32")) <= 512:
        arg.error("OPS_TEST_DEVICES must be 1..512")
    os.umask(0o077)
    prepare_tools(
        proxy=options.stage6 and os.getenv("OPS_TEST_PROXY") == "1",
        arm=options.platforms and "linux_arm64" in os.getenv("OPS_TEST_TARGETS", "").split(","),
    )
    if options.stage6 and not shutil.which("pg_basebackup"):
        raise SystemExit("Missing executable in PATH: pg_basebackup")
    if options.stage5:
        for name in ("psql", "pg_dump", "pg_restore"):
            if not shutil.which(name):
                raise SystemExit("Missing executable in PATH: " + name)
    # Never inherit production auth, release, or data retention settings in a disposable fixture.
    for key in list(os.environ):
        if key.startswith("OPS_") and key not in {"OPS_TMPDIR","OPS_TEST_MFA","OPS_TEST_PATROL_API","OPS_TEST_HOST_PUBLIC","OPS_TEST_TELEPORT","OPS_TEST_TERMINAL_ROOT","OPS_TEST_WORKBENCH_KEY","OPS_TEST_REMEDIATION","OPS_TEST_AUTO","OPS_TEST_VERSION","OPS_TEST_USER_SYSTEMD","OPS_TEST_WORKFLOW", "OPS_TEST_PREVIOUS_AGENT", "OPS_TEST_CLIENTS", "OPS_TEST_REQUESTS", "OPS_TEST_DEVICES", "OPS_TEST_SOAK_SECS", "OPS_TEST_TARGETS", "OPS_TEST_PROXY"}:
            del os.environ[key]
    with tempfile.TemporaryDirectory(prefix="ops-demo-", dir=temp_parent()) as tmp, contextlib.ExitStack() as stack:
        try:
            demo(Path(tmp), stack, options.keep, contract_checker() if options.check_contracts else None,
                 options.quick, options.systemd, options.management_only, options.stage4, options.stage5, options.stage6, options.platforms, options.preview)
        except KeyboardInterrupt:
            pass
