"""Isolated acceptance. All HTTP calls go to the disposable loopback fixture."""

import base64
import concurrent.futures
import contextlib
import datetime as dt
import hashlib
import http.client
import http.server
import json
import math
import os
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from distribute import version as agent_version
from management import stamp


def request(address, path, status=200, headers=None, body=None):
    with contextlib.closing(http.client.HTTPConnection(address, timeout=8)) as conn:
        h = dict(headers or {})
        if body is not None:
            h["Content-Type"] = "application/json"
        conn.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), h)
        r = conn.getresponse()
        data = r.read()
        assert r.status == status, (path.split("?")[0], r.status, status)
        return r.headers, data


def claims_test(m, env, stack, start, stop, port, contracts):
    def check(address, path, status=200, headers=None, body=None):
        result, data = request(address, path, status, headers, body)
        if contracts and path.startswith("/api/v1/"):
            req = urllib.request.Request(
                "http://" + address + path, method="POST" if body is not None else "GET"
            )
            contracts[0](
                req,
                SimpleNamespace(status=status, headers=result),
                path.removeprefix("/api/v1"),
                json.loads(data) if data else None,
            )
        return result, data

    private = m.root / "idp.key"
    public = m.root / "idp.pem"
    secret = m.root / "idp.secret"
    secret.write_text(secrets.token_hex(32))
    m.run(
        "openssl",
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        private,
        stderr=subprocess.DEVNULL,
    )
    m.run("openssl", "pkey", "-in", private, "-pubout", "-out", public)

    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")

    pending = {}

    class Idp(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            assert self.path == "/.well-known/openid-configuration"
            self.respond(
                json.dumps(
                    {
                        "issuer": issuer,
                        "authorization_endpoint": issuer + "/authorize",
                        "token_endpoint": issuer + "/token",
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"],
                        "id_token_signing_alg_values_supported": ["RS256"],
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                    }
                ).encode()
            )

        def do_POST(self):
            assert self.path == "/token"
            assert (
                self.headers["Authorization"]
                == "Basic " + base64.b64encode(("ops:" + secret.read_text()).encode()).decode()
            )
            params = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            code = params["code"][0]
            q, mode = pending.pop(code)
            assert params["redirect_uri"] == q["redirect_uri"]
            assert params["grant_type"] == ["authorization_code"]
            assert (
                b64(hashlib.sha256(params["code_verifier"][0].encode()).digest()).decode()
                == q["code_challenge"][0]
            )
            now = int(time.time())
            claims = {
                "iss": issuer,
                "aud": "ops",
                "sub": "enterprise-01",
                "amr": ["pwd", "mfa"],
                "iat": now,
                "exp": now + 600,
                "auth_time": now,
                "nonce": q["nonce"][0],
            }
            claims.update(mode)
            msg = b64(b'{"alg":"RS256","typ":"JWT"}') + b"." + b64(json.dumps(claims).encode())
            sig = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", private], input=msg, check=True, capture_output=True
            ).stdout
            self.respond(json.dumps({"id_token": (msg + b"." + b64(sig)).decode()}).encode())

    idp = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Idp)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(m.root / "broker.crt", m.root / "broker.key")
    idp.socket = tls.wrap_socket(idp.socket, server_side=True)
    threading.Thread(target=idp.serve_forever, daemon=True).start()
    stack.callback(idp.server_close)
    stack.callback(idp.shutdown)
    issuer = "https://127.0.0.1:" + str(idp.server_port)
    old = m.root / "previous.pem"
    m.run(
        "openssl",
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        m.root / "previous.key",
        stderr=subprocess.DEVNULL,
    )
    m.run("openssl", "pkey", "-in", m.root / "previous.key", "-pubout", "-out", old)
    cfg = m.root / "oidc.json"
    cfg.write_text(
        json.dumps(
            {
                "issuer": issuer,
                "authorization_endpoint": issuer + "/authorize",
                "token_endpoint": issuer + "/token",
                "public_key_file": str(old),
                "next_public_key_file": str(public),
                "client_id": "ops",
                "client_secret_file": str(secret),
                "ca_file": str(m.root / "ca.crt"),
                "accounts": [{"subject": "enterprise-01", "user_id": "admin", "org_id": "org_01"}],
            }
        )
    )
    address = "127.0.0.1:" + str(port())
    node = dict(env, OPS_OIDC_CONFIG=str(cfg), OPS_LISTEN=address, OPS_CONSOLE_ORIGIN="https://" + address)
    node.pop("OPS_SESSIONS")
    wrong = m.root / "oidc-wrong.json"
    wrong.write_text(json.dumps(dict(json.loads(cfg.read_bytes()), token_endpoint=issuer + "/unexpected")))
    try:
        m.run(m.server, "oidc-check", env=dict(node, OPS_OIDC_CONFIG=str(wrong)), capture_output=True)
    except subprocess.CalledProcessError as err:
        assert "metadata disagrees" in err.stderr, err.stderr
    else:
        raise AssertionError("accepted changed identity endpoint")
    m.run(m.server, "oidc-check", env=node)
    try:
        m.run(
            m.server,
            "serve-enterprise",
            env={k: v for k, v in node.items() if k != "OPS_OIDC_CONFIG"},
            capture_output=True,
            timeout=10,
        )
    except subprocess.CalledProcessError as e:
        assert "enterprise mode requires" in e.stderr
    else:
        raise AssertionError("enterprise mode fell back to local auth")
    proc = start(m.server, "serve-enterprise", env=node)
    m.wait(lambda: check(address, "/livez"), 20)
    other = "127.0.0.1:" + str(port())
    peer = start(m.server, "serve-enterprise", env=dict(node, OPS_LISTEN=other))
    m.wait(lambda: check(other, "/livez"), 20)
    assert check(address, "/", 303)[0]["location"] == "/console"
    assert "企业登录" in check(address, "/console")[1].decode()
    check(
        address,
        "/api/v1/auth/login",
        403,
        body={"org_id": "org_01", "user_id": "admin", "password": m.passwords["admin"]},
    )
    old = {"Cookie": "ops_session=" + m.sessions[m.admin]["token"]}
    check(address, "/api/v1/me", 401, old)
    for override in [
        {"amr": ["pwd"]},
        {"sub": "unmapped"},
        {"aud": "different"},
        {"nonce": "invalid"},
        {"auth_time": 0},
        {"exp": 1},
        {"iss": "untrusted"},
        {},
    ]:
        h, _ = check(address, "/api/v1/auth/oidc/start", 303)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(h["location"]).query)
        assert q["code_challenge_method"] == ["S256"]
        assert "Secure" in h["set-cookie"]
        code = secrets.token_hex(16)
        pending[code] = q, override
        callback = "/api/v1/auth/oidc/callback?code=" + code + "&state=" + q["state"][0]
        browser = {"Cookie": h["set-cookie"].split(";")[0]}
        check(address, callback, 401, {"Cookie": "ops_pkce=wrong"})
        result, _ = check(other, callback, 401 if override else 303, browser)
        check(address, callback, 401, browser)
    cookie = {"Cookie": result["set-cookie"].split(";")[0]}
    assert json.loads(check(address, "/api/v1/me", headers=cookie)[1])["user_id"] == "admin"
    stop(proc)
    stop(peer)
    print(
        "PASS signed OIDC + MFA, PKCE/browser binding, nonce, audience, expiry, subject map, replay and password denial"
    )


def metrics(address, token):
    _, text = request(address, "/metrics", headers={"Authorization": "Bearer " + token})
    return dict(line.split() for line in text.decode().splitlines() if not line.startswith("#"))


def load_test(address, session):
    def one(_):
        then = time.monotonic()
        data = request(address, "/api/v1/devices?limit=20", headers=session)[1]
        assert json.loads(data)["items"]
        return (time.monotonic() - then) * 1000

    then = time.monotonic()
    workers = int(os.getenv("OPS_TEST_CLIENTS", "8"))
    count = int(os.getenv("OPS_TEST_REQUESTS", "200"))
    if not (1 <= workers <= 64 and 100 <= count <= 50000):
        raise ValueError("expected 1..64 clients, 100..50000 requests")
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        latency = sorted(pool.map(one, range(count)))
    print(
        f"PASS loopback {workers} clients, {count} GET devices, {count / (time.monotonic() - then):.1f} req/s, p95 {latency[math.ceil(0.95 * count) - 1]:.1f} ms, p99 {latency[math.ceil(0.99 * count) - 1]:.1f} ms"
    )


def lifecycle(m, dev, path):
    env = m.env

    def sql(statement):
        return m.run(
            "psql",
            "-X",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "ops",
            "-h",
            str(m.root),
            "-d",
            "postgres",
            "-c",
            statement,
            capture_output=True,
        ).stdout.strip()

    day = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=8)).isoformat()
    assert all(ch.isalnum() or ch in "_-" for ch in dev)
    sql(f"""SET TIME ZONE 'UTC';
        SELECT ops.ensure_windows('{day}',1);
        INSERT INTO ops.metric_windows(org_id,device_id,window_start,config_version,window_s,summaries)
        VALUES ('org_01','{dev}','{day} 05:00:00Z',1,30,'{{"cpu_pct":{{"":{{"count":6,"slots":"111111","stats":{{"mean":20,"min":10,"max":30}}}}}}}}'),
               ('org_01','{dev}','{day} 05:00:30Z',1,30,'{{"cpu_pct":{{"":{{"count":2,"slots":"110000","stats":{{"mean":60,"min":55,"max":65}}}}}}}}'),
               ('org_01','{dev}','{day} 05:01:00Z',2,30,'{{"cpu_pct":{{"":{{"count":0,"slots":"000000","stats":null}}}}}}');
    """)
    daily = dict(env, OPS_UTC_DAY=day)
    m.run(m.server, "summarize", env=daily)
    m.run(m.server, "summarize", env=daily)
    url = path + "/metrics/hourly?from=" + day + "T05:00:00Z&to=" + day + "T06:00:00Z&metric=cpu_pct"
    items = m.api(url)["items"]
    assert len(items) == 2 and math.isclose(items[0]["mean"], 30.0) and items[0]["samples"] == 8
    assert items[0]["complete_windows"] == 1 and items[1]["samples"] == 0 and "mean" not in items[1]
    m.api(url, who=1, status=404)
    m.run(m.server, "retention", env=daily)
    assert sql("SELECT count(*) FROM ops.metric_windows WHERE window_start<'" + day + " 23:59Z'") == "3"
    out = m.root / "logical"
    command = [os.sys.executable, str(Path(__file__).with_name("database.py"))]
    m.run(*command, "backup", out, env=env)
    drill_env = dict(env, OPS_RESTORE_DATABASE_URL=env["DATABASE_URL"])
    restored = json.loads(m.run(*command, "restore", out, env=drill_env, capture_output=True).stdout)
    assert restored["counts"]["migration"] == 20 and restored["frozen"]
    assert restored["counts"]["operations_open"] == 1
    target = env["DATABASE_URL"].replace("/postgres?", "/" + restored["isolated_database"] + "?")
    assert target != env["DATABASE_URL"]
    try:
        m.run(m.server, "partitions", env=dict(env, DATABASE_URL=target), capture_output=True)
    except subprocess.CalledProcessError as e:
        assert "recovery isolation" in str(e.stderr)
    else:
        raise AssertionError("restored database accepted a management command")
    print("PASS consistent backup and isolated restore in", restored["seconds"], "s, open operation retained")
    m.run(m.server, "retention", env=dict(daily, OPS_RETIRE_DAY=day))
    assert m.api(url)["items"] == items
    assert sql("SELECT count(*) FROM ops.metric_windows WHERE window_start<'" + day + " 23:59Z'") == "0"
    print("PASS weighted hourly summaries, missing data, version isolation, retention preview and retirement")


def exercise(
    m, path, register, device_env, binaries, service, start, stop, stack, port, env, primary, contracts
):
    api = m.api
    address = env["OPS_LISTEN"]
    token = env["OPS_METRICS_TOKEN"]
    claims_test(m, env, stack, start, stop, port, contracts)
    request(address, "/metrics", 401)
    assert metrics(address, token)["ops_partitions_missing"] == "0"
    second = "127.0.0.1:" + str(port())
    replica = start(
        m.server, "serve", env=dict(env, OPS_LISTEN=second, OPS_CONSOLE_ORIGIN="http://" + second)
    )
    m.wait(lambda: request(second, "/readyz"), 20)
    assert (
        metrics(address, token)["ops_mqtt_leader"] == "1" and metrics(second, token)["ops_mqtt_leader"] == "0"
    )

    def signed(binary, version, label):
        key = m.root / "release.key"
        pub = m.root / "release.der"
        if not key.exists():
            m.run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
            m.run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub)
        manifest = m.root / "manifest"
        sig = m.root / (label + ".sig")
        digest = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
        manifest.write_text(f"remote-ops-v1\n{register['target']}\n{version}\n{digest}\n")
        m.run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", manifest, "-out", sig)
        cfg = dict(
            m.env,
            OPS_PACKAGE_FILE=str(binary),
            OPS_PACKAGE_SIGNATURE=str(sig),
            OPS_RELEASE_PUBLIC_KEY=str(pub),
            OPS_PACKAGE_VERSION=version,
            OPS_TARGET=register["target"],
        )
        m.run(m.server, "package", env=cfg)
        return cfg

    agent = binaries / "ops-agent"
    previous = Path(os.getenv("OPS_TEST_PREVIOUS_AGENT", agent))
    dev = device_env["OPS_DEVICE_ID"]
    local = dict(device_env, OPS_PROBES=json.dumps({"api": f"http://127.0.0.1:{service.server_port}/health"}))
    # Run the exact exported bytes. The database fixture is often on a noexec mount.
    installed = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=binaries)))

    def install(group, expected):
        binary = installed / group
        shutil.copyfile(m.root / group / "agent.bin", binary)
        assert binary.read_bytes() == expected.read_bytes()
        binary.chmod(0o700)
        return start(binary, env=dict(local, OPS_PROFILE_FILE=str(m.root / group / "profile.json")))

    running = start(previous, env=local)
    m.wait(lambda: api(path)["health"] == "healthy", 65)
    before = api(path)
    old = signed(previous, before["agent_version"], "old")
    release_version = agent_version()
    new = signed(agent, release_version, "new")
    auth = {"Cookie": "ops_session=" + m.sessions[m.admin]["token"]}
    assert json.loads(request(second, "/api/v1" + path, headers=auth)[1])["link"] == "online"
    then = time.monotonic()
    primary.kill()
    primary.wait()
    m.wait(lambda: metrics(second, token).get("ops_mqtt_leader") == "1", 25)
    print(
        "PASS shared HTTP session, active MQTT owner killed, takeover in %.2f s" % (time.monotonic() - then)
    )
    primary = start(m.server, "serve", env=env)
    m.wait(lambda: request(address, "/readyz"), 20)
    assert metrics(address, token)["ops_mqtt_leader"] == "0"
    load_test(second, auth)
    m.wait(lambda: api(path)["link"] == "online", 75)
    window = {
        "device_id": dev,
        "rule_ids": ["cpu_high"],
        "starts_at": stamp(-5),
        "ends_at": stamp(1800),
        "reason": "现场回退演练",
    }
    api("/maintenance-windows", m.approve("maintenance_window", window, path), status=201)
    rev = api(
        "/config-revisions",
        {"config_id": "pilot", "probe_interval_secs": 7, "target": register["target"]},
        status=201,
    )
    plan = {
        "device_ids": [dev],
        "max_parallel": 1,
        "package_version": release_version,
        "config": {"config_id": "pilot", "version": rev["version"]},
    }
    batch = api("/rollouts", m.approve("rollout", plan, path), status=202)
    m.run(
        m.server,
        "prepare",
        env=dict(
            new, OPS_ROLLOUT_ID=batch["rollout_id"], OPS_DEVICE_ID=dev, OPS_OUTPUT_DIR=str(m.root / "pilot")
        ),
    )
    stop(running)
    service.healthy = False
    running = install("pilot", agent)
    route = "/rollouts/" + batch["rollout_id"]
    m.wait(lambda: api(route)["state"] == "paused", 60)
    assert api(path)["agent_version"] == release_version
    stop(running)
    service.healthy = True
    print("PASS pilot unhealthy, rollout paused, old process stopped")
    lifecycle(m, dev, path)
    rollback = {
        "device_ids": [dev],
        "max_parallel": 1,
        "package_version": before["agent_version"],
        "rollback_of": batch["rollout_id"],
    }
    body = m.approve("rollout", rollback, path)
    api("/rollouts", dict(body, rollback_of="other"), status=403)
    recovery = api("/rollouts", body, status=202)
    rollback_env = dict(
        old, OPS_ROLLOUT_ID=recovery["rollout_id"], OPS_DEVICE_ID=dev, OPS_OUTPUT_DIR=str(m.root / "restore")
    )
    try:
        m.run(
            m.server,
            "prepare",
            env=dict(rollback_env, OPS_PACKAGE_FILE=str(m.root / "manifest")),
            capture_output=True,
        )
    except subprocess.CalledProcessError:
        assert api(route)["targets"][0]["state"] == "unconfirmed"
    else:
        raise AssertionError("accepted modified recovery package")
    m.run(m.server, "prepare", env=rollback_env)
    recovered = install("restore", previous)
    m.wait(lambda: api("/rollouts/" + recovery["rollout_id"])["state"] == "completed", 210)
    current = api(path)
    assert current["agent_version"] == before["agent_version"] and current["config_version"] == 1
    assert (
        len({before["deployment_id"], api(route)["targets"][0]["deployment_id"], current["deployment_id"]})
        == 3
    )
    assert api(route)["targets"][0]["state"] == "superseded"
    assert metrics(second, token)["ops_operations_unconfirmed"] == "0"
    print(
        "PASS signed field recovery",
        before["agent_version"],
        f"-> {release_version} ->",
        current["agent_version"],
        "new deployment, trusted queue and continuous health",
    )
    m.run(m.server, "summarize", env=m.env)
    assert replica.poll() is None
    return primary, recovered
