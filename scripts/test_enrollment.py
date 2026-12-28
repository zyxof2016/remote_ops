"""Exercise enrollment, grant replay, and mTLS on a disposable DB, broker and device."""

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
import queue
import secrets
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

import demo
import base64
import time
import signal
import ssl
import socket
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sign_delivery import statement

ROOT = demo.ROOT
sys.path.insert(0, str(ROOT / "deploy/enrollment"))
import issuer


def check_acl(base, port, device):
    # Only the ephemeral broker and credentials from this fixture are used.
    import paho.mqtt.client as mqtt

    events = queue.Queue()
    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2, client_id=device, protocol=mqtt.MQTTv5
    )
    client.tls_set(
        ca_certs=str(base / "issuer.crt"),
        certfile=str(base / "leaf.crt"),
        keyfile=str(base / "leaf.key"),
    )
    client.on_publish = lambda c, data, mid, reason, props: events.put(
        (mid, reason.value)
    )
    client.connect("127.0.0.1", port)
    client.loop_start()
    try:
        for dest, epoch, topic, allowed in [
            (device, 1, "presence", True),
            ("dev_" + "b" * 32, 1, "events", False),
            (device, 2, "metrics", False),
            (device, 1, "receipts", False),
        ]:
            receipt = client.publish(
                f"v1/devices/{dest}/{epoch}/{topic}", payload=b"acl-test", qos=1
            )
            mid, rc = events.get(timeout=5)
            assert mid == receipt.mid and (rc in (0, 16) if allowed else rc == 135), (
                mid,
                rc,
            )
        print(
            "PASS: own topic allowed, other device, wrong epoch and forged receipt denied"
        )
    finally:
        client.disconnect()
        client.loop_stop()


def exercise(base, stack, server, agent, contracts=None):
    def start(*args, env=None):
        proc = subprocess.Popen(args, env=env)
        stack.callback(demo.stop, proc)
        return proc

    def run(*args, **opts):
        return subprocess.run(args, check=True, text=True, **opts)

    def fixture(sql):
        run("psql", "-X", "-h", base, "-U", "ops", "-d", "postgres", "-c", sql)

    pg = base / "pg"
    run(
        "initdb",
        "-D",
        pg,
        "--no-locale",
        "-E",
        "UTF8",
        "-U",
        "ops",
        "-A",
        "trust",
        "--no-sync",
        stdout=subprocess.DEVNULL,
    )
    with (pg / "postgresql.conf").open("a") as f:
        f.write(
            f"\nlisten_addresses=''\nunix_socket_directories='{base}'\nunix_socket_permissions=0700\n"
        )
    run("pg_ctl", "-D", pg, "-l", base / "postgres.log", "-t", "120", "-w", "start")
    stack.callback(run, "pg_ctl", "-D", pg, "-m", "fast", "-w", "stop")
    p1, p2, p3 = demo.port(), demo.port(), demo.port()
    demo.broker_files(base, p1)
    mqtt = demo.identity(base, "ops_server")
    shutil.copy(base / "ca.crt", base / "issuer.crt")
    run(
        "openssl",
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-days",
        "730",
        "-subj",
        "/CN=Fixture devices",
        "-keyout",
        base / "client.key",
        "-out",
        base / "agent-issuer.crt",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        stderr=subprocess.DEVNULL,
    )
    conf = base / "mosquitto.conf"
    (base / "acl").write_text((base / "acl").read_text().split("pattern")[0])
    source = ROOT / "deploy/enrollment"
    shutil.copy(source / "agent.acl", base / "agent.acl")
    public = (
        (source / "public-listener.conf")
        .read_text()
        .replace("28884 127.0.0.1", f"{p2} 127.0.0.1")
    )
    public = (
        public.replace("/data/remote-ops/etc/mqtt/public.", str(base) + "/broker.")
        .replace("/data/remote-ops/etc/mqtt/", str(base) + "/")
        .replace("/data/remote-ops/etc/", str(base) + "/")
    )
    conf.write_text("per_listener_settings true\n" + conf.read_text() + public)
    core = start("mosquitto", "-c", conf)
    link = ROOT / "deploy/lifecycle"
    demo.identity(base, "ops_device_link")
    edge_port = demo.port()
    edge_conf = base / "edge.conf"
    edge_conf.write_text(
        (link / "device.conf")
        .read_text()
        .replace("/run/remote-ops-devices", str(base))
        .replace("/data/remote-ops/etc/mqtt/", str(base) + "/")
        .replace("/data/remote-ops/etc/", str(base) + "/")
        .replace(":18883", ":" + str(p1))
    )
    shutil.copy(link / "device.acl", base / "device.acl")
    origin = "https://test.local"
    url = f"http://127.0.0.1:{p3}"

    class Socket(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(issuer.issue(self.rfile.read(), base, base / "client.key"))

    uds = socketserver.UnixStreamServer(str(base / "issue.sock"), Socket)
    threading.Thread(target=uds.serve_forever, daemon=True).start()
    stack.callback(uds.server_close)
    stack.callback(uds.shutdown)
    installers = Path(
        os.environ.get("OPS_TEST_INSTALLERS", ROOT / "target/enrollment/installers")
    )
    cfg = json.loads((installers / "config.json").read_text())
    cfg.update(
        directory=str(installers),
        socket=str(base / "issue.sock"),
        host="127.0.0.1",
        port=p2,
        origin=origin,
    )
    signer = Ed25519PrivateKey.generate()
    cfg["signatures"] = {
        t: base64.b64encode(signer.sign(statement(cfg, t))).decode()
        for t in cfg["packages"]
    }
    (base / "release.der").write_bytes(
        signer.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
    )
    (base / "config.json").write_text(json.dumps(cfg))
    run(
        "openssl",
        "genpkey",
        "-algorithm",
        "Ed25519",
        "-outform",
        "DER",
        "-out",
        base / "edge.key",
    )
    run(
        "openssl",
        "pkey",
        "-inform",
        "DER",
        "-in",
        base / "edge.key",
        "-pubout",
        "-outform",
        "DER",
        "-out",
        base / "edge.der",
    )
    env = dict(
        os.environ,
        **mqtt,
        DATABASE_URL=f"postgresql://ops@localhost/postgres?host={base}",
        OPS_ORG_ID="demo",
        OPS_USER_ID="admin",
        OPS_GROUP_ID="g",
        OPS_ROLE="device_admin",
        OPS_LISTEN=f"127.0.0.1:{p3}",
        OPS_CONSOLE_ORIGIN=origin,
        OPS_ENROLLMENT_CONFIG=str(base / "config.json"),
        OPS_RELEASE_PUBLIC_KEY=str(base / "release.der"),
        OPS_DEVICE_CA=str(base / "agent-issuer.crt"),
        OPS_EDGE_SIGNER=str(base / "edge.key"),
        OPS_EDGE_PIN=str(base / "edge.der"),
        OPS_EDGE_LISTEN=f"127.0.0.1:{edge_port}",
        OPS_EDGE_CERT=str(base / "broker.crt"),
        OPS_EDGE_KEY=str(base / "broker.key"),
        OPS_EDGE_SOCKET=str(base / "mqtt.sock"),
        OPS_ISSUER_SOCKET=str(base / "issue.sock"),
        MQTT_CA=str(base / "ca.crt"),
        MQTT_HOST="127.0.0.1",
        MQTT_PORT=str(p1),
    )
    for cmd in ("migrate", "bootstrap"):
        run(server, cmd, env=env)
    for role in ("release_manager", "security_admin"):
        run(server, "bootstrap", env=dict(env, OPS_ROLE=role))
    pwd = secrets.token_hex(24)
    run(server, "passwd", env=env, input=pwd)
    srv = start(server, "serve", env=env)
    gate = start(server, "device-edge", env=env)
    demo.wait_for(
        lambda: (
            srv.poll() is None
            and urllib.request.urlopen(url + "/readyz", timeout=1).status == 200
        ),
        20,
    )
    session = {}

    def api(path, body=None, expected=200, auth=True, idem=None):
        headers = {
            "Content-Type": "application/json",
            "If-Device-Version": "1",
            "Idempotency-Key": idem or secrets.token_hex(12),
        }
        if auth:
            headers.update(session)
        req = urllib.request.Request(
            url + "/api/v1" + path,
            headers=headers,
            data=json.dumps(body).encode() if body is not None else None,
        )
        try:
            response = urllib.request.urlopen(req, timeout=12)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            result = response.read()
            package = path.startswith("/agent-downloads/") and response.status == 200
            out = result if package else json.loads(result)
            if contracts:
                contracts[0](req, response, path, out)
            if expected is None:
                return response.status
            assert response.status == expected, (
                path,
                response.status,
                result[:100] if response.status >= 400 else "unexpected success",
            )
            if path == "/auth/login":
                session.update(
                    {
                        "Cookie": response.headers["Set-Cookie"].split(";")[0],
                        "X-CSRF-Token": out["csrf"],
                    }
                )
            return out

    api("/auth/login", dict(org_id="demo", user_id="admin", password=pwd))
    for platform, digest in cfg["packages"].items():
        path = "/agent-downloads/" + platform
        api(path, expected=401, auth=False)
        assert hashlib.sha256(api(path)).hexdigest() == digest
    device = api(
        "/devices",
        dict(
            asset_code="test",
            name="test",
            group_id="g",
            owner_id="admin",
            target="linux_x86_64",
        ),
        201,
    )
    path = "/devices/" + device["device_id"]
    grant = path + "/activation"
    import test_console
    test_console.exercise(url, session, cfg, signer, grant, contracts)
    issue = {"action": "issue"}
    api(grant, issue, 401, False)
    old = api(grant, issue, idem="repeated-grant")["code"]
    api(grant, issue, 409, idem="repeated-grant")
    assert "code" not in api(grant)
    csr = run(
        "openssl",
        "req",
        "-new",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-subj",
        "/CN=ops_server",
        "-keyout",
        base / "leaf.key",
        capture_output=True,
    ).stdout
    request = dict(csr=csr, target="linux_x86_64", recovery=secrets.token_hex(32))
    redeem = "/enrollment/redeem"

    def use(code, status, r=request):
        return api(redeem, dict(code=code, request=r), status, False)

    new = api(grant, issue)["code"]
    use(old, 401)
    api(grant, {"action": "revoke"})
    use(new, 401)
    code = api(grant, issue)["code"]
    fixture("UPDATE ops.agent_activation SET expires_at=now()-interval '1 second'")
    use(code, 401)
    code = api(grant, issue)["code"]
    fixture("UPDATE ops.members SET active=false WHERE user_id='admin'")
    use(code, 401)
    fixture("UPDATE ops.members SET active=true WHERE user_id='admin'")
    # Disabling the member also invalidated the original browser session.
    api(grant, expected=401)
    session.clear()
    api("/auth/login", dict(org_id="demo", user_id="admin", password=pwd))
    fixture("UPDATE ops.devices SET version=2")
    use(code, 401)
    fixture("UPDATE ops.devices SET version=1")
    use(code, 401, dict(request, target="linux_arm64"))
    use(code, 422, dict(request, csr="-----BEGIN CERTIFICATE REQUEST-----x"))
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(lambda _: use(code, None), range(2))) == [200, 401]
    use(code, 401)
    api(grant, issue, 412)
    api(
        "/enrollment/recover", dict(request, recovery=secrets.token_hex(32)), 401, False
    )
    result = api("/enrollment/recover", request, 200, False)
    assert result["device_id"] == device["device_id"]
    fixture("UPDATE ops.agent_activation SET used_at=now()-interval '25 hours'")
    api("/enrollment/recover", request, 401, False)
    (base / "leaf.crt").write_text(result["certificate"])
    assert (
        run(
            "openssl",
            "x509",
            "-in",
            base / "leaf.crt",
            "-noout",
            "-subject",
            capture_output=True,
        )
        .stdout.strip()
        .endswith(device["device_id"])
    )
    check_acl(base, p2, result["device_id"])
    with (base / "acl").open("a") as acl:
        acl.write((link / "bridge.acl").read_text())
    core.send_signal(signal.SIGHUP)
    time.sleep(0.5)
    bridge = start("mosquitto", "-c", edge_conf)
    demo.wait_for(lambda: (base / "mqtt.sock").exists() and gate.poll() is None, 5)
    time.sleep(1.5)
    check_acl(base, edge_port, result["device_id"])
    assert bridge.poll() is None
    # Emulate an expiring leaf with a fresh serial, not by changing any clocks.
    dev = result["device_id"]
    run(
        "openssl",
        "x509",
        "-x509toreq",
        "-in",
        base / "leaf.crt",
        "-signkey",
        base / "leaf.key",
        "-out",
        base / "short.csr",
        capture_output=True,
    )
    (base / "leaf.ext").write_text("extendedKeyUsage=clientAuth\n")
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        base / "short.csr",
        "-CA",
        base / "agent-issuer.crt",
        "-CAkey",
        base / "client.key",
        "-days",
        "2",
        "-set_serial",
        "123456",
        "-extfile",
        base / "leaf.ext",
        "-out",
        base / "leaf.crt",
        capture_output=True,
    )
    fixture(
        "UPDATE ops.device_credentials SET issuer_serial='1E240',expires_at=now()+interval '2 days'"
    )
    time.sleep(1.5)

    def connect(cert, keyfile):
        ctx = ssl.create_default_context(cafile=str(base / "issuer.crt"))
        ctx.load_cert_chain(cert, keyfile)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        return ctx.wrap_socket(
            socket.create_connection(("127.0.0.1", edge_port), timeout=4),
            server_hostname="127.0.0.1",
        )

    def mqtt_connect(cert, keyfile, client):
        conn = connect(cert, keyfile)
        packet = bytes.fromhex("00044d5154540502001e000024") + client.encode()
        conn.sendall(bytes([16, len(packet)]) + packet)
        return conn

    def rejected(cert, keyfile):
        try:
            with connect(cert, keyfile):
                raise AssertionError("revoked cert accepted")
        except ssl.SSLError as e:
            assert "REVOKED" in e.reason, e

    def assert_closed(conn):
        try:
            assert not conn.recv(1)
        except (ConnectionResetError, ssl.SSLEOFError):
            pass
        conn.close()

    def proof(conn):
        assert conn.recv(256)[0] == 32
        conn.sendall(b"\xc0\0")
        assert conn.recv(2) == b"\xd0\0"

    old = (base / "leaf.crt", base / "leaf.key")
    assert_closed(mqtt_connect(*old, "dev_" + "c" * 32))
    prior = mqtt_connect(*old, dev)
    proof(prior)
    client_env = dict(
        env,
        MQTT_PORT=str(edge_port),
        MQTT_CERT=str(old[0]),
        MQTT_KEY=str(old[1]),
        OPS_AUTO_RENEW="1",
        OPS_DEVICE_ID=dev,
        OPS_IDENTITY_EPOCH="1",
        OPS_DEPLOYMENT_ID=result["deployment_id"],
        OPS_STATE_DIR=str(base / "state"),
    )
    run(agent, "--renew-once", env=client_env, timeout=15)
    assert_closed(prior)
    rejected(*old)
    slot = next((base / "state" / dev / "renewals").glob("*.active"))
    newcert, newkey = json.loads(slot.read_text())
    active = (base / "current.crt", base / "current.key")
    for p, v in zip(active, (newcert, newkey)):
        p.write_bytes(bytes(v))
    slot.rename(slot.with_name("staged"))
    run(agent, "--renew-once", env=client_env, timeout=15)
    assert slot.exists()
    run(agent, "--renew-once", env=client_env, timeout=15)
    fresh = mqtt_connect(*active, dev)
    proof(fresh)
    fresh.close()
    print(
        "PASS: old key retired, certificate proof, session closed, commit replay and renewal not yet due",
        flush=True,
    )
    proc = start(agent, env=client_env)
    demo.wait_for(lambda: api(path)["link"] == "online", 25)
    demo.stop(proc)
    fresh = mqtt_connect(*active, dev)
    proof(fresh)
    fixture("""UPDATE ops.device_credentials SET state='revoked',revoked_at=now();
      UPDATE ops.devices SET state='disabled';
      INSERT INTO ops.device_changes(org_id,device_id,change_id,kind,state,details)
        SELECT org_id,device_id,'case_1','disable','pending','{}' FROM ops.devices;""")
    assert_closed(fresh)
    rejected(*active)
    demo.wait_for(lambda: api("/device-changes/case_1")["state"] == "confirmed", 12)
    from cryptography.hazmat.primitives.serialization import load_der_public_key

    statement_result = run(
        "psql",
        "-XAt",
        "-h",
        base,
        "-U",
        "ops",
        "-d",
        "postgres",
        "-c",
        "select details from ops.device_changes where change_id='case_1'",
        capture_output=True,
    )
    signed = json.loads(statement_result.stdout)
    load_der_public_key((base / "edge.der").read_bytes()).verify(
        base64.b64decode(signed["signature"]), signed["statement"].encode()
    )
    print("PASS: signed broker confirmation")
    print(
        "PASS: broker revocation cuts existing session and rejects new TLS handshake",
        flush=True,
    )
    if contracts:
        print("PASS: OpenAPI responses", len(contracts[1]), "status cases")
    print(
        "PASS: package authentication, expiry, revoke, duplicate, inactive issuer, version, platform, CSR, race, recovery, public broker + heartbeat",
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-contracts", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    demo.prepare_tools()
    with (
        tempfile.TemporaryDirectory(dir=demo.temp_parent()) as d,
        contextlib.ExitStack() as stack,
    ):
        exercise(
            Path(d),
            stack,
            demo.BIN / "ops-server",
            demo.BIN / "ops-agent",
            demo.contract_checker() if args.check_contracts else None,
        )
