"""Exercise approval, mTLS delivery and independent MQTT recovery in a disposable lab."""
import base64
from datetime import datetime
import json
import os
import secrets
import socket
import ssl
import time

from cryptography.hazmat.primitives.serialization import load_der_public_key
from demo import port
from distribute import version
from management import stamp


def check_remote_session(m, path):
    api = m.api
    device = api(path)
    target = dict(device_id=device["device_id"], device_version=device["version"], deployment_id=device["deployment_id"])
    end = stamp(900)
    body = dict(action="remote_session", targets=[target], ticket="QA", reason="diagnostics",
                parameters=dict(purpose="diagnose"), redeem_by=end, authorized_until=end)
    api("/approvals", dict(body, authorized_until=stamp(1800)), status=422)
    api("/approvals", dict(body, parameters={"purpose": "field_stop", "probe": "api", "service": "other"}), status=409)
    api("/approvals", dict(body, parameters={"purpose": "diagnose", "path": "/"}), status=422)
    request = api("/approvals", body, status=201)
    key = request["approval_id"]
    api("/approvals", body, status=409)
    route = "/approvals/" + key
    events = "/remote-sessions/" + key + "/events"
    api(events, who=1, status=404)
    api(events, {"kind": "overview"}, status=409)
    decision = dict(decision="approve", reason="QA")
    api(route+"/decision", decision, etag=1, status=403)
    api(route+"/decision", decision, who=m.reviewer, etag=1)
    api(events, {"kind": "overview"}, who=m.reviewer, status=403)
    api(events, {"kind": "confirm_stop"}, status=403)
    for kind in ("overview", "metrics", "services"):
        record = api(events, {"kind": kind}, key="session-" + kind)
        assert record == api(events, {"kind": kind}, key="session-" + kind)
        assert record["events"][-1]["details"]["kind"] == kind
    api(events, {"kind": "overview"}, key="session-metrics", status=409)
    api(route+"/revoke", dict(reason="end"), who=m.reviewer)
    api(events, {"kind": "overview"}, status=409)
    history = api(events, {"kind": "export"})
    assert history == api(events) and history["session"]["state"] == "revoked"
    assert [e["action"] for e in history["events"]] == [
        "request_approval", "review", "remote_event", "remote_event", "remote_event", "revoke_approval", "remote_export"]
    # Only the disposable demo database. Expire the new, uniquely identified grant.
    approval = api("/approvals", body, status=201)["approval_id"]
    api("/approvals/" + approval + "/decision", decision, who=m.reviewer, etag=1)
    assert len(approval) == 32 and approval.isalnum()
    m.run("psql", "-X", m.env["DATABASE_URL"], "-v", "ON_ERROR_STOP=1", "-c",
          "UPDATE ops.approvals SET redeem_by=now(), authorized_until=now() "
          f"WHERE org_id='org_01' AND action='remote_session' AND approval_id='{approval}'")
    expired = "/remote-sessions/" + approval + "/events"
    api(expired, {"kind": "metrics"}, status=409)
    assert api(expired)["session"]["state"] == "expired"
    print("PASS remote scope, independent review, deduplication, diagnostics, expiry, revocation, export and replay", flush=True)


def exercise(m, path, env, service, start, binary):
    root, api = m.root, m.api
    assert str(root) in m.env["DATABASE_URL"] and m.env["OPS_ORG_ID"] == "org_01"
    # This fixture was provisioned locally instead of using the public activation endpoint.
    m.run("psql", "-X", m.env["DATABASE_URL"], "-v", "ON_ERROR_STOP=1", "-c",
          """UPDATE ops.device_changes SET details=details||'{"source":"activation"}'::jsonb WHERE kind='enroll'""")
    m.run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", root / "key.pem")
    m.run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", root / "key.pem", "-out", root / "key.der", "-outform", "DER")
    m.run("openssl", "pkey", "-in", root / "key.pem", "-pubout", "-outform", "DER", "-out", root / "permit.der")
    pin = load_der_public_key((root / "permit.der").read_bytes())
    edge_port = port()
    edge = start(m.server, "device-edge", env=dict(m.env, OPS_UPDATE_SIGNER=str(root/"key.der"),
                 OPS_RELEASE_PUBLIC_KEY=str(root/"permit.der"), OPS_DEVICE_CA=str(root/"ca.crt"),
                 OPS_EDGE_CERT=str(root/"broker.crt"), OPS_EDGE_KEY=str(root/"broker.key"),
                 OPS_EDGE_LISTEN=f"127.0.0.1:{edge_port}", OPS_EDGE_SOCKET=str(root/"unused"),
                 OPS_ISSUER_SOCKET=str(root/"issuer")))
    dev = env["OPS_DEVICE_ID"]
    tls = ssl.create_default_context(cafile=env["MQTT_CA"])
    tls.set_alpn_protocols(["ops-repair/1"])
    tls.load_cert_chain(env["MQTT_CERT"], env["MQTT_KEY"])

    # Separate device-channel client allows controlled duplicate packets and lost receipts.
    def poll(report=None, restart=True, native=None):
        assert edge.poll() is None
        req = dict(nonce=secrets.token_hex(16), deployment=env["OPS_DEPLOYMENT_ID"],
                   version=version(), probes={"api": restart}, report=report)
        if native is not None:
            req.update(native={"api":native}, probes={"api":False})
        with socket.create_connection(("127.0.0.1", edge_port), timeout=5) as sock:
            with tls.wrap_socket(sock, server_hostname="127.0.0.1") as stream:
                assert stream.selected_alpn_protocol() == "ops-repair/1"
                stream.sendall(json.dumps(req).encode()+b"\n")
                wrapper = json.loads(stream.makefile("rb").readline(16384))
        pin.verify(base64.b64decode(wrapper["signature"]), wrapper["payload"].encode())
        r = json.loads(wrapper["payload"])
        assert r["nonce"] == req["nonce"] and r["deployment"] == req["deployment"] and r["device"] == dev
        assert r["ack"] == (report and report["id"])
        return r["job"]

    api("/workflow/routes/north", {"recipient": "admin", "enabled": True, "version": 0})
    service.healthy = False
    probes = json.dumps({"api": f"http://127.0.0.1:{service.server_port}/health"})
    agent = start(binary/"ops-agent", env=dict(env, OPS_PROBES=probes))
    m.wait(lambda: api(path)["health"] == "unhealthy" and api(path)["freshness"] == "fresh", 100)
    check_remote_session(m, path)
    assert poll(restart=False) is None
    draft = dict(device_id=dev, probe="api", name="QA", action="restart", enabled=True, version=0)
    api("/remediation", draft, who=2, status=403)
    api("/remediation", draft, status=409)
    assert poll() is None
    api("/remediation", dict(draft, action="other"), status=422)
    result = api("/remediation", draft, key="create-plan")
    assert api("/remediation", draft, key="create-plan") == result
    api("/remediation", dict(draft, plan_id=result["plan_id"]), status=412)
    assert api("/remediation")["items"][0]["ready"]
    assert not api("/remediation", who=1)["items"]
    m.wait(lambda: api("/workflow")["inbox"], 90)
    event = api("/workflow")["inbox"][0]
    assert event["kind"] == "fired" and event["rule"] == "service_down"
    api("/alerts/"+event["alert_id"]+"/ack", {"note":"QA"}, etag=event["version"])

    def case():
        return api("/incidents")["items"][0]

    def approve(plan):
        snapshot = {k: plan[k] for k in ("plan_id", "version", "name", "probe", "action")}
        if plan.get("service"):
            snapshot["service"] = plan["service"]
        params = dict(incident_id=case()["id"], version=case()["version"], plan="QA", automatic=snapshot)
        return m.approve("remediation", params, path)["approval_id"]

    def expire(state):
        # Only the throwaway test database. Advance the task deadline, never the process clock.
        assert state in ("queued", "issued")
        m.run("psql", "-X", m.env["DATABASE_URL"], "-v", "ON_ERROR_STOP=1", "-c",
              "UPDATE ops.remediation_jobs SET deadline=now() WHERE state='" + state + "'")
        m.wait(lambda: case()["job"]["state"] != state, 15)

    approve(result)
    edit = dict(draft, plan_id=result["plan_id"], enabled=False, version=result["version"])
    disabled = api("/remediation", edit)
    assert poll() is None and case()["job"]["state"] == "skipped"
    result = api("/remediation", dict(edit, enabled=True, version=disabled["version"]))
    approve(result)
    expire("queued")
    assert poll() is None and case()["job"]["state"] == "skipped"

    missing = approve(result)
    assert poll()["id"] == missing
    expire("issued")
    assert case()["job"]["state"] == "unconfirmed"
    late = dict(id=missing, outcome="accepted", http=None, elapsed_ms=7)
    assert poll(late) is None and case()["job"]["state"] == "unconfirmed"
    ticket = "/incidents/" + case()["id"]
    api(ticket, dict(action="finish", note="QA"), etag=case()["version"], status=409)
    assert api(ticket, dict(action="failed", note="QA"), etag=case()["version"])["state"] == "assigned"

    refusal = approve(result)
    assert poll()["id"] == refusal
    refused = dict(id=refusal, outcome="refused", http=None, elapsed_ms=3)
    assert poll(refused) is None and case()["job"]["state"] == "failed"
    print("PASS disabled plan, expired pickup, missing and late receipts, manual reconciliation, refusal", flush=True)
    unit = dict(service="ops-qa.service", manager="systemd", state="stopped", pid=None,
                start=True, restart=False, has_probe=True, blocked=None)
    assert poll(native=unit) is None
    native_draft = dict(draft, action="service_start", service=unit["service"])
    api("/remediation", dict(native_draft, service="unbound.service"), status=409)
    api("/remediation", dict(native_draft, action="service_restart"), status=409)
    native_plan = api("/remediation", native_draft)
    approve(native_plan)
    assert not poll(native=dict(unit,service="changed.service"))
    assert case()["job"]["state"] == "skipped"
    assert not poll(native=unit)
    key = approve(native_plan)
    cmd = poll(native=unit)
    assert cmd["id"] == key and cmd["service"] == unit["service"] and cmd["action"] == "service_start"
    assert not poll(native=unit)
    evidence = dict(before="stopped",after="stopped",result="denied",prior_pid=None,pid=None)
    assert not poll(dict(id=key,outcome="refused",native=evidence,http=None,elapsed_ms=2),native=unit)
    assert case()["job"]["state"] == "failed"
    assert not poll()
    print("PASS native binding, denied restart, changed mapping, single-use start and denied OS receipt",flush=True)
    # Exercise the same signed exchange with a synthetic SCM receipt and
    # independent, real MQTT health samples. Never call a host service manager.
    scm = os.getenv("OPS_TEST_REMEDIATION") == "native"
    current = None
    if scm:
        current = dict(unit, manager="scm", service="OrdersQA", state="running", pid=777, restart=True)
        assert not poll(native=current)
        result = api("/remediation",dict(native_draft,action="service_restart",service=current["service"]))
    key = approve(result)
    assert case()["job"]["state"] == "queued"
    api("/incidents/"+case()["id"], dict(action="finish",note="QA"), etag=case()["version"], status=409)
    job = poll(native=current)
    assert job["id"] == key and job["probe"] == "api" and job["action"] == result["action"] and job["until"] > time.time()
    assert not poll(native=current)
    report = dict(id=key,outcome="accepted",http=None,elapsed_ms=9)
    if scm:
        assert job["service"] == current["service"]
        current.update(pid=888)
        report.update(native=dict(before="running",after="running",prior_pid=777,pid=888,result="restarted"))
    assert not poll(report, native=current) and not poll(report, native=current)
    assert case()["state"] == "executing" and case()["job"]["state"] == "observing"
    api("/incidents/"+case()["id"],dict(action="close",note="QA"),etag=case()["version"],status=409)
    service.healthy = True
    def verified():
        if scm and time.monotonic() >= verified.next_poll:
            assert not poll(native=current)
            verified.next_poll = time.monotonic() + 10
        return case()["job"]["state"] == "passed"
    verified.next_poll = 0
    m.wait(verified, 195)
    if scm:
        assert case()["job"]["report"]["native"] == report["native"]
        print("PASS simulated SCM restart and independent MQTT verification", flush=True)
    assert case()["job"]["checks"] >= 3
    m.wait(lambda: datetime.fromisoformat(api(path)["heartbeat_at"]) > datetime.fromisoformat(case()["updated"]),65)
    closed = api("/incidents/"+case()["id"], dict(action="close",note="QA"), etag=case()["version"])
    assert closed["state"] == "closed"
    print("PASS API scope, local allowlist, approval, signed mTLS delivery, no replay, real MQTT recovery and close")
    return agent
