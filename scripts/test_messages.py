"""Disposable preview only. Both chat robot and SMTP listeners bind to loopback."""
import base64
import email
import email.policy
import hashlib
import hmac
import http.server
import json
import secrets
import socketserver
import threading
import urllib.parse

from management import stamp


def fixture(root, stack, env):
    assert root.name.startswith("ops-demo-") and env["OPS_CONSOLE_ORIGIN"].startswith("http://127.0.0.1:")
    received = {"wecom": [], "dingtalk": [], "email": [], "mode": "ok"}

    class Robot(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert self.headers["Idempotency-Key"] and payload["msgtype"] == "text"
            url = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(url.query)
            if url.path == "/robot/send":
                assert query["access_token"] == ["demo-ding-only"]
                tag = hmac.digest(b"SECdemo-only", (query["timestamp"][0] + "\nSECdemo-only").encode(), "sha256")
                assert query["sign"] == [base64.b64encode(tag).decode()]
                key = "dingtalk"
            else:
                assert url.path == "/cgi-bin/webhook/send" and query["key"] == ["demo-wecom-only"]
                key = "wecom"
            received[key].append(payload["text"]["content"])
            self.send_response(200)
            self.end_headers()
            self.wfile.write({"ok": b'{"errcode":0}', "deny": b'{"errcode":93000}',
                              "limit": b'{"errcode":45009}', "unclear": b'{}'}[received["mode"]])

    class Mail(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"220 localhost ESMTP\r\n")
            while line := self.rfile.readline():
                if line.startswith(b"DATA"):
                    self.wfile.write(b"354 send\r\n")
                    msg = b"".join(iter(self.rfile.readline, b".\r\n"))
                    received["email"].append(email.message_from_bytes(msg, policy=email.policy.default).get_content())
                if line.startswith(b"QUIT"):
                    self.wfile.write(b"221 done\r\n")
                    break
                self.wfile.write(b"250 OK\r\n")

    ports = []
    for server, handler in [(http.server.ThreadingHTTPServer, Robot), (socketserver.ThreadingTCPServer, Mail)]:
        service = stack.enter_context(server(("127.0.0.1", 0), handler))
        ports.append(service.server_address[1])
        threading.Thread(target=service.serve_forever, daemon=True).start()
        stack.callback(service.shutdown)
    key = root / "notice.key"
    key.write_bytes(base64.b64encode(secrets.token_bytes(32)))
    key.chmod(0o600)
    env.update(OPS_NOTICE_KEY_FILE=str(key), OPS_NOTICE_FIXTURE_PORTS=json.dumps(ports))
    return received


def exercise(m, dev, sinks):
    assert m.root.name.startswith("ops-demo-")
    a, r, duty = m.admin, m.reviewer, m.login("duty")

    def sql(stmt):
        return m.run("psql", "-XqAt", "-h", m.root, "-U", "ops", "-d", "postgres",
                     "-v", "ON_ERROR_STOP=1", "-c", stmt, capture_output=True).stdout.strip()

    def call(body=None, who=a, **kw):
        return m.api("/messages", body, who=who, **kw)

    def wait_job(job, status):
        m.wait(lambda: any(j["id"] == job and j["status"] == status for j in call()["jobs"]), 24)

    def mail(who, phase):
        return next((v for v in call(who=who)["mail"] if v["phase"] == phase), None)

    destinations = [dict(kind="wecom", url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo-wecom-only"),
        dict(kind="dingtalk", url="https://oapi.dingtalk.com/robot/send?access_token=demo-ding-only", secret="SECdemo-only"),
        dict(kind="email", host="smtp.qq.com", port=465, user="test@example.invalid",
             password="demo-mail-only", to="qa@example.invalid", **{"from": "test@example.invalid"})]
    assert "channels" not in call(who=duty) and "channels" not in call(who=1)
    create = dict(action="channel", name="测试", destination=destinations[0])
    call(create, who=duty, status=403)
    call(dict(create, destination=dict(kind="wecom", url="https://example.invalid/")), status=422)
    call(dict(create, destination=dict(destinations[-1], host="192.0.2.1")), status=422)
    channels, tests = [], []
    for dest in destinations:
        body = dict(create, name=dest["kind"], destination=dest)
        cid = call(body, key="create-"+dest["kind"])["id"]
        assert cid == call(body, key="create-"+dest["kind"])["id"]
        channels.append(cid)
        tests.append(call(dict(action="test", id=cid, version=1))["id"])
    for test in tests:
        wait_job(test, "submitted")
    assert all(len(sinks[d["kind"]]) == 1 for d in destinations)
    assert all(c["verified"] and not c["enabled"] for c in call()["channels"])
    serialized = json.dumps(call()) + sql("SELECT details FROM ops.audit_log WHERE action='notice_change'")
    assert not any(word in serialized for word in ("demo-mail-only", "SECdemo-only", "demo-wecom", "example.invalid", "sealed"))
    print("PASS encrypted credentials, scoped API, known hosts, WeCom, signed DingTalk and SMTP preview", flush=True)
    cfg = dict(action="policy", version=1, enabled=True, critical_only=False,
               topics=["alert", "missed", "transfer", "approval", "handover"])
    call(dict(cfg, id=channels[0], group_id="north"), status=422)
    for i in channels:
        call(dict(cfg, id=i))
    call(dict(cfg, id=channels[0]), status=412)

    def shift(mode, who=a, **data):
        return m.api("/patrols", dict(action="duty", shift=dict(mode=mode, **data)), who=who)["id"]
    sid = shift("start", devices=[dev], minutes=5)
    sql(f"UPDATE ops.patrol_shifts SET started=now()-interval '90 seconds',due=now() WHERE id='{sid}'")
    m.wait(lambda: mail(a, "overdue"), 20)
    m.wait(lambda: all(any("漏巡" in v for v in sinks[k]) for k in ["wecom","dingtalk","email"]), 24)
    m.api("/messages", dict(action="read",id=mail(a, "overdue")["message"]),who=duty,status=404)
    shift("finish", id=sid, version=1, recipient="duty", note="handover-PRIVATE")
    m.wait(lambda: mail(duty, "offered"), 16)
    call(dict(action="read", id=mail(duty,"offered")["message"]),who=duty)
    assert mail(duty,"offered")["read"]
    m.wait(lambda: any("交班待签收" in v for v in sinks["wecom"]), 24)
    shift("accept", who=duty, id=sid, version=2, minutes=60)
    assert not mail(duty,"offered")
    m.wait(lambda: mail(a,"accepted"), 16)
    assert sql("SELECT count(*) FROM ops.notice_events WHERE topic='missed'")=="1"
    print("PASS one missed reminder, personal read, handover and receipt", flush=True)
    req=dict(action="bind_role",targets=[],ticket="MSG-001",reason="approval-PRIVATE",
        redeem_by=stamp(600),authorized_until=stamp(1800),parameters=dict(user_id="observer",role="operator",
        scope={"scope":"group","group_id":"north"}, valid_from=stamp(-30),valid_until=stamp(3600)))
    ap=m.api("/approvals",req,who=a,status=201)["approval_id"]
    m.wait(lambda: mail(r,"pending"), 16)
    assert mail(r,"pending")["ref"]==ap and not mail(a,"pending")
    m.wait(lambda: any("待独立审批" in v for v in sinks["dingtalk"]), 24)
    m.api("/approvals/"+ap+"/decision",dict(decision="deny",reason="隔离复核"),who=r,etag=1)
    m.wait(lambda: mail(a,"denied"), 16)
    assert not mail(r,"pending")
    sql(f"""INSERT INTO ops.alert_instances(org_id,alert_id,device_id,rule_id,rule_version,severity,fired_at,dimension)
        VALUES('org_01','msg_alert','{dev}','cpu_high',1,'critical',now(),'notification-test');
        INSERT INTO ops.alert_events VALUES('org_01','msg_alert',1,'fired',now(),'{{}}');""")
    m.api("/alerts/msg_alert/ack",{"note":"ack-PRIVATE"},who=a,etag=1)
    case=next(c for c in m.api("/incidents",who=a)["items"] if c["alert_id"]=="msg_alert")
    m.api("/incidents/"+case["id"],dict(action="transfer",recipient="duty",note="transfer-PRIVATE"),who=a,etag=case["version"])
    m.wait(lambda: mail(duty,"incident"), 20)
    m.wait(lambda: all(any("故障工单转派" in v for v in sinks[k]) for k in ["wecom","dingtalk","email"]), 42)
    assert "PRIVATE" not in str(sinks)
    m.wait(lambda: all(any("设备告警" in v for v in sinks[k]) for k in ["wecom","dingtalk","email"]),20)
    sql("""UPDATE ops.alert_instances SET recovered_at=now(),version=version+1 WHERE alert_id='msg_alert';
        INSERT INTO ops.alert_events SELECT org_id,alert_id,version,'recovered',now(),'{}'
        FROM ops.alert_instances WHERE alert_id='msg_alert'""")
    m.wait(lambda: all(any("告警恢复" in v for v in sinks[k]) for k in ["wecom","dingtalk","email"]),24)
    sql(f"""INSERT INTO ops.maintenance_windows(org_id,window_id,device_id,starts_at,ends_at,reason,rule_ids,owner_id)
        VALUES('org_01','msg_quiet','{dev}',now()-interval '2 seconds',now()+interval '5 minutes','test','["cpu_high"]','admin');
        INSERT INTO ops.alert_instances(org_id,alert_id,device_id,rule_id,rule_version,severity,fired_at,dimension)
        VALUES('org_01','msg_hidden','{dev}','cpu_high',1,'critical',now(),'maintenance-test');
        INSERT INTO ops.alert_events VALUES('org_01','msg_hidden',1,'fired',now(),'{{}}')""")
    assert sql("SELECT count(*) FROM ops.notice_events WHERE ref='msg_hidden'")=="0"
    print("PASS recovery delivered to all three channels, maintenance suppressed",flush=True)
    print("PASS independent approval, decision, alarm and incident transfer; private data omitted", flush=True)
    cid=channels[0]
    sinks["mode"]="limit"
    m.wait(lambda: not any(j["status"] in ("sending","queued") for j in call()["jobs"]),24)
    sql("UPDATE ops.notice_jobs SET updated=now()-interval '20 seconds'")
    test=call(dict(action="test",id=cid,version=2))["id"]
    m.wait(lambda: any(j["id"]==test and j["reason"]=="limit" for j in call()["jobs"]),24)
    sinks["mode"]="deny"
    sql(f"UPDATE ops.notice_jobs SET next_at=now() WHERE id='{test}'")
    wait_job(test,"failed")
    sinks["mode"]="ok"
    call(dict(action="retry",id=test))
    wait_job(test,"submitted")
    call(dict(create, id=cid,version=2))
    call(dict(cfg,id=cid,version=3),status=409)
    call(dict(action="archive",id=cid,version=3))
    assert not any(c["id"]==cid for c in call()["channels"])
    print("PASS provider throttling, HTTP 200 rejection, retry, archive",flush=True)
