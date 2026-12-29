"""Management integration tests for the isolated scripts/demo.py fixture."""

import datetime as dt
import ssl
import subprocess
import time

from revocation import replace_policy


def stamp(seconds):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Management:
    def __init__(self, api, passwords, sessions, run, env, server, root, url, wait):
        self.api, self.passwords, self.sessions = api, passwords, sessions
        self.run, self.env, self.server, self.root = run, env, server, root
        self.url, self.wait = url, wait

    def login(self, user):
        args = {"org_id": "org_01", "user_id": user, "password": self.passwords[user]}
        result = self.api("/auth/login", args, who=None, origin=self.url)
        who = len(self.sessions) - 1
        assert self.api("/auth/session", who=who)["csrf"] == result["csrf"]
        return who

    def approve(self, action, parameters, path=None):
        api = self.api
        targets = []
        for item in path if isinstance(path, list) else ([path] if path else []):
            d = api(item)
            target = {"device_id": d["device_id"], "device_version": d["version"]}
            if d.get("deployment_id"):
                target["deployment_id"] = d["deployment_id"]
            targets.append(target)
        body = {
            "action": action,
            "targets": targets,
            "ticket": "LOCAL-001",
            "reason": "隔离环境验收",
            "redeem_by": stamp(1800),
            "authorized_until": stamp(3600),
            "parameters": parameters,
        }
        request = api("/approvals", body, who=self.admin, status=201)
        key = request["approval_id"]
        route = "/approvals/" + key
        assert api(route, who=self.reviewer)["state"] == "pending"
        decision = {"decision": "approve", "reason": "核对通过"}
        api(route + "/decision", decision, who=self.admin, etag=1, status=403)
        approved = api(route + "/decision", decision, who=self.reviewer, etag=1)
        assert approved["state"] == "approved" and approved["review_note"] == decision["reason"]
        assert api(route, who=self.admin)["review_note"] == decision["reason"]
        return dict(**parameters, approval_id=key)

    def accounts(self, path, register):
        api = self.api
        args = {"org_id": "org_01", "user_id": "admin", "password": "incorrect-test-value"}
        api("/auth/login", args, who=None, status=401)
        api("/auth/login", args, who=None, origin="https://invalid.example", status=403)
        self.admin = self.login("admin")
        self.reviewer = self.login("review")
        viewer = self.login("observer")
        api("/auth/logout", {}, who=viewer)
        api("/me", who=viewer, status=401)
        viewer = self.login("observer")
        self.run(
            self.server,
            "passwd",
            input=self.passwords["observer"],
            env=dict(self.env, OPS_USER_ID="observer"),
        )
        api("/me", who=viewer, status=401)
        group = {"group_id": "south", "name": "南区机房"}
        api("/device-groups", group, who=self.admin, csrf=False, status=403)
        api("/device-groups", group, who=self.admin, key="new-group", status=201)
        assert api("/device-groups", group, who=self.admin, key="new-group") == group
        grant = {
            "user_id": "duty",
            "role": "operator",
            "scope": {"scope": "group", "group_id": "north"},
            "valid_from": stamp(-5),
            "valid_until": stamp(86400),
        }
        approved = self.approve("bind_role", grant)
        api("/role-bindings", dict(approved, role="device_admin"), who=self.admin, status=403)
        assigned = api("/role-bindings", approved, who=self.admin, status=201)
        applied = api("/approvals/" + approved["approval_id"], who=self.admin)
        assert applied["consumed"] and applied["result_id"] == assigned["binding_id"]
        api("/role-bindings", approved, who=self.admin, status=409)
        assert any(
            x["binding_id"] == assigned["binding_id"] for x in api("/role-bindings", who=self.admin)["items"]
        )
        duty = self.login("duty")
        assert api(path, who=duty)["group_id"] == "north"
        api("/devices", register, who=duty, status=403)
        api("/role-bindings", who=duty, status=403)
        api("/role-bindings/" + assigned["binding_id"] + "/revoke", {"reason": "验证撤销"}, who=self.admin)
        api(path, who=duty, status=401)
        api("/role-bindings", self.approve("bind_role", grant), who=self.admin, status=201)
        self.duty = self.login("duty")
        assert len(api("/device-groups", who=self.duty)["items"]) == 1
        print(
            "PASS login, CSRF, logout, role scopes, independent review, parameter binding, one-use and revoke",
            flush=True,
        )

    def rotation(self, main_path, register, mqtt, broker, identity, start, stop, binaries, ready):
        api, root = self.api, self.root
        asset = dict(register, asset_code="edge-02", name="南区采集节点")
        row = api("/devices", asset, status=201)
        dev = row["device_id"]
        path = "/devices/" + dev
        api(path, {"site": "南区"}, method="PATCH", version=3, status=412)
        assert api(path, {"site": "南区"}, method="PATCH", version=1)["version"] == 2
        api(path, who=self.duty)
        move = self.approve("move_group", {"group_id": "south", "reason": "迁入南区"}, path)
        change = api(
            path + "/transitions", dict(move, action="move_group"), who=self.admin, version=2, status=202
        )
        api(path, who=self.duty, status=404)
        api("/device-changes/" + change["change_id"], who=self.duty, status=404)
        assert [v["device_id"] for v in api("/devices", who=self.duty)["items"]] == [main_path.split("/")[-1]]
        for kind in ["events", "metrics"]:
            api(path + "/" + kind + "?from=" + stamp(-60) + "&to=" + stamp(1), who=self.duty, status=404)

        def serial(creds):
            return (
                self.run(
                    "openssl", "x509", "-in", creds["MQTT_CERT"], "-serial", "-noout", capture_output=True
                )
                .stdout.strip()
                .split("=")[1]
            )

        old = identity(root, dev)
        new = identity(root, dev + ".e2")
        state = root / "rotation"
        cfg = {"OPS_DEVICE_ID": dev, "OPS_DEPLOYMENT_ID": "south_test", "OPS_STATE_DIR": str(state)}
        env = {**self.env, **cfg, "OPS_TARGET": register["target"]}
        self.run(
            self.server,
            "provision",
            env=dict(env, OPS_CERT_SERIAL=serial(old), OPS_CERT_EXPIRES=stamp(3600)),
        )
        api(path + "/transitions", {"action": "enroll", "reason": "测试登记"}, version=3, status=202)
        agent = start(binaries / "ops-agent", env={**mqtt, **old, **cfg})
        self.wait(lambda: api(path)["link"] == "online", 65)
        issued = self.run(
            "openssl", "x509", "-in", new["MQTT_CERT"], "-noout", "-startdate", capture_output=True
        )
        not_before = ssl.cert_time_to_seconds(issued.stdout.strip().split("=", 1)[1])
        self.wait(lambda: time.time() >= not_before, 20)
        self.run(self.server, "stage", env=dict(env, OPS_NEW_CERT=new["MQTT_CERT"]))
        certs = path + "/credentials"
        assert [c["state"] for c in api(certs)["items"]] == ["staged", "active"]
        body = self.approve("rotate", {"reason": "测试证书轮换"}, path)
        changed = api(path + "/rotations", body, who=self.admin, version=5, status=202)
        assert api(path)["link"] == "unknown" and changed["state"] == "pending"
        assert [c["state"] for c in api(certs)["items"]] == ["staged", "revoked"]
        broker, proof = replace_policy(
            self, main_path.split("/")[-1], dev, changed["change_id"], 1, old, new, broker, mqtt, start, stop
        )
        stop(agent)
        confirm = dict(env, **proof, OPS_CERT_SERIAL=serial(new))
        for wrong in [
            dict(confirm, OPS_BROKER_ISSUER=new["MQTT_CERT"]),
            dict(confirm, OPS_CERT_SERIAL=serial(old)),
            dict(confirm, OPS_BROKER_SIGNATURE=proof["OPS_BROKER_PUBLIC_KEY"]),
        ]:
            try:
                self.run(self.server, "confirm", env=wrong, capture_output=True)
            except subprocess.CalledProcessError:
                assert api(path)["state"] == "quarantined" and api(certs)["items"][0]["state"] == "staged"
            else:
                raise AssertionError("mismatched broker confirmation accepted")
        self.run(self.server, "confirm", env=confirm)
        self.wait(lambda: api(main_path)["state"] == "enabled", 20)
        # Old certificate cannot publish to the new epoch even if an Agent selects epoch 2.
        probe = start(
            binaries / "ops-agent",
            env={**mqtt, **old, **cfg, "OPS_IDENTITY_EPOCH": "2", "OPS_STATE_DIR": str(root / "wrong")},
        )
        self.wait(
            lambda: (
                (root / "wrong" / dev / "2" / "connection.seq").exists()
                and int((root / "wrong" / dev / "2" / "connection.seq").read_text()) >= 2
            ),
            25,
        )
        stop(probe)
        assert api(path)["link"] == "unknown"
        current = start(binaries / "ops-agent", env={**mqtt, **new, **cfg, "OPS_IDENTITY_EPOCH": "2"})
        self.wait(lambda: api(path)["link"] == "online", 65)
        revoked = api(
            path + "/transitions",
            {"action": "quarantine", "reason": "验证紧急吊销"},
            who=self.admin,
            status=202,
        )
        assert api(path)["state"] == "quarantined" and api(path)["link"] == "unknown"

        def sql(query):
            return self.run(
                "psql", "-X", "-h", root, "-U", "ops", "-d", "postgres", "-qAtc", query,
                capture_output=True, timeout=5,
            ).stdout.strip()

        previous = int(sql("SELECT epoch FROM ops.ingest_lease"))
        broker, proof = replace_policy(
            self, main_path.split("/")[-1], dev, revoked["change_id"], 2, new, None, broker, mqtt, start, stop
        )
        stop(current)
        self.run(self.server, "confirm", env=dict(env, **proof))

        def resubscribed():
            # Poll the same pooled readiness check as startup. Reject an old
            # subscription still visible just after the broker was stopped.
            if not ready():
                return False
            count, epoch = sql("SELECT count(*),max(epoch) FROM ops.active_ingest").split("|")
            return count == "1" and int(epoch) > previous

        try:
            self.wait(resubscribed, 25)
        except TimeoutError as error:
            state = sql("SELECT epoch,frozen,subscribed_at,expires_at,clock_timestamp() FROM ops.ingest_lease")
            raise TimeoutError(
                f"MQTT not ready after epoch {previous}: epoch|frozen|subscribed|expires|now={state}"
            ) from error
        assert all("removal_confirmed_at" in c for c in api(certs)["items"])
        print(
            "PASS group isolation, epoch 1 -> 2, real CRL rejection, connection drain and signed broker confirmation",
            flush=True,
        )

        return broker

    def ack(self, path):
        api = self.api
        before = api(path, who=self.duty)
        assert before["state"] == "firing"
        note = {"note": "已接手，正在检查 HTTP 服务"}
        api(path + "/ack", note, who=2, etag=1, status=403)
        api(path + "/ack", note, who=self.duty, etag=2, status=412)
        result = api(path + "/ack", note, who=self.duty, etag=1, key="first-ack")
        assert result["state"] == "firing" and result["ack_by"] == "duty" and result["version"] == 2
        assert api(path + "/ack", note, who=self.duty, etag=1, key="first-ack") == result
        api(path + "/ack", note, who=self.duty, etag=2, status=409)
        assert api(path + "/timeline")["items"][-1]["summary"] == note["note"]
        print("PASS acknowledgment, actor, version checks, idempotency and timeline", flush=True)

    def maintenance(self, path, service):
        api = self.api

        def create(seconds=90):
            body = {
                "device_id": path.split("/")[-1],
                "rule_ids": ["service_down"],
                "starts_at": stamp(-2),
                "ends_at": stamp(seconds),
                "reason": "例行演练",
            }
            payload = self.approve("maintenance_window", body, path)
            api("/maintenance-windows", dict(payload, rule_ids=["cpu_high"]), who=self.admin, status=403)
            w = api("/maintenance-windows", payload, who=self.admin, status=201)
            assert api("/maintenance-windows?device_id=" + body["device_id"])["items"][0] == w
            return "/maintenance-windows/" + w["window_id"] + "/cancel"

        def check_suppression():
            service.healthy = False
            self.wait(lambda: api(path)["health"] == "unhealthy", 16)
            time.sleep(2)
            assert len(service.received) == 3
            assert api("/alerts")["items"][0]["state"] == "firing"

        first = create()
        check_suppression()
        service.healthy = True
        self.wait(lambda: api(path)["health"] == "healthy", 16)
        assert api("/alerts")["items"][0]["notification"]["status"] == "cancelled"
        api(first, {"reason": "提前结束"}, who=self.admin)
        second = create()
        check_suppression()
        api(second, {"reason": "提前结束"}, who=self.admin)
        self.wait(lambda: len(service.received) == 4)
        assert service.received[-1]["kind"] == "fired"
        service.healthy = True
        self.wait(lambda: len(service.received) == 5, 18)
        assert service.received[-1]["kind"] == "recovered"
        create(16)
        service.healthy = False
        self.wait(lambda: api(path)["health"] == "unhealthy", 12)
        assert len(service.received) == 5
        self.wait(lambda: len(service.received) == 6, 22)
        assert service.received[-1]["kind"] == "fired"
        service.healthy = True
        self.wait(lambda: len(service.received) == 7, 18)
        assert service.received[-1]["kind"] == "recovered"
        print("PASS maintenance suppression, cancellation, natural expiry and recovery", flush=True)
