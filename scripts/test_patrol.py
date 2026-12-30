"""Dispatch exclusively from the disposable, loopback demo with its real local Agent."""
import datetime


def exercise(manager, dev):
    assert manager.root.name.startswith("ops-demo-")
    api, admin = manager.api, manager.admin
    viewer = manager.login("observer")

    def sql(stmt):
        manager.run("psql", "-Xq", "-h", manager.root, "-U", "ops", "-d", "postgres",
                    "-v", "ON_ERROR_STOP=1", "-c", stmt)

    def send(data=None, path="/patrols", **kw):
        return api(path, data, who=admin, **kw)

    def report(key):
        route = "/patrols/" + key
        manager.wait(lambda: send(path=route)["finished"] is not None, 25)
        return send(path=route)

    def finding(kind="heartbeat"):
        return next(i for i in send()["issues"] if i["kind"] == kind and i["device_id"] == dev and not i["closed"])

    def action(mode, status=200):
        f = finding()
        return send(dict(action="finding", id=f["id"], mode=mode, version=f["version"], note="隔离验收"), status=status)

    path = "/devices/" + dev
    start = dict(action="start", devices=[dev, "patrol_empty"], template="daily", version=1)
    api("/patrols", who=None, status=401)
    api("/patrols", start, who=viewer, status=403)
    send(dict(start, devices=[dev, dev]), status=403)
    send(dict(start, devices=[dev, "nonexistent"]), status=403)
    result = send(start, key="lab-batch")
    assert send(start, key="lab-batch")["id"] == result["id"]
    batch = report(result["id"])
    assert len(batch["items"]) == 2
    assert next(x for x in batch["items"] if x["device_id"] == "patrol_empty")["status"] == "unknown"
    assert api("/patrols", who=1)["runs"] == []
    api("/patrols/"+result["id"], who=1, status=404)
    assert send({}, "/patrols/"+result["id"]+"/export") == batch
    print("PASS batch, idempotent replay, access boundaries, missing evidence, report export", flush=True)
    rules = dict(checks=["heartbeat"], severity="warning", cpu=85, memory=85, windows=2, heartbeat=12)
    create = dict(action="template", name="隔离心跳时效", rules=rules)
    send(dict(create, rules=dict(rules, checks=["unsupported"])), status=422)
    template = send(create)["id"]
    cfg = dict(devices=[dev], template=template, version=1)
    plan = send(dict(cfg, action="plan", name="定时验证", schedule="every:1"))["id"]
    send(dict(create, id=template, version=1, rules=dict(rules, heartbeat=80)))
    send(dict(cfg, action="start"), status=412)
    def due():
        sql(f"UPDATE ops.patrol_plans SET next_at=now()-interval '10 seconds' WHERE id='{plan}'")
    def scheduled():
        return next((r for r in send()["runs"] if r["source"] == "scheduled"), None)
    # Let the first real heartbeat age without predating the broker subscription.
    def age():
        latest = api(path)
        if latest["link"] != "online":
            return -1
        # Compare with the service's clock, just like the report and recheck do.
        def stamp(value):
            return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (stamp(send(path="/duty-board")["now"]) - stamp(latest["heartbeat_at"])).total_seconds()
    manager.wait(lambda: 16<=age()<=21, 80)
    due()
    manager.wait(lambda: scheduled() is not None, 15)
    first = report(scheduled()["id"])
    assert first["template"]["version"] == 1
    assert first["items"][0]["status"] == "warning", first
    action("claim")
    action("close", 409)
    action("claim", 409)
    manager.wait(lambda: 0<=age()<4, 70)
    assert report(action("recheck")["id"])["items"][0]["status"] == "normal"
    assert finding()["verified_run"]
    action("close")
    assert send(path="/patrols/"+first["id"]) == first
    assert any(i["closed"] and i["owner"]=="admin" for i in send()["issues"])
    print("PASS template version pinning, scheduling, finding, claim, blocked premature closure, recheck and close", flush=True)
    # A real alert in the lab is acknowledged through the existing workflow.
    sql(f"""INSERT INTO ops.alert_instances(org_id,alert_id,device_id,rule_id,rule_version,severity,fired_at)
        VALUES('org_01','lab_patrol_alert','{dev}','cpu_high',1,'warning',now());
        INSERT INTO ops.alert_events VALUES('org_01','lab_patrol_alert',1,'fired',now(),'{{}}');""")
    alerts = dict(action="start", devices=[dev], template="business", version=1)
    report(send(alerts)["id"])
    issue = finding("alerts")
    assert issue["alert_id"] == "lab_patrol_alert"
    send(dict(action="finding", id=issue["id"], version=issue["version"], mode="claim", note="必须接手原告警"), status=409)
    api("/alerts/lab_patrol_alert/ack", {"note":"巡视关联"}, who=admin, etag=1)
    report(send(alerts)["id"])
    again = finding("alerts")
    assert again["id"] == issue["id"] and again["incident"]
    assert len([i for i in send(path="/incidents")["items"] if i["alert_id"] == "lab_patrol_alert"]) == 1
    print("PASS repeated finding is merged, real alert reuses original incident", flush=True)
    sql("UPDATE ops.alert_instances SET recovered_at=now() WHERE alert_id='lab_patrol_alert'")
    # Queue a pinned task for a deployment that has already changed.
    sql(f"""INSERT INTO ops.patrol_runs(org_id,id,owner,source,template)
       SELECT org_id,'lab_stale',owner,'manual',template FROM ops.patrol_runs WHERE id='{first["id"]}';
       INSERT INTO ops.patrol_items(org_id,run_id,device_id,asset,deployment)
       VALUES('org_01','lab_stale','{dev}','pump-01','old');""")
    failed = report("lab_stale")
    assert failed["items"][0]["status"] == "failed"
    retry = report(send(dict(action="repeat",id="lab_stale",mode="failed"))["id"])
    assert retry["items"][0]["status"] != "failed" and report("lab_stale") == failed
    print("PASS interrupted queue, changed deployment refused, retry preserves original",flush=True)

    def current_plan():
        return next(p for p in send()["plans"] if p["id"] == plan)
    for mode in ("pause", "resume"):
        send(dict(action="schedule", id=plan, version=current_plan()["version"], mode=mode))
        assert current_plan()["state"] == ("active" if mode=="resume" else "paused")
    sql("UPDATE ops.role_bindings SET revoked_at=now() WHERE user_id='admin' AND role='monitoring_admin' AND org_id='org_01'")
    due()
    manager.wait(lambda: current_plan()["state"]=="blocked", 15)
    assert len([r for r in send()["runs"] if r["source"]=="scheduled"])==1
    assert api(path)["state"]=="enabled"
    print("PASS plan pause, resume, loss of permissions blocks future execution", flush=True)
    # Reuse the lab observer after removing its former org-wide read binding.
    sql(f"""UPDATE ops.role_bindings SET revoked_at=now() WHERE user_id='observer' AND org_id='org_01';
        INSERT INTO ops.role_bindings(org_id,binding_id,user_id,role,scope,device_id,granted_by,valid_from,valid_until)
        SELECT 'org_01',role,'observer',role,'device','{dev}','admin',now(),now()+interval '10 minutes'
        FROM unnest(ARRAY['patrol_manager','patrol_operator']) role""")
    scoped = manager.login("observer")
    roles = api("/me",who=scoped)["roles"]
    assert set(roles)=={"patrol_operator","patrol_manager"}
    assert [r["device_id"] for r in api("/devices",who=scoped)["items"]]==[dev]
    api("/patrols",start,who=scoped,status=403)
    api("/patrols/"+result["id"],who=scoped,status=404)
    personal = api("/patrols",dict(create,name="仅授权设备"),who=scoped)["id"]
    assert not any(t["id"]==personal for t in send()["templates"])
    scoped_cfg=dict(template=personal,version=1,devices=[dev])
    send(dict(scoped_cfg,action="start"),status=404)
    sid=api("/patrols",dict(scoped_cfg,action="plan",name="独立验收",schedule="08:30,17:30"),who=scoped)["id"]
    rid=api("/patrols",dict(action="schedule",id=sid,version=1,mode="run"),who=scoped)["id"]
    report(rid)
    api("/patrols",dict(action="schedule",id=sid,version=1,mode="pause"),who=scoped)
    api("/patrols",dict(action="archive",id=personal,version=1),who=scoped)
    sql("UPDATE ops.role_bindings SET revoked_at=now() WHERE org_id='org_01' AND user_id='observer' AND revoked_at IS NULL")
    api("/patrols",who=scoped,status=403)
    print("PASS independent patrol roles, scope isolation, private template, plan, pause, archive and revocation",flush=True)

    # Wait for the actual Agent's first complete live window after installation.
    manager.wait(lambda: api(path)["freshness"]=="fresh", 95)
    manager.wait(lambda: manager.run("psql","-XqAt","-h",manager.root,"-U","ops","-d","postgres",
        "-c",f"SELECT count(*) FROM ops.metric_windows w JOIN ops.deployments p USING(org_id,device_id) WHERE w.device_id='{dev}' AND w.window_start>=p.started_at AND w.summaries->'cpu_pct'->''->>'slots'='111111'",capture_output=True).stdout.strip()!="0", 85)
    live=report(send(dict(start,devices=[dev]))["id"])["items"][0]["result"]["checks"]
    assert all(live[k]["state"]!="unknown" for k in ("cpu","memory","quality","services","agent","heartbeat")),live
    print("PASS live Agent CPU, memory, queue, service, version and heartbeat",flush=True)
