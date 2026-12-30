"""Duty log and handover regression, on the disposable preview only."""
import time


def exercise(m, dev):
    assert m.root.name.startswith("ops-demo-")
    a, b, v = m.admin, m.login("duty"), m.login("observer")

    def call(who, payload=None, path="/patrols", status=200, **kw):
        return m.api(path, payload, who=who, status=status, **kw)

    def board(who):
        return call(who, path="/duty-board")

    def duty(who, mode, status=200, **data):
        return call(who, dict(action="duty", shift=dict(mode=mode, **data)), status=status).get("id")

    def sql(stmt):
        m.run("psql", "-Xq", "-h", m.root, "-U", "ops", "-d", "postgres",
              "-v", "ON_ERROR_STOP=1", "-c", stmt)

    start = dict(devices=[dev], minutes=60)
    duty(v, "start", 403, **start)
    duty(a, "start", 403, devices=[dev, dev], minutes=60)
    s = duty(a, "start", **start)
    duty(a, "start", 409, **start)
    assert board(a)["active"]["devices"][0]["covered"] is None
    assert not board(v)["shifts"]
    assert "duty" in call(a, path="/duty-board?device="+dev)["users"]
    assert not call(v, path="/duty-board?device="+dev)["users"]
    rid = call(a, dict(action="start", devices=[dev, "patrol_empty"], template="quick", version=1))["id"]
    m.wait(lambda: call(a, path="/patrols/"+rid)["finished"], 15)
    assert board(a)["active"]["devices"][0]["covered"]
    assert dev in board(a)["today"] and "patrol_empty" not in board(a)["today"]
    assert call(a, path="/patrols?search=pump-01")["runs"][0]["id"] == rid
    assert not call(a, path="/patrols?search=missing_asset")["runs"]
    def issue():
        return next(x for x in call(a)["issues"] if x["device_id"] == "patrol_empty")
    f = issue()
    assert f["id"] in call(a, path="/duty-board?run="+rid)["links"]
    def find(user, mode, status=200, **data):
        return call(user, dict(action="finding", id=f["id"], version=issue()["version"],
                               mode=mode, note="交接验收", **data), status=status)
    find(a, "claim")
    find(a, "note")
    find(a, "transfer", 409, recipient="observer")
    find(a, "transfer", recipient="duty")
    assert issue()["owner"] == "duty"
    m.wait(lambda: any(n["phase"]=="patrol" and n["ref"]==f["id"]
                       for n in call(b,path="/messages")["mail"]),15)
    assert not any(n["ref"]==f["id"] for n in call(v,path="/messages")["mail"])
    find(v, "note", 403)
    find(b, "note")
    assert issue()["events"][-1]["actor"]=="duty"
    assert "duty" in call(a, path="/duty-board?device="+dev+"&shift="+s)["users"]
    call(b, path="/duty-board?device="+dev+"&shift="+s,status=404)
    end = dict(id=s, version=1, note="交接记录")
    duty(a, "finish", 409, recipient="observer", **end)
    duty(a, "finish", recipient="duty", **end)
    assert board(b)["shifts"][0]["summary"]["devices"][0]["run"]==rid
    assert not board(v)["shifts"]
    duty(a, "accept", 409, id=s, version=2, minutes=60)
    duty(v, "accept", 404, id=s, version=2, minutes=60)
    s2=duty(b, "accept", id=s, version=2, minutes=60)
    duty(b, "accept", 404, id=s, version=2, minutes=60)
    assert board(a)["shifts"][0]["accepted"]
    # Exercise the deadline in the test database only.
    sql(f"UPDATE ops.patrol_shifts SET started=now()-interval '20 seconds', due=now()-interval '10 seconds' WHERE id='{s2}'")
    assert board(b)["active"]["overdue"] and board(b)["shifts"][0]["due"] < board(b)["now"]
    duty(b,"finish",id=s2,version=1,note="收班",recipient="admin")
    duty(b,"withdraw",id=s2,version=2)
    assert not any(row["id"]==s2 for row in board(a)["shifts"])
    assert not board(b)["active"]
    print("PASS scoped duty, coverage, asset search, transfer, handover, receipt and withdrawal",flush=True)
