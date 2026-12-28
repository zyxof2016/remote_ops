"""End-to-end acceptance against a disposable database, MQTT broker and loopback service."""
from datetime import datetime
import hashlib
import io
import json
import os
import shutil
import tarfile
import urllib.request
from pathlib import Path

from management import stamp


def exercise(m, path, device_env, service, start, stop, project):
    api, root = m.api, m.root
    fixtures = Path(os.environ["OPS_TEST_WORKFLOW"]).resolve()
    installers = fixtures / "installers"
    rollback = fixtures / "rollback"
    public = project / "deploy/trust/installer.der"
    config = json.loads((installers / "config.json").read_bytes())
    config["directory"] = str(installers)
    (root / "cfg").write_text(json.dumps(config))
    env = dict(m.env, OPS_RELEASE_PUBLIC_KEY=str(public), OPS_CONSOLE_ORIGIN=config["origin"],
               OPS_ENROLLMENT_CONFIG=str(root / "cfg"))
    m.run(m.server, "import-release", env=dict(env, OPS_PORTABLE_FILE=str(fixtures / "new.rops")))
    env.update(OPS_PACKAGE_FILE=str(rollback / "agent.bin"), OPS_PACKAGE_SIGNATURE=str(rollback / "agent.sig"),
               OPS_TARGET="linux_x86_64", OPS_ROLLBACK_ONLY="1", OPS_PACKAGE_VERSION=m.env.get("OPS_AGENT_VERSION", "0.2.2"))
    m.run(m.server, "package", env=env)
    dev = device_env["OPS_DEVICE_ID"]
    if os.getenv("OPS_TEST_AUTO"):
        from test_auto_update import exercise as auto
        return auto(m,path,device_env,service,start,stop,project,env,fixtures)
    route = "/workflow/routes/north"
    settings = {"recipient": "admin", "enabled": True, "version": 0}
    api(route, settings, who=2, status=403)
    api(route, settings)
    api(route, settings, status=412)
    checks = {"api": f"http://127.0.0.1:{service.server_port}/health"}
    probes = "/workflow/probes/" + dev
    api(probes, {"checks":{"x":"http://example.invalid/"}, "version":0}, status=422)
    api(probes, {"checks":checks, "version":0})
    device_env["OPS_PROBES"] = json.dumps(api("/workflow")["probes"][0]["checks"])
    exe = root / "old"
    shutil.copyfile(rollback / "agent.bin", exe)
    exe.chmod(0o700)
    agent = start(exe, env=device_env)
    m.wait(lambda: api(path)["health"]=="healthy" and api(path).get("agent_version")=="0.2.2",60)
    service.healthy=False
    m.wait(lambda: api("/workflow")["inbox"],55)
    event = api("/workflow")["inbox"][0]
    assert event["kind"]=="fired" and event["rule"]=="service_down"
    alert = event["alert_id"]
    api(f"/workflow/inbox/{alert}/{event['version']}",{})
    assert api("/workflow")["inbox"][0]["read"]
    api(f"/alerts/{alert}/ack", {"note":"接手服务异常"},etag=event["version"])
    def case():
        return api("/incidents")["items"][0]
    assert case()["alert_id"]==alert and not api("/incidents",who=1)["items"]
    ticket="/incidents/"+case()["id"]
    def act(action,status=200,**kw):
        return api(ticket,dict(action=action,note="现场复核",**kw),status=status,etag=case()["version"])
    act("resolve",409)
    b=m.approve("remediation",{"incident_id":case()["id"],"version":case()["version"],"plan":"现场恢复测试服务"},path)
    assert act("start",approval_id=b["approval_id"])["state"]=="executing"
    act("start",409,approval_id=b["approval_id"])
    act("finish")
    act("close",409)
    service.healthy=True
    m.wait(lambda: case()["recovered"] and api(path)["health"]=="healthy" and api(path)["freshness"]=="fresh" and datetime.fromisoformat(api(path)["heartbeat_at"])>max(datetime.fromisoformat(case()[k]) for k in ["updated","recovered"]),155)
    print("VERIFY",api(path)["heartbeat_at"],api(path)["freshness"],case()["recovered"],api(path)["services"],case()["dimension"])
    assert act("close")["state"]=="closed"
    assert api("/workflow")["inbox"][0]["kind"]=="recovered"
    print("PASS fault, inbox, ownership, two-person approval, field work, blocked premature closure, real recovery", [e["kind"] for e in case()["events"]])
    window={"device_id":dev,"rule_ids":["cpu_high"],"starts_at":stamp(-2),"ends_at":stamp(1800),"reason":"升级验收"}
    api("/maintenance-windows",m.approve("maintenance_window",window,path),status=201)
    source=None
    for v in ["0.2.3","0.2.2"]:
        plan={"device_ids":[dev],"package_version":v,"max_parallel":1}
        if source:
            plan["rollback_of"]=source
        batch=api("/rollouts",m.approve("rollout",plan,path),status=202)
        source=batch["rollout_id"]
        base="/rollouts/"+source
        prefix=base+"/devices/"+dev
        body={"unswitched":False}
        api(prefix+"/prepare",body,etag=1,who=2,status=403)
        api(prefix+"/prepare",body,etag=2,status=412)
        output=api(prefix+"/prepare",body,etag=1,status=201,key=source)
        assert api(prefix+"/prepare",body,etag=1,key=source)==output
        api(prefix+"/handoff",who=2,status=403)
        req=urllib.request.Request(m.url+"/api/v1"+output["download"],headers={"Cookie":"ops_session="+m.sessions[0]["token"]})
        with urllib.request.urlopen(req,timeout=15) as f:
            blob=f.read()
        dest=root/v
        with tarfile.open(fileobj=io.BytesIO(blob)) as tar:
            tar.extractall(dest,filter="data")
        m.run("openssl","pkeyutl","-verify","-pubin","-inkey",public,"-keyform","DER","-rawin","-in",dest/"agent.manifest","-sigfile",dest/"agent.sig")
        exe=dest/"ops-agent"
        digest=hashlib.sha256(exe.read_bytes()).hexdigest()
        assert (dest/"agent.manifest").read_text()==f"remote-ops-v1\nlinux_x86_64\n{v}\n{digest}\n"
        exe.chmod(0o700)
        stop(agent)
        agent=start(exe,env=dict(device_env,OPS_PROFILE_FILE=str(dest/"profile.json")))
        m.wait(lambda: api(path)["link"]=="online" and api(path)["agent_version"]==v,55)
        m.wait(lambda: api(base)["state"]=="completed",180)
        t=api(base)["targets"][0]
        assert t["state"]=="verified" and t["evidence"]["required_services"]==["api"]
        api(prefix+"/handoff",status=409)
        print("PASS independently approved handoff, signature, real Agent, persistent identity, healthy observation",v,digest,t["evidence"]["reason"])
    return agent
