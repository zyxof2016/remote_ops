"""Disposable, non-root acceptance lab. Real PG, edge, broker, signed Agents.
Only the service manager is substituted, so no system unit is touched."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import atexit
import time

from demo import identity, port
from management import stamp


def exercise(m, path, device_env, service, start, stop, project, installer_env, fixtures):
    root, api = m.root, m.api
    helper = Path(os.environ["OPS_TEST_AUTO"]).resolve()
    version = os.environ.get("OPS_TEST_VERSION", "0.2.3")
    original = m.env.get("OPS_AGENT_VERSION", "0.2.2")
    target = tuple(map(int, version.split(".")))
    edge_port = port()
    m.run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", root/"key.pem")
    m.run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", root/"key.pem", "-out", root/"key.der", "-outform", "DER")
    m.run("openssl", "pkey", "-in", root/"key.pem", "-pubout", "-outform", "DER", "-out", root/"permit.der")
    # Add a second device so we can prove that a failed pilot holds back the wave.
    devs = [device_env["OPS_DEVICE_ID"]]
    paths = [path]
    envs = [device_env]
    reg = dict(asset_code="pump-02",name="备用设备",group_id="north",owner_id="admin",target="linux_x86_64")
    dev = api("/devices",reg,status=201)["device_id"]
    creds = identity(root,dev)
    serial = m.run("openssl","x509","-in",creds["MQTT_CERT"],"-serial","-noout",capture_output=True).stdout.strip().split("=")[1]
    m.run(m.server,"provision",env=dict(m.env,OPS_CERT_SERIAL=serial,OPS_DEVICE_ID=dev,OPS_DEPLOYMENT_ID="deploy_43",
          OPS_CERT_EXPIRES=(datetime.now(timezone.utc)+timedelta(hours=23)).isoformat(),OPS_TARGET=reg["target"]))
    paths.append("/devices/"+dev)
    api(paths[-1]+"/transitions",{"action":"enroll","reason":"QA"},version=1,status=202)
    devs.append(dev)
    envs.append(dict(device_env,**creds,OPS_DEPLOYMENT_ID="deploy_43",OPS_DEVICE_ID=dev))
    # This empty database was created by demo.py. Use its test CA for both endpoints.
    assert str(root) in m.env["DATABASE_URL"] and m.env["OPS_ORG_ID"]=="org_01"
    def sql(stmt):
        m.run("psql","-X",m.env["DATABASE_URL"],"-v","ON_ERROR_STOP=1","-c",stmt)
    sql("""UPDATE ops.device_changes SET details=details||'{"source":"activation"}'::jsonb WHERE kind='enroll'""")
    edge = start(m.server,"device-edge",env=dict(installer_env,OPS_UPDATE_SIGNER=str(root/"key.der"),
          OPS_DEVICE_CA=str(root/"ca.crt"),OPS_EDGE_CERT=str(root/"broker.crt"),OPS_EDGE_KEY=str(root/"broker.key"),
          OPS_EDGE_LISTEN=f"127.0.0.1:{edge_port}",OPS_EDGE_SOCKET=str(root/"unused"),OPS_ISSUER_SOCKET=str(root/"issuer"),OPS_OBSERVATION_SECS="30"))
    dirs,procs=[],{}
    # Optional Linux test. Units live solely in this user's transient manager,
    # use random fixture IDs and self-expire even after interruption of the test.
    systemd = os.environ.get("OPS_TEST_USER_SYSTEMD")=="1"
    def name(i):
        return "remote-ops-test-"+devs[i]+".service"
    def launch(i,env):
        if not systemd:
            return start(dirs[i]/"ops-agent",env=env)
        keys=[key for key in env if key.startswith(("OPS_","MQTT_","LD_LIBRARY_PATH")) and not key.startswith("OPS_TEST")]
        return start("systemd-run","--user","--wait","--collect","--pipe","--quiet","--unit="+name(i),
                     "--working-directory="+str(dirs[i]),"--property=RuntimeMaxSec=720","--property=NoNewPrivileges=yes",
                     *["--setenv="+key for key in keys],dirs[i]/"ops-agent",env=env)
    def halt(i):
        if systemd and procs[i].poll() is None:
            subprocess.run(["systemctl","--user","stop",name(i)],check=False)
        stop(procs[i])
    def cleanup():
        for index in procs:
            if systemd:
                subprocess.run(["systemctl","--user","stop",name(index)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if systemd:
        atexit.register(cleanup)
    for i,env in enumerate(envs):
        folder=root/str(i)
        dirs.append(folder)
        (folder/"update").mkdir(parents=True)
        shutil.copyfile(root/"permit.der",folder/"update/permit.der")
        shutil.copyfile(fixtures/"rollback/agent.bin",folder/"ops-agent")
        (folder/"ops-agent").chmod(0o755)
        (folder/"systemctl").write_text("""#!/bin/sh
set -eu
test "$2" = remote-ops-agent.service
echo "$1" > request.tmp
mv request.tmp request
while [ -f request ]; do sleep .1; done
test ! -e error
""")
        (folder/"systemctl").chmod(0o700)
        env["OPS_PROBES"]=json.dumps({"api":f"http://127.0.0.1:{service.server_port}/health"})
        procs[i]=launch(i,env)
    def maintain(i,once=True,fail=False):
        folder,env=dirs[i],envs[i]
        updater=dict(env,MQTT_PORT=str(edge_port),PATH=str(folder)+":"+env["PATH"])
        task=subprocess.Popen([helper,"--update-once" if once else "--recover-update"],env=updater,cwd=folder)
        end=time.monotonic()+300
        try:
            while task.poll() is None and time.monotonic()<end:
                request=folder/"request"
                if request.exists():
                    if request.read_text().strip()=="stop":
                        (folder/"error").unlink(missing_ok=True)
                        halt(i)
                        service.healthy=True
                    elif fail=="boot":
                        fail=False
                        (folder/"error").touch()
                    else:
                        (folder/"error").unlink(missing_ok=True)
                        if fail=="health":
                            service.healthy=False
                            fail=False
                        procs[i]=launch(i,dict(env,OPS_PROFILE_FILE=str(folder/"update/profile.json")))
                    request.unlink()
                time.sleep(.1)
            assert task.poll()==0,(i,task.poll(),api("/rollouts"))
        finally:
            stop(task)
    for i,p in enumerate(paths):
        m.wait(lambda:api(p)["health"]=="healthy" and api(p)["agent_version"]==original and api(p)["freshness"]=="fresh",145)
        win={"device_id":devs[i],"rule_ids":["cpu_high"],"starts_at":stamp(-2),"ends_at":stamp(1800),"reason":"自动发布验收"}
        api("/maintenance-windows",m.approve("maintenance_window",win,p),status=201)
        assert edge.poll() is None
        maintain(i,False)
        maintain(i)
    print("PASS mTLS capabilities, signed endpoint and read-only device migration")
    def submit(source=None):
        targets=devs[:1] if source else devs
        plan=dict(device_ids=targets,package_version=original if source else version,max_parallel=1,automatic=True)
        if source: plan["rollback_of"]=source
        approved=m.approve("rollout",plan,paths[:len(targets)])
        batch=next(b for b in api("/rollouts")["items"] if b["approval_id"]==approved["approval_id"])
        assert batch["automatic"] and batch["targets"][0]["state"]=="ready"
        return "/rollouts/"+batch["rollout_id"]
    def phase(link,i=0):
        return api(link)["targets"][i]["update"]["phase"]
    first=submit()
    maintain(1)
    assert phase(first,1)=="queued"
    maintain(0,fail="health" if target >= (0,2,4) else "boot")
    m.wait(lambda:phase(first)=="restored",160)
    b=api(first)
    assert b["state"]=="paused" and phase(first,1)=="queued" and api(path)["agent_version"]==original
    if target >= (0,2,4):
        assert b["targets"][0]["update"]["reason"]=="degraded",b
    print("PASS failed pilot, automatically restored and verified. Wave paused.",b["targets"][0]["update"]["reason"])
    api(first+"/cancel",{"reason":"重开灰度"},etag=b["version"])
    maintain(0)
    maintain(1)
    since=int(time.time())//60*60
    rollout=submit()
    maintain(0)
    assert phase(rollout)=="committed" and api(rollout)["targets"][1]["state"]=="ready"
    maintain(1)
    assert api(rollout)["state"]=="completed" and all(api(p)["agent_version"]==version for p in paths)
    print("PASS pilot and second signed device, evidence, automatic promotion and commit",version)
    maintain(0)
    rollback=submit(api(rollout)["rollout_id"])
    maintain(0)
    assert api(rollback)["state"]=="completed" and api(path)["agent_version"]==original
    print("PASS explicit rollback with independent approval")
    if target >= (0,2,5):
        from test_sampling import verify
        def restart(crash):
            if crash:
                if systemd:
                    m.run("systemctl", "--user", "kill", "--signal=KILL", name(1))
                else:
                    procs[1].kill()
                procs[1].wait(timeout=10)
            else:
                halt(1)
            def start_again():
                procs[1]=launch(1,dict(envs[1],OPS_PROFILE_FILE=str(dirs[1]/"update/profile.json")))
            return start_again
        verify(m, devs, since, restart)
    for i in procs: halt(i)
    return procs[0]
