"""Isolated release and alert acceptance tests. Only local binaries and loopback receivers."""

import hashlib
import json
import os
import signal
import subprocess
import time

from management import stamp


def exercise(m, path, register, broker, identity, device_env, binaries, service, start, stop):
    api, run, env, root, server = m.api, m.run, m.env, m.root, m.server

    def reject(cmd, args):
        try:
            run(server, cmd, env=args, capture_output=True)
        except subprocess.CalledProcessError:
            return
        raise AssertionError("unexpected success: " + cmd)

    target = register["target"]
    dev = device_env["OPS_DEVICE_ID"]
    agent = binaries / "ops-agent"
    version = run(agent, "--version", capture_output=True).stdout.split()[1]
    prev = os.environ.get("OPS_TEST_PREVIOUS_AGENT", agent)
    first = start(prev, env=device_env)
    d2 = api("/devices", dict(register, name="北区水处理网关", asset_code="pump-02"), status=201)[
        "device_id"
    ]
    secondpath = "/devices/" + d2
    cert = identity(root, d2)
    serial = (
        run("openssl", "x509", "-in", cert["MQTT_CERT"], "-serial", "-noout", capture_output=True)
        .stdout.strip()
        .split("=")[1]
    )
    env2 = dict(device_env, **cert, OPS_DEVICE_ID=d2, OPS_DEPLOYMENT_ID="second")
    run(
        server,
        "provision",
        env=dict(
            env,
            OPS_DEVICE_ID=d2,
            OPS_DEPLOYMENT_ID="second",
            OPS_TARGET=target,
            OPS_CERT_SERIAL=serial,
            OPS_CERT_EXPIRES=stamp(3600),
        ),
    )
    api(secondpath + "/transitions", {"action": "enroll", "reason": "验证第二批"}, version=1, status=202)
    with (root / "acl").open("a") as acl:
        acl.write("user " + d2 + "\n")
        for stream in ["presence", "metrics", "events", "receipts"]:
            op = "read" if stream == "receipts" else "write"
            acl.write(f"topic {op} v1/devices/{d2}/1/{stream}\n")
    broker.send_signal(signal.SIGHUP)
    time.sleep(0.4)
    second = start(agent, env=env2)
    m.wait(lambda: api(path)["link"] == "online" and api(secondpath)["link"] == "online", 65)
    print("Live agent versions", api(path)["agent_version"], api(secondpath)["agent_version"])
    for i, user in enumerate(["duty", "backup", "lead"]):
        shift = {
            "group_id": "north",
            "user_id": user,
            "tier": i,
            "starts_at": stamp(-5),
            "ends_at": stamp(3600),
        }
        api("/duty-shifts", m.approve("schedule", shift), status=201)
    api("/duty-shifts", m.approve("schedule", shift), status=409)
    assert len(api("/duty-shifts")["items"]) == 3
    keyfile, pub, signature, manifest = [
        root / item for item in ["sign.key", "sign.der", "agent.sig", "manifest"]
    ]
    run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", keyfile)
    run("openssl", "pkey", "-in", keyfile, "-pubout", "-outform", "DER", "-out", pub)
    digest = hashlib.sha256(agent.read_bytes()).hexdigest()
    manifest.write_text(f"remote-ops-v1\n{target}\n{version}\n{digest}\n")
    run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", keyfile, "-in", manifest, "-out", signature)
    package = dict(
        env,
        OPS_PACKAGE_FILE=str(agent),
        OPS_PACKAGE_SIGNATURE=str(signature),
        OPS_RELEASE_PUBLIC_KEY=str(pub),
        OPS_PACKAGE_VERSION=version,
        OPS_TARGET=target,
    )
    reject("package", dict(package, OPS_PACKAGE_FILE=str(manifest)))
    run(server, "package", env=package)
    assert api("/packages")["items"][0]["sha256"] == digest
    config = {"target": target, "probe_interval_secs": 8, "config_id": "north_probe"}
    api("/config-revisions", config, who=m.duty, status=403)
    api("/config-revisions", dict(config, probe_interval_secs=2), status=422)
    rev = api("/config-revisions", config, status=201, key="probe-config")
    assert (
        api("/config-revisions", config, key="probe-config") == rev == api("/config-revisions")["items"][0]
    )
    for route, d in [(path, dev), (secondpath, d2)]:
        window = {
            "device_id": d,
            "rule_ids": ["cpu_high"],
            "starts_at": stamp(-2),
            "ends_at": stamp(1800),
            "reason": "升级验收",
        }
        api("/maintenance-windows", m.approve("maintenance_window", window, route), status=201)
    plan = {
        "device_ids": [dev, d2],
        "max_parallel": 1,
        "package_version": version,
        "config": {"config_id": config["config_id"], "version": rev["version"]},
    }
    body = m.approve("rollout", plan, [path, secondpath])
    api("/rollouts", dict(body, max_parallel=2), status=403)
    batch = api("/rollouts", body, status=202, key="batch-upgrade")
    assert batch == api("/rollouts", body, key="batch-upgrade") == api("/rollouts")["items"][0]
    assert [item["state"] for item in batch["targets"]] == ["ready", "waiting"]
    base = "/rollouts/" + batch["rollout_id"]
    reason = {"reason": "现场验收"}
    prep = dict(
        package, OPS_ROLLOUT_ID=batch["rollout_id"], OPS_DEVICE_ID=dev, OPS_OUTPUT_DIR=str(root / "one")
    )
    api(base + "/advance", reason, etag=1, status=409)
    reject("prepare", dict(prep, OPS_DEVICE_ID=d2))
    api(base + "/pause", reason, etag=1)
    reject("prepare", prep)
    api(base + "/resume", reason, etag=1, status=412)
    api(base + "/resume", reason, etag=2)
    reject("prepare", dict(prep, OPS_PACKAGE_FILE=str(manifest)))
    print(
        "PASS signing, immutable config, independent approvals, canary order, pause and stale version checks"
    )

    def deploy(params, name, old, local, route):
        run(server, "prepare", env=params)
        stop(old)
        assert hashlib.sha256((root / name / "agent.bin").read_bytes()).hexdigest() == digest
        current = start(agent, env=dict(local, OPS_PROFILE_FILE=str(root / name / "profile.json")))
        m.wait(
            lambda: api(route).get("config_version") == rev["version"] and api(route)["link"] == "online",
            65,
        )
        assert api(route)["agent_version"] == version
        return current

    # Exercise the auto-pause and recovery path under a deliberately unhealthy loopback probe.
    service.healthy = False
    device_env["OPS_PROBES"] = json.dumps({"api": f"http://127.0.0.1:{service.server_port}/health"})
    first = deploy(prep, "one", first, device_env, path)
    m.wait(lambda: api(base)["state"] == "paused", 60)
    paused = api(base)
    assert paused["targets"][0]["state"] == "unconfirmed"
    api(base + "/resume", reason, etag=paused["version"], status=409)
    service.healthy = True
    m.wait(lambda: api(path)["health"] == "healthy", 30)
    assert len(service.probes) >= 2 and 6 < service.probes[1] - service.probes[0] < 12
    print("PASS automatic pause, retained occupation and 8-second local probe interval")
    reject("prepare", dict(prep, OPS_DEVICE_ID=d2, OPS_OUTPUT_DIR=str(root / "two")))
    rule = {
        "rule_id": "custom_memory",
        "severity": "critical",
        "metric": "memory_pct",
        "trigger_min_pct": 0.01,
        "recover_max_pct": 0.0,
        "trigger_windows": 1,
        "recover_windows": 1,
    }
    api("/alert-rules", m.approve("rule_change", rule), status=201)
    assert api("/alert-rules")["items"][0]["version"] == 1
    api("/audit?from=" + stamp(-600) + "&to=" + stamp(1), who=m.duty, status=403)
    m.wait(lambda: api(base)["targets"][0]["state"] == "verified", 210)
    print("PASS first deployment healthy, new version and configuration proven by fresh telemetry")
    current = api(base)
    assert current["state"] == "paused"
    api(base + "/resume", reason, etag=current["version"])
    advanced = api(base + "/advance", reason, etag=api(base)["version"])
    assert advanced["targets"][1]["state"] == "ready"
    deploy(dict(prep, OPS_DEVICE_ID=d2, OPS_OUTPUT_DIR=str(root / "two")), "two", second, env2, secondpath)

    def deliveries():
        return [r for r in service.received if r["device_id"] == dev and r["rule_id"] == "custom_memory"]

    m.wait(lambda: len(deliveries()) >= 3, 50)
    assert [(r["escalation"], r["recipient"]) for r in deliveries()] == [
        (0, "duty"),
        (1, "backup"),
        (2, "lead"),
    ]
    alert = "/alerts/" + deliveries()[0]["alert_id"]
    m.ack(alert)
    assert len(api(alert + "/timeline")["items"][0]["deliveries"]) == 3
    m.wait(lambda: api(base)["state"] == "completed", 210)
    assert all(t["state"] == "verified" for t in api(base)["targets"])
    logs = api(
        "/audit?from=" + stamp(-900) + "&to=" + stamp(1) + "&action=verify_rollout&device_id=" + dev
    )["items"]
    assert {l["outcome"] for l in logs} == {"unconfirmed", "verified"} and "details" not in logs[0]
    assert "details" not in logs[1]
    print("PASS two waves, custom rule, duty escalation 0/1/2, timeline, acknowledgment, scoped audit")
    return first
