"""Opt-in three-target upgrade on a Linux x86_64 test host. No system service installation."""

import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from authority import acl
from distribute import TARGETS, binary_name, stage, version
from management import stamp


def windows_path(path):
    return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()


def windows_launch(stack, program, env, stopfile):
    # Use only the disposable identity and local loopback broker. The child is a foreground collector.
    keys = [
        "OPS_DEVICE_ID",
        "OPS_DEPLOYMENT_ID",
        "OPS_STATE_DIR",
        "OPS_IDENTITY_EPOCH",
        "MQTT_PORT",
        "MQTT_HOST",
        "MQTT_CA",
        "MQTT_CERT",
        "MQTT_KEY",
    ]
    if "OPS_PROFILE_FILE" in env:
        keys.append("OPS_PROFILE_FILE")
    values = {k: env[k] for k in keys}
    for k in ["OPS_STATE_DIR", "MQTT_CA", "MQTT_CERT", "MQTT_KEY", "OPS_PROFILE_FILE"]:
        if k in values:
            values[k] = windows_path(values[k])
    values.update(TEST_PROGRAM=windows_path(program), TEST_STOP=windows_path(stopfile))
    child = dict(os.environ, **values, WSLENV=":".join(values))
    # No service registration, elevation, host-wide environment changes or permanent installation.
    process = subprocess.Popen(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            """
        $ErrorActionPreference = "Stop"
        $env:OPS_PROBES = "{}"
        if (!$env:OPS_PROFILE_FILE -or !(Test-Path -LiteralPath $env:OPS_PROFILE_FILE)) {
            Remove-Item Env:OPS_PROFILE_FILE -ErrorAction SilentlyContinue
        }
        if ($env:MQTT_HOST -ne "127.0.0.1") { throw "Test broker must be local" }
        $agent = Start-Process -FilePath $env:TEST_PROGRAM -PassThru -NoNewWindow
        try {
            $deadline = [DateTime]::UtcNow.AddMinutes(8)
            while (![System.IO.File]::Exists($env:TEST_STOP) -and [DateTime]::UtcNow -lt $deadline) {
                if ($agent.WaitForExit(250)) { throw "Test Agent exited" }
            }
        } finally {
            if (!$agent.HasExited) { $agent.Kill(); $agent.WaitForExit() }
        }
        """,
        ],
        env=child,
    )

    def finish():
        if process.poll() is None:
            stopfile.touch()
            process.wait(timeout=20)

    stack.callback(finish)
    return process, finish


def exercise(m, register, local, broker, identity, start, stop, stack, binaries):
    base = binaries.parent
    previous = base / "test-releases" / "0.2.1"
    selected = os.environ.get("OPS_TEST_TARGETS", "linux_x86_64").split(",")
    assert selected and len(set(selected)) == len(selected) and set(selected) <= TARGETS.keys()
    v = version()
    key = m.root / "offline.key"
    pub = m.root / "offline.der"
    m.run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    m.run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", pub)
    # The private PKI and database fixture can live on a noexec mount.
    staging = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=binaries)))
    apps = {}
    active = {local["OPS_DEVICE_ID"]: 1}
    for target in selected:
        name = binary_name(target)
        old = previous / target / name
        assert old.is_file(), "retain the 0.2.1 test binary first"
        candidate = base / ("candidates-" + v) / target
        folder = staging / target
        shutil.copytree(candidate, folder)
        for source, sig in [("agent.manifest", "agent.sig"), ("bundle.json", "bundle.sig")]:
            m.run(
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                key,
                "-rawin",
                "-in",
                folder / source,
                "-out",
                folder / sig,
            )
        data = (folder / "agent.zip").read_bytes()
        (folder / "agent.zip").write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        try:
            stage(target, v, folder, pub, folder / "bad")
        except ValueError as err:
            assert "archive changed" in str(err)
        else:
            raise AssertionError("accepted changed bundle")
        (folder / "agent.zip").write_bytes(data)
        stage(target, v, folder, pub, folder / "install")
        program = folder / "install" / name
        package = dict(
            m.env,
            OPS_TARGET=target,
            OPS_RELEASE_PUBLIC_KEY=str(pub),
            OPS_PACKAGE_FILE=str(program),
            OPS_PACKAGE_SIGNATURE=str(folder / "agent.sig"),
            OPS_PACKAGE_VERSION=v,
        )
        m.run(m.server, "package", env=package)
        dev = m.api(
            "/devices",
            dict(register, asset_code="upgrade-" + target, name="升级演练 " + target, target=target),
            status=201,
        )["device_id"]
        active[dev] = 1
        creds = identity(m.root, dev)
        serial = (
            m.run("openssl", "x509", "-in", creds["MQTT_CERT"], "-serial", "-noout", capture_output=True)
            .stdout.strip()
            .split("=")[1]
        )
        env = dict(local, **creds, OPS_DEVICE_ID=dev, OPS_DEPLOYMENT_ID="old_" + target)
        if target == "windows_x86_64":
            temp = subprocess.check_output(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[IO.Path]::GetTempPath()"],
                text=True,
            ).strip()
            path = subprocess.check_output(["wslpath", "-u", temp], text=True).strip()
            env["OPS_STATE_DIR"] = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="ops-drill-", dir=path)
            )
        m.run(
            m.server,
            "provision",
            env=dict(
                m.env,
                OPS_TARGET=target,
                OPS_CERT_SERIAL=serial,
                OPS_CERT_EXPIRES=stamp(3600),
                OPS_AGENT_VERSION="0.2.1",
                OPS_DEVICE_ID=dev,
                OPS_DEPLOYMENT_ID=env["OPS_DEPLOYMENT_ID"],
            ),
        )
        route = "/devices/" + dev
        m.api(route + "/transitions", {"action": "enroll", "reason": "跨平台隔离升级"}, version=1, status=202)
        window = {
            "device_id": dev,
            "rule_ids": ["cpu_high"],
            "starts_at": stamp(-3),
            "ends_at": stamp(1800),
            "reason": "验证本地安装",
        }
        m.api("/maintenance-windows", m.approve("maintenance_window", window, route), status=201)
        apps[target] = (env, old, program, package, route, folder)
    (m.root / "acl").write_text(acl(active))
    broker.send_signal(signal.SIGHUP)
    time.sleep(0.5)
    running = {}

    def launch(target, program, env, phase):
        if target == "windows_x86_64":
            return windows_launch(stack, program, env, m.root / ("stop-" + phase))
        prefix = ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"] if target == "linux_arm64" else []
        proc = start(*prefix, program, env=env)
        return proc, lambda: stop(proc)

    for target, (env, old, program, package, route, folder) in apps.items():
        running[target] = launch(target, old, env, "before")

    def current(target, ver):
        assert running[target][0].poll() is None, f"{target} stopped"
        info = m.api(apps[target][4])
        return info["link"] == "online" and info.get("agent_version") == ver

    for target in selected:
        m.wait(lambda target=target: current(target, "0.2.1"), 80)
        print("PASS", target, "0.2.1 online")
    batches = {}
    for target, (env, old, program, package, route, folder) in apps.items():
        dev = env["OPS_DEVICE_ID"]
        plan = {"device_ids": [dev], "max_parallel": 1, "package_version": v}
        batch = m.api("/rollouts", m.approve("rollout", plan, route), status=202)
        batches[target] = "/rollouts/" + batch["rollout_id"]
        export = folder / "approved"
        m.run(
            m.server,
            "prepare",
            env=dict(
                package, OPS_ROLLOUT_ID=batch["rollout_id"], OPS_DEVICE_ID=dev, OPS_OUTPUT_DIR=str(export)
            ),
        )
        assert program.read_bytes() == (export / "agent.bin").read_bytes()
        running[target][1]()
        running[target] = launch(
            target, program, dict(env, OPS_PROFILE_FILE=str(export / "profile.json")), "after"
        )
    for target in selected:
        m.wait(lambda target=target: current(target, v), 75)
        print("PASS", target, v, "new deployment online")
    for target in selected:
        m.wait(lambda target=target: m.api(batches[target])["state"] == "completed", 230)
        row = m.api(apps[target][4])
        assert (
            current(target, v)
            and row["freshness"] == "fresh"
            and row["deployment_id"] != apps[target][0]["OPS_DEPLOYMENT_ID"]
        )
        print("PASS", target, "0.2.1 ->", v, "signed upgrade with fresh telemetry")
    return running[selected[0]][0]
