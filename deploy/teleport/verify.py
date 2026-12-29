"""Check a closed, node-free Teleport 19.1.0 CE commissioning instance.

Run inside its network namespace as its dedicated, non-root service user.
The optional test can only lock a freshly generated, unused request UUID.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
import uuid


ROOT = Path(__file__).resolve().parent
HOST = "gateway.ops-pam.test"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def private_network():
    require(os.geteuid() != 0, "Use the unprivileged service account.")
    devices = Path("/proc/net/dev").read_text().splitlines()[2:]
    require([line.split(":")[0].strip() for line in devices] == ["lo"],
            "A private network namespace with only loopback is required.")
    listeners = []
    for name in ("tcp", "tcp6"):
        for row in Path("/proc/net", name).read_text().splitlines()[1:]:
            fields = row.split()
            if fields[3] == "0A":
                host, port = fields[1].split(":")
                require(host == "0100007F", "Unexpected listener address.")
                listeners.append(int(port, 16))
    require(sorted(listeners) == [19025, 19443], "Unexpected TCP listener set.")


def run_json(*args):
    env = {"HOME": "/nonexistent", "PATH": "/usr/bin:/bin",
           "GOMAXPROCS": "1", "GOMEMLIMIT": "96MiB"}
    # tctl validates the proxy keypair before connecting to the local Auth service.
    ca = ROOT / "tls/pilot-ca.crt"
    if ca.is_file():
        env["SSL_CERT_FILE"] = str(ca)
    result = subprocess.run(args, cwd=ROOT, check=True, capture_output=True, timeout=25,
                            env=env)
    return json.loads(result.stdout)


def tctl(*args):
    return run_json(ROOT / "bin/tctl", *args, "--config", ROOT / "teleport.yaml", "--format=json")


def policy(ping, auth, recording, network):
    require(ping["server_version"] == "19.1.0" and ping["edition"] == "community"
            and ping["cluster_name"] == "ops-pam.test"
            and ping["proxy"]["ssh"]["public_addr"] == HOST + ":19443"
            and ping["auth"]["webauthn"]["rp_id"] == HOST, "Unexpected HTTPS identity.")
    require(auth["type"] == "local" and auth["allow_local_auth"] is False
            and auth["allow_headless"] is False and auth["allow_passwordless"] is False
            and auth["require_session_mfa"] is True and auth["second_factors"] == ["webauthn"]
            and auth["webauthn"]["rp_id"] == HOST, "Login or MFA policy changed.")
    require(auth["locking_mode"] == "strict" and auth["disconnect_expired_cert"] is True
            and auth["default_session_ttl"] == "15m0s"
            and network["client_idle_timeout"] == "5m0s", "Unexpected lock or timeout policy.")
    require(recording["mode"] == "node-sync" and recording["proxy_checks_host_keys"] is True,
            "Unexpected recording mode or host verification policy.")


def lock_probe():
    target = {"access_request": str(uuid.uuid4())}
    lock = tctl("lock", "--access-request=" + target["access_request"], "--ttl=45s",
                "--message=Empty cluster commissioning")
    require(lock["spec"]["target"] == target, "Lock target mismatch.")
    for _ in range(12):
        if any(item["spec"]["target"] == target and item["metadata"]["name"] == lock["metadata"]["name"]
               for item in tctl("get", "locks")):
            for path in (ROOT / "state/log").glob("*/*.log"):
                with path.open() as stream:
                    for line in stream:
                        if target["access_request"] not in line:
                            continue
                        event = json.loads(line)
                        if (event.get("event") == "lock.created" and event["lock"]["target"] == target
                                and event["cluster_name"] == "ops-pam.test"
                                and event["name"] == lock["metadata"]["name"]):
                            print("Verified temporary request lock and lock.created on an empty cluster.")
                            return
        time.sleep(1)
    raise SystemExit("Lock read-back or audit event missing.")


def main(test_lock):
    private_network()
    ca = ROOT / "tls/pilot-ca.crt"
    ping = run_json("/usr/bin/curl", "--noproxy", "*", "--fail", "--silent", "--max-time", "5",
                    "--cacert", ca if ca.is_file() else ROOT / "tls/proxy.crt",
                    "--resolve", HOST + ":19443:127.0.0.1",
                    "https://" + HOST + ":19443/webapi/ping")
    policy(ping, *(tctl("get", kind)[0]["spec"]
                   for kind in ("cap", "session_recording_config", "cluster_networking_config")))
    require(tctl("get", "users") == [] and tctl("get", "nodes") == [], "Cluster is not empty.")
    print("Verified private TLS, WebAuthn, session MFA, strict locks, node-sync, zero users and nodes.")
    if test_lock:
        lock_probe()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test-lock", action="store_true")
    try:
        main(parser.parse_args().test_lock)
    except (OSError, ValueError, TypeError, IndexError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit("Commissioning verification failed: " + type(exc).__name__) from None
