"""Exercise the boot recovery entry point on an isolated Linux test installation."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile


def check(helper, rollback):
    old = (rollback / "agent.bin").read_bytes()
    old_hash = hashlib.sha256(old).hexdigest()
    manifest = (rollback / "agent.manifest").read_text().splitlines()
    assert manifest[:2] == ["remote-ops-v1", "linux_x86_64"] and manifest[3] == old_hash
    signature = base64.b64encode((rollback / "agent.sig").read_bytes()).decode()
    device = "dev_test"
    for actual, corrupt in [("d0", False), ("d1", False), ("d1", True), ("different", False)]:
        with tempfile.TemporaryDirectory(dir=os.getenv("OPS_TMPDIR")) as tmp:
            root = Path(tmp)
            update = root / "update"
            update.mkdir()
            identity = root / "state" / device / "1"
            identity.mkdir(parents=True)
            db = sqlite3.connect(identity / "telemetry.sqlite3")
            db.execute("CREATE TABLE state(singleton INTEGER PRIMARY KEY, device TEXT, deployment TEXT)")
            db.execute("INSERT INTO state VALUES(1,?,?)", (device, actual))
            db.commit()
            db.close()
            stub = root / "ops-agent"
            stub.write_bytes(b"unconfirmed")
            (update / "previous").write_bytes(old + (b"changed" if corrupt else b""))
            artifact = dict(version=manifest[2], hash=old_hash, signature=signature)
            stage = dict(job="job1", source="d0", old=artifact, new=artifact)
            profile = dict(device_id=device, target=manifest[1], agent_version="0.2.4",
                           operation_id="op1", config_version=1, probe_interval_secs=None,
                           previous_deployment="d0", deployment_id="d1")
            restore = dict(profile, previous_deployment="d1", deployment_id="d2", agent_version=manifest[2])
            permit = dict(profile=profile, restore=restore, until=1, hash=old_hash)
            status = update / "status.json"
            status.write_text(json.dumps(dict(phase="trial", stage=stage, permit=permit)))
            env = dict(OPS_STATE_DIR=str(root/"state"), OPS_DEVICE_ID=device, OPS_IDENTITY_EPOCH="1")
            result = subprocess.run([helper, "--recover-update"], env=env, cwd=root,
                                    capture_output=True, timeout=15)
            if corrupt or actual == "different":
                assert result.returncode and stub.read_bytes() == b"unconfirmed"
                assert not (update/"profile.json").exists()
            else:
                assert not result.returncode, result.stderr
                assert stub.read_bytes() == old
                assert json.loads(status.read_bytes())["phase"] == "restored"
                assert json.loads((update/"profile.json").read_bytes()) == dict(restore, previous_deployment=actual)
                subprocess.run([helper, "--recover-update"], env=env, cwd=root, check=True, timeout=15)
            print("PASS isolated recovery", actual, "corrupt" if corrupt else "intact")


if __name__ == "__main__":
    if os.geteuid() == 0 or not __debug__:
        raise SystemExit("Run as a non-root user with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("helper", type=Path)
    parser.add_argument("rollback", type=Path)
    args = parser.parse_args()
    check(args.helper.resolve(), args.rollback.resolve())
