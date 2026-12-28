"""Combine the two signed artifacts without access to a signing key."""

import argparse
import base64
import json
import zipfile
from pathlib import Path

from distribute import TARGETS, check, digest


def export(root, output):
    directory = root / "server" / "installers"
    cfg = json.loads((directory / "config.json").read_bytes())
    output.mkdir(parents=True, exist_ok=True)
    version = cfg["version"]
    check(version.count(".") == 2 and all(p.isdecimal() for p in version.split(".")), "invalid version")
    for target in TARGETS:
        folder = root / target
        installer = (directory / (target + ".zip")).read_bytes()
        check(digest(installer) == cfg["packages"][target], "installer hash mismatch")
        with zipfile.ZipFile(folder / "agent.zip") as archive:
            agent = archive.read("ops-agent.exe" if target.startswith("windows") else "ops-agent")
        check((folder / "agent.manifest").read_bytes() == f"remote-ops-v1\n{target}\n{version}\n{digest(agent)}\n".encode(), "agent hash mismatch")
        header = dict(target=target, version=version, installer_size=len(installer),
                      installer_signature=cfg["signatures"][target],
                      agent_signature=base64.b64encode((folder / "agent.sig").read_bytes()).decode())
        data = b"ROPS1\n" + json.dumps(header, separators=(",", ":")).encode() + b"\n" + installer + agent
        check(len(data) <= 32 * 1024 * 1024, "release exceeds console upload limit")
        (output / f"remote-ops-{version}-{target}.rops").write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signed_release", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    export(args.signed_release, args.output)
