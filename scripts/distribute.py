"""Build candidate bundles. Stage only an explicitly selected, independently signed release."""

import argparse
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "linux_x86_64": "x86_64-unknown-linux-gnu",
    "linux_arm64": "aarch64-unknown-linux-gnu",
    "windows_x86_64": "x86_64-pc-windows-gnu",
}
MAX = 268435456


def check(ok, why):
    if not ok:
        raise ValueError(why)


def version():
    return re.search(r'(?m)^version = "([0-9.]+)"$', (ROOT / "apps/agent/Cargo.toml").read_text())[1]


def binary_name(target):
    return "ops-agent.exe" if target == "windows_x86_64" else "ops-agent"


def architecture(data):
    if data.startswith(b"\x7fELF\x02\x01"):
        return {62: "linux_x86_64", 183: "linux_arm64"}.get(int.from_bytes(data[18:20], "little"))
    if data.startswith(b"MZ") and len(data) > 64:
        start = struct.unpack_from("<I", data, 60)[0]
        if data[start : start + 6] == b"PE\0\0\x64\x86":
            return "windows_x86_64"
    return None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def message(target, v, data):
    return f"remote-ops-v1\n{target}\n{v}\n{digest(data)}\n".encode()


def pack(target, binary, output):
    v = version()
    data = binary.read_bytes()
    check(len(data) <= MAX and architecture(data) == target, "wrong agent target or size")
    name = binary_name(target)
    files = {name: data, "agent.manifest": message(target, v, data)}
    for item in (
        ["windows-agent.env.example"]
        if target == "windows_x86_64"
        else ["ops-agent.service", "agent.env.example"]
    ):
        files[item] = (ROOT / "deploy" / item).read_bytes()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for path, raw in sorted(files.items()):
            info = zipfile.ZipInfo(path)
            info.create_system = 3
            info.external_attr = (0o100755 if path == name else 0o100644) << 16
            archive.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    bundle = buf.getvalue()
    manifest = {
        "format": "remote-ops-bundle-v1",
        "target": target,
        "version": v,
        "archive_sha256": digest(bundle),
        "sha256": {path: digest(raw) for path, raw in files.items()},
    }
    output.mkdir(parents=True, mode=0o700)
    (output / "agent.zip").write_bytes(bundle)
    (output / "agent.manifest").write_bytes(files["agent.manifest"])
    (output / "bundle.json").write_bytes((json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
    return manifest


def verify_signature(pub, signature, data):
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "message"
        file.write_bytes(data)
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                pub,
                "-rawin",
                "-in",
                file,
                "-sigfile",
                signature,
            ],
            capture_output=True,
            check=False,
            timeout=15,
        )
        check(result.returncode == 0, "signature rejected")


def stage(target, v, source, pub, output):
    check(re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", v), "expected x.y.z")
    # Snapshot the trusted key and manifest. Never unpack arbitrary member paths.
    key = pub.read_bytes()
    check(
        len(key) == 44 and key.startswith(bytes.fromhex("302a300506032b6570032100")),
        "Ed25519 SPKI DER required",
    )
    raw = (source / "bundle.json").read_bytes()
    check(len(raw) <= 16384, "oversized manifest")
    with tempfile.TemporaryDirectory() as tmp:
        pinned = Path(tmp) / "signer.der"
        pinned.write_bytes(key)
        verify_signature(pinned, source / "bundle.sig", raw)
        spec = json.loads(raw)
        check(
            spec["format"] == "remote-ops-bundle-v1" and spec["target"] == target and spec["version"] == v,
            "release mismatch",
        )
        archive = source / "agent.zip"
        check(0 < archive.stat().st_size <= MAX, "invalid package size")
        data = archive.read_bytes()
        check(digest(data) == spec["archive_sha256"], "archive changed")
        name = binary_name(target)
        expected = {name, "agent.manifest"} | (
            {"windows-agent.env.example"}
            if target == "windows_x86_64"
            else {"ops-agent.service", "agent.env.example"}
        )
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            check(set(z.namelist()) == expected and len(z.namelist()) == len(expected), "unexpected entry")
            check(sum(i.file_size for i in z.infolist()) <= MAX, "expanded size limit exceeded")
            files = {path: z.read(path) for path in expected}
        check(spec["sha256"] == {path: digest(raw) for path, raw in files.items()}, "invalid member")
        check(
            architecture(files[name]) == target
            and files["agent.manifest"] == message(target, v, files[name]),
            "binary does not match release",
        )
        verify_signature(pinned, source / "agent.sig", files["agent.manifest"])
    output.mkdir(mode=0o700)
    for member, contents in files.items():
        path = output / member
        with path.open("xb") as f:
            f.write(contents)
        if member == name and os.name != "nt":
            path.chmod(0o755)
    return spec


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    build = sub.add_parser("pack")
    build.add_argument("target", choices=TARGETS)
    build.add_argument("output", type=Path)
    build.add_argument("--binary", type=Path)
    deploy = sub.add_parser("stage")
    deploy.add_argument("target", choices=TARGETS)
    deploy.add_argument("version")
    deploy.add_argument("source", type=Path)
    deploy.add_argument("key", type=Path)
    deploy.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "pack":
        program = args.binary or ROOT / "target" / TARGETS[args.target] / "release" / binary_name(args.target)
        result = pack(args.target, program, args.output)
    else:
        result = stage(args.target, args.version, args.source, args.key, args.output)
    print(json.dumps(result, sort_keys=True))
