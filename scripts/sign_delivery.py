"""Sign a verified, fresh candidate. Only the public key and detached signatures are shipped."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)
from distribute import TARGETS, check, digest, version


def protected(blob, init):
    # stdin/stdout are private pipes. No private values in arguments or logs.
    action = "Protect" if init else "Unprotect"
    cmd = (
        """$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
[byte[]]$buf=[Convert]::FromBase64String([Console]::ReadLine())
$out=[Security.Cryptography.ProtectedData]::"""
        + action
        + """($buf,$null,'CurrentUser')
[Console]::WriteLine([Convert]::ToBase64String($out))"""
    )
    r = subprocess.run(
        ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", cmd],
        input=base64.b64encode(blob) + b"\n",
        stdout=subprocess.PIPE,
        check=True,
        timeout=30,
    )
    return base64.b64decode(r.stdout.strip(), validate=True)


def public(key):
    return key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )


def keypair(path, create):
    if create:
        k = Ed25519PrivateKey.generate()
        with path.open("xb") as out:
            out.write(protected(k.private_bytes_raw(), True))
        return k
    check(
        not path.is_symlink() and not path.stat().st_mode & 0o077,
        "restrict private envelope permissions",
    )
    if path.suffix == ".dpapi":
        return Ed25519PrivateKey.from_private_bytes(protected(path.read_bytes(), False))
    k = load_pem_private_key(path.read_bytes(), password=None)
    check(isinstance(k, Ed25519PrivateKey), "Ed25519 key required")
    return k


def statement(cfg, target):
    return "remote-ops-installer-v1\n{}\n{}\n{}\n{}\n{}\n{}\n".format(
        target,
        cfg["version"],
        cfg["origin"],
        cfg["host"],
        cfg["port"],
        cfg["packages"][target],
    ).encode("ascii")


def sign(root, key):
    from distribute import architecture, binary_name, message

    original = (root / "SHA256SUMS").read_bytes()
    hashes = {line[66:]: line[:64] for line in original.decode("ascii").splitlines()}
    check(not any(p.is_symlink() for p in root.rglob("*")), "no links in candidates")
    files = {
        p.relative_to(root).as_posix(): digest(p.read_bytes())
        for p in root.rglob("*")
        if p.is_file() and p != root / "SHA256SUMS"
    }
    check(hashes == files, "candidate checksum manifest changed")
    directory = root / "server/installers"
    cfg = json.loads((directory / "config.json").read_text())
    check(
        cfg["version"] == version() and "signatures" not in cfg,
        "unexpected version or already signed",
    )
    cfg["signatures"] = {}
    for target in TARGETS:
        path = root / target
        artifact = directory / (target + ".zip")
        check(
            digest(artifact.read_bytes()) == cfg["packages"][target], "wrong candidate"
        )
        with zipfile.ZipFile(artifact) as z:
            contents = {n: z.read(n) for n in z.namelist()}
            check(len(contents) == len(z.infolist()), "duplicate member")
        exe = binary_name(target)
        expected = {exe, "README.txt"} | (
            {"ops-enroll.exe", "install.cmd", "install.ps1"}
            if target == "windows_x86_64"
            else {"ops-enroll", "install.sh"}
        )
        check(
            contents.keys() == expected and architecture(contents[exe]) == target,
            "invalid platform or member",
        )
        check(
            message(target, version(), contents[exe])
            == (path / "agent.manifest").read_bytes(),
            "agent mismatch",
        )
        bundle = json.loads((path / "bundle.json").read_text())
        check(
            digest((path / "agent.zip").read_bytes()) == bundle["archive_sha256"],
            "invalid upgrade bundle",
        )
        for name, src in [
            ("bundle.sig", "bundle.json"),
            ("agent.sig", "agent.manifest"),
        ]:
            (path / name).write_bytes(key.sign((path / src).read_bytes()))
        raw = (
            json.dumps(
                {
                    "target": target,
                    "version": cfg["version"],
                    "sha256": {n: digest(data) for n, data in contents.items()},
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode()
        with zipfile.ZipFile(artifact, "a") as z:
            for name, data in [("contents.json", raw), ("contents.sig", key.sign(raw))]:
                z.writestr(zipfile.ZipInfo(name), data)
        cfg["packages"][target] = digest(artifact.read_bytes())
        cfg["signatures"][target] = base64.b64encode(
            key.sign(statement(cfg, target))
        ).decode()
    (directory / "config.json").write_text(json.dumps(cfg, indent=2) + "\n")
    manifest = "".join(
        digest(f.read_bytes()) + "  " + f.relative_to(root).as_posix() + "\n"
        for f in sorted(root.rglob("*"))
        if f.is_file() and f != root / "SHA256SUMS"
    ).encode("ascii")
    (root / "SHA256SUMS").write_bytes(manifest)
    (root / "SHA256SUMS.sig").write_bytes(key.sign(manifest))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", type=Path)
    parser.add_argument("pin", type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--init-dpapi", action="store_true")
    action.add_argument("--sign", type=Path)
    args = parser.parse_args()
    if args.init_dpapi:
        check(
            args.key.suffix == ".dpapi" and not args.pin.exists(),
            "use a new .dpapi envelope and a new public key",
        )
        k = keypair(args.key, True)
        check(
            public(k) == public(keypair(args.key, False)), "envelope did not round trip"
        )
        with args.pin.open("xb") as f:
            f.write(public(k))
        args.pin.chmod(0o644)
    else:
        k = keypair(args.key, False)
        check(public(k) == args.pin.read_bytes(), "unexpected release key")
        sign(args.sign.resolve(), k)
        from portable import export
        root = args.sign.resolve()
        export(root, root.with_name(root.name + "-uploads"))
    print("Ed25519 SPKI sha256", hashlib.sha256(public(k)).hexdigest())
