"""Stage the signed server payload under an administrator-owned local release root."""

import argparse
import os
import re
import tempfile
from pathlib import Path

from distribute import architecture, check, digest, verify_signature


def install(source, signature, pub, base, activate=False):
    # Run this trusted copy, along with distribute.py, outside the candidate tree.
    data = (source / "SHA256SUMS").read_bytes()
    check(0 < len(data) < 65536, "unexpected manifest size")
    key = pub.read_bytes()
    check(
        len(key) == 44 and key.startswith(bytes.fromhex("302a300506032b6570032100")),
        "Ed25519 public key required",
    )
    with tempfile.TemporaryDirectory() as td:
        pinned = Path(td) / "signer.der"
        pinned.write_bytes(key)
        verify_signature(pinned, signature, data)
    files = {}
    for line in data.decode("ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_@./-]+)", line)
        check(match and all(p not in {"", ".", ".."} for p in match[2].split("/")), "unsafe release path")
        if not match[2].startswith("server/"):
            continue
        name = match[2].removeprefix("server/")
        check(name not in files, "duplicate release member")
        item = source / match[2]
        check(
            item.is_file() and item.resolve().is_relative_to((source / "server").resolve()),
            "missing server member",
        )
        content = item.read_bytes()
        check(digest(content) == match[1], "server payload changed")
        files[name] = content
    check(architecture(files.get("ops-server", b"")) == "linux_x86_64", "expected Linux x86_64 server")
    check(base.is_dir() and not base.is_symlink() and not base.stat().st_mode & 0o022, "use a protected root")
    new = base / digest(data)
    current = base / "current"
    if activate:
        check(current.is_symlink() or not current.exists(), "current must be a release symlink")
    with tempfile.TemporaryDirectory(dir=base) as td:
        staging = Path(td) / "release"
        staging.mkdir(mode=0o755)
        for name, content in files.items():
            dest = staging / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            dest.chmod(0o755 if name == "ops-server" else 0o644)
        if new.exists() or new.is_symlink():
            check(
                not new.is_symlink() and new.is_dir() and not new.stat().st_mode & 0o022,
                "invalid staged directory",
            )
            existing = set()
            for path in new.rglob("*"):
                check(not path.is_symlink() and not path.stat().st_mode & 0o022, "unsafe staged member")
                if not path.is_dir():
                    check(path.is_file(), "unexpected staged member")
                    existing.add(path.relative_to(new).as_posix())
            check(existing == set(files), "staged file inventory changed")
            for name, content in files.items():
                target = new / name
                check(
                    target.resolve() == target.absolute() and target.read_bytes() == content, "release drift"
                )
        else:
            staging.rename(new)
        if activate:
            link = Path(td) / "link"
            link.symlink_to(new.name, target_is_directory=True)
            os.replace(link, current)
    return new


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("signer", type=Path)
    parser.add_argument("root", type=Path)
    parser.add_argument(
        "--activate", action="store_true", help="atomically change current without restarting the service"
    )
    args = parser.parse_args()
    print(install(args.source, args.signature, args.signer, args.root, args.activate))
