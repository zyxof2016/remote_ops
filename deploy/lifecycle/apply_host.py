"""Compatibility for the 0.2.2 host service. Only apply a committed successor for this host."""

import json
import os
import subprocess
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.x509.oid import NameOID

root = Path("/data/remote-ops").resolve()
folder = root / "agent/identity"
current = x509.load_pem_x509_certificate((folder / "client.crt").read_bytes())
device = current.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
state = folder / "state"
marker = state / "host-renewal.ready"
if not marker.exists():
    raise SystemExit(0)


def bounded(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_size > 16384:
        raise ValueError("invalid renewal file")
    with os.fdopen(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        return f.read(16385)


slot = bounded(marker).decode("ascii")
if not slot.isdigit() or len(slot) > 12:
    raise ValueError("invalid slot")
path = state / device / "renewals" / (slot + ".active")
if path.resolve() != path:
    raise ValueError("unexpected link")
cert, key = map(bytes, json.loads(bounded(path)))
new = x509.load_pem_x509_certificate(cert)
if (
    new.subject != current.subject
    or new.public_key().public_numbers()
    != load_pem_private_key(key, None).public_key().public_numbers()
):
    raise ValueError("identity or private key mismatch")
subprocess.run(
    [
        "openssl",
        "verify",
        "-trusted",
        root / "etc/agent-issuer.crt",
        "-purpose",
        "sslclient",
    ],
    input=cert,
    check=True,
)
if (
    new.not_valid_after <= current.not_valid_after
    and new.serial_number != current.serial_number
):
    raise ValueError("not a newer certificate")
if new.serial_number != current.serial_number:
    # Both writes are root-only. The original service keeps its current key in
    # memory until the verified pair is installed. Reapplying is idempotent.
    for name, data in [("client.key", key), ("client.crt", cert)]:
        target = folder / name
        temp = folder / (name + ".new")
        temp.write_bytes(data)
        os.chown(temp, 0, folder.stat().st_gid)
        temp.chmod(0o640)
        os.replace(temp, target)
    subprocess.run(["systemctl", "try-restart", "remote-ops-agent.service"], check=True)
marker.unlink(missing_ok=True)
