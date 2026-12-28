"""Socket-activated device CA. The only input affecting the subject is a server-chosen device ID."""
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def issue(raw, directory, key_path):
    try:
        request = json.loads(raw)
        device = request["device"]
        if not re.fullmatch("dev_[a-f0-9]{32}", device):
            raise ValueError
        csr = x509.load_pem_x509_csr(request["csr"].encode("ascii"))
        public = csr.public_key()
        if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
            raise ValueError
        if not csr.is_signature_valid:
            raise ValueError
    except (TypeError, ValueError, KeyError, AttributeError):
        return b"invalid"
    issuer = x509.load_pem_x509_certificate((directory / "agent-issuer.crt").read_bytes())
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if key.public_key().public_numbers() != issuer.public_key().public_numbers():
        raise RuntimeError("CA mismatch")
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    expires = now + dt.timedelta(days=365)
    if expires >= issuer.not_valid_after.replace(tzinfo=dt.timezone.utc):
        raise RuntimeError("renew the device CA")
    # Never copy the CSR's subject, SANs, extensions or certificate usage.
    cert = (x509.CertificateBuilder()
            .issuer_name(issuer.subject)
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device)]))
            .public_key(public).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(expires)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return json.dumps({
        "serial": format(cert.serial_number, "X"),
        "expires_at": expires.isoformat(),
        "certificate": cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "ca": (directory / "issuer.crt").read_text(encoding="ascii")
    }).encode("ascii")


if __name__ == "__main__":
    sys.stdout.buffer.write(issue(sys.stdin.buffer.read(16384), Path("/data/remote-ops/etc"),
                                  Path(os.environ["CREDENTIALS_DIRECTORY"]) / "issuer.key"))
