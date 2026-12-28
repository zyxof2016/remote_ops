"""Trusted deployment-side verification for a single direct issuing CA and exact Mosquitto ACLs."""

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def openssl(*args, check=True):
    return subprocess.run(
        ["openssl", *args],
        env={**os.environ, "LC_ALL": "C"},
        capture_output=True,
        text=True,
        check=check,
        timeout=15,
    )


def principal(device, epoch):
    require(
        re.fullmatch(r"dev_[0-9a-f]{32}", device) and type(epoch) is int and epoch >= 1,
        "invalid broker identity",
    )
    return device if epoch == 1 else f"{device}.e{epoch}"


def acl(devices):
    # The server alone has wildcard reads. No device can choose a second client identity or epoch.
    def topics(device, epoch, server):
        lines = ["user " + ("ops_server" if server else principal(device, epoch))]
        for stream in ("presence", "metrics", "events", "receipts"):
            mode = "read" if (stream == "receipts") != server else "write"
            lines.append(f"topic {mode} v1/devices/{device}/{epoch}/{stream}")
        return lines

    lines = topics("+", "+", True)
    for device, epoch in sorted(devices.items()):
        lines.extend(topics(device, epoch, False))
    return "\n".join(lines) + "\n"


def leaf(ca, crl, device, item, revoked):
    epoch = item["epoch"]
    cert = Path(item["certificate"])
    expected = principal(device, epoch)
    require(cert.read_bytes().count(b"BEGIN CERTIFICATE") == 1, "single client certificate expected")
    details = openssl(
        "x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253", "-serial"
    ).stdout.splitlines()
    require(len(details) == 2 and details[0] == "subject=CN=" + expected, "client subject mismatch")
    serial = f"{int(details[1].split('=')[1], 16):X}"
    require(0 < len(serial) <= 64 and serial != "0", "invalid certificate serial")
    opts = ["verify", "-trusted", ca, "-purpose", "sslclient"]
    openssl(*opts, "-no_check_time", cert)
    result = openssl(*opts, "-crl_check", "-CRLfile", crl, cert, check=False)
    if revoked:
        errors = re.findall(r"error (\d+) at (\d+) depth lookup:", result.stderr + result.stdout)
        require(result.returncode == 2 and errors == [("23", "0")], "CA has not confirmed leaf revocation")
    else:
        require(result.returncode == 0, "replacement not trusted, expired or revoked")
    return {"epoch": epoch, "serial": serial}


def sign(request, signing_key, destination):
    require(request["connections_drained"] is True, "operator must verify disconnection on all brokers")
    dev = request["device_id"]
    kind = request["kind"]
    require(kind in ("rotate", "quarantine", "disable"), "unknown action")
    require((request.get("replacement") is not None) == (kind == "rotate"), "unexpected replacement")
    ca, crl, policy = [Path(request[k]) for k in ("ca_file", "crl_file", "acl_file")]

    def digests():
        return {
            name + "_sha256": hashlib.sha256(p.read_bytes()).hexdigest()
            for name, p in [("ca", ca), ("crl", crl), ("acl", policy)]
        }

    fingerprints = digests()
    require(ca.read_bytes().count(b"BEGIN CERTIFICATE") == 1, "use exactly one trusted CA")
    verify = openssl("crl", "-in", crl, "-noout", "-verify", "-CAfile", ca, "-lastupdate", "-nextupdate")
    require("verify OK" in verify.stderr + verify.stdout, "CRL signature rejected")
    times = [
        int(
            dt.datetime.strptime(s.split("=", 1)[1], "%b %d %H:%M:%S %Y GMT")
            .replace(tzinfo=dt.timezone.utc)
            .timestamp()
        )
        for s in verify.stdout.splitlines()
        if s.startswith(("lastUpdate=", "nextUpdate="))
    ]
    now = int(time.time())
    require(len(times) == 2 and times[0] <= now < times[1], "CRL is stale or not yet valid")
    revoked = sorted(
        [leaf(ca, crl, dev, item, True) for item in request["revoked"]], key=lambda r: r["epoch"]
    )
    replacement = leaf(ca, crl, dev, request["replacement"], False) if kind == "rotate" else None
    active = request["active"]
    require(active.get(dev) == (replacement["epoch"] if replacement else None), "wrong ACL identity")
    require(policy.read_bytes() == acl(active).encode(), "deployed ACL differs from expected inventory")
    require(digests() == fingerprints, "evidence inputs changed")
    statement = {
        k: request[k]
        for k in ("reference", "org_id", "device_id", "change_id", "kind", "connections_drained")
    }
    statement.update(
        purpose="remote-ops-broker-v1",
        revoked=revoked,
        replacement=replacement,
        issued_at=now,
        expires_at=min(now + 600, times[1]),
        **fingerprints,
    )
    destination.mkdir(mode=0o700)
    payload = destination / "statement.json"
    payload.write_bytes(json.dumps(statement, sort_keys=True, separators=(",", ":")).encode())
    openssl(
        "pkeyutl",
        "-sign",
        "-rawin",
        "-inkey",
        signing_key,
        "-in",
        payload,
        "-out",
        destination / "statement.sig",
    )


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    render = commands.add_parser("acl", help="render an exact ACL into a new file")
    render.add_argument("inventory", type=Path)
    render.add_argument("file", type=Path)
    issue = commands.add_parser("sign", help="attest to a confirmed change")
    issue.add_argument("request", type=Path)
    issue.add_argument("signing_key", type=Path)
    issue.add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.action == "acl":
        data = acl(json.loads(args.inventory.read_bytes()))
        with args.file.open("xb") as out:
            out.write(data.encode())
    else:
        sign(json.loads(args.request.read_bytes()), args.signing_key, args.destination)
