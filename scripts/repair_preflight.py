"""Offline check of a protected Agent configuration. Never prints endpoints or service tokens."""
import argparse
import base64
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit


def require(ok, message):
    if not ok:
        raise ValueError(message)


def validate(der, expected, source):
    require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100"),
            "expected a 44-byte Ed25519 permit SPKI")
    digest = hashlib.sha256(der).hexdigest()
    require(digest == expected.lower(), "permit public-key fingerprint mismatch")
    pin = base64.b64encode(der[12:]).decode("ascii")
    settings = {}
    for line in source.splitlines():
        name, sep, value = line.strip().partition("=")
        if not sep or name not in {"OPS_PROBES", "OPS_NATIVE_SERVICES", "OPS_REPAIR_PIN", "OPS_RESTART_TOKENS", "OPS_IDENTITY_EPOCH"}:
            continue
        require(name not in settings, "duplicate setting " + name)
        if len(value) > 1 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        settings[name] = value
    require(settings.get("OPS_IDENTITY_EPOCH") == "1", "unsupported identity epoch")
    require(settings.get("OPS_REPAIR_PIN", pin) == pin, "existing pin differs, review locally")
    probes = json.loads(settings.get("OPS_PROBES", "{}"))
    tokens = json.loads(settings.get("OPS_RESTART_TOKENS", "{}"))
    native = json.loads(settings.get("OPS_NATIVE_SERVICES", "{}"))
    require(isinstance(native, dict) and len(native) <= 16, "invalid service registry")
    require(isinstance(probes, dict) and 0 < len(probes.keys() | native.keys()) <= 32, "configure 1 to 32 probes")
    used = set()
    for alias, item in native.items():
        require(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", alias) and isinstance(item, dict)
                and set(item) <= {"service", "start", "restart"}, "unexpected service binding")
        name = item.get("service")
        require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name)
                and ".." not in name and name.lower() not in used, "invalid or repeated service name")
        used.add(name.lower())
        require(all(isinstance(item.get(k,False),bool) for k in ("start","restart")), "invalid permission")
        require(not item.get("restart") or alias in probes, "restart requires a health check")
        require(alias not in tokens, "ambiguous service binding")
    require(isinstance(tokens, dict) and set(tokens) <= set(probes), "unknown restart target")
    for name, url in probes.items():
        require(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name) and isinstance(url, str), "invalid probe")
        parts = urlsplit(url)
        require(parts.scheme == "http" and parts.hostname and ipaddress.ip_address(parts.hostname).is_loopback
                and "@" not in parts.netloc and "?" not in url and "#" not in url
                and (parts.port is None or parts.port > 0), "invalid loopback URL")
    require(all(isinstance(t, str) and re.fullmatch("[0-9a-fA-F]{64}", t) for t in tokens.values()),
            "expected a separate 32-byte hexadecimal secret per restart target")
    require(len(set(tokens.values())) == len(tokens), "do not share service secrets")
    return dict(pin=pin, configured="OPS_REPAIR_PIN" in settings, probes=sorted(probes), restart=sorted(tokens),
                native=sorted(native))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--permit", type=Path, required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--env-file", type=Path, required=True)
    opts = parser.parse_args()
    try:
        require(not opts.env_file.is_symlink() and opts.env_file.stat().st_size < 65536, "invalid env file")
        require(not opts.permit.is_symlink() and opts.permit.stat().st_size == 44, "invalid public key")
        info = validate(opts.permit.read_bytes(), opts.expected_sha256, opts.env_file.read_text(encoding="utf-8-sig"))
    except (ValueError, TypeError, OSError, RecursionError):
        # Even parser errors can include sensitive input.
        parser.exit(1, "Preflight failed. Check the trusted fingerprint, identity and local service configuration.\n")
    print("Probe names:", ", ".join(info["probes"]))
    print("Restart opt-ins:", ", ".join(info["restart"]) or "none")
    print("Native aliases:", ", ".join(info["native"]) or "none")
    print("Offline format check only. Run ops-agent --service-check under the service identity and verify OS permissions.")
    if not info["configured"]:
        print("Missing public pin. Add this line to the protected Agent service environment:")
        print("OPS_REPAIR_PIN=" + info["pin"])


if __name__ == "__main__":
    main()
