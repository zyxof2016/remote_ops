"""Native TOTP contract and storage checks, only on demo.py's disposable database."""

import base64
import hashlib
import hmac
import time


def exercise(manager):
    assert manager.root.name.startswith("ops-demo-")
    api = manager.api
    first = manager.login("mfa_qa")
    other = manager.login("mfa_qa")
    password = manager.passwords["mfa_qa"]
    assert api("/auth/mfa", who=first) == {"available": True, "enabled": False, "devices": []}
    create = {"action": "begin", "password": password}
    api("/auth/mfa", create, who=first, csrf=False, status=403)
    api("/auth/mfa", dict(create, password="wrong"), who=first, status=403)
    enroll = api("/auth/mfa", create, who=first)
    assert len(enroll["qr"]) == enroll["width"] ** 2
    secret = base64.b32decode(enroll["secret"])
    counter = int(time.time()) // 30
    mac = hmac.new(secret, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 15
    number = int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff
    code = f"{number % 1_000_000:06d}"
    confirm = {"action": "confirm", "code": code}
    api("/auth/mfa", confirm, who=other, status=403)
    assert api("/auth/mfa", confirm, who=first)["enabled"]
    api("/me", who=other, status=401)
    api("/auth/mfa", create, who=first, status=409)
    auth = {"org_id": "org_01", "user_id": "mfa_qa", "password": password}
    assert api("/auth/login", auth, who=None, status=401)["code"] == "mfa_required"
    assert api("/auth/login", dict(auth, code=code), who=None, status=403)["code"] == "mfa_invalid"
    disable = {"action": "disable", "password": password, "code": code}
    api("/auth/mfa", disable, who=first, status=403)
    api("/auth/mfa", disable, who=first, status=429)
    stored = manager.run(
        "psql", "-X", "-h", manager.root, "-U", "ops", "-d", "postgres", "-qAtc",
        """SELECT encode(sealed,'hex'),pending_login IS NULL FROM ops.console_totp
           WHERE user_id='mfa_qa' AND enabled_at IS NOT NULL;
           SELECT details::text FROM ops.audit_log WHERE actor_id='mfa_qa'""", capture_output=True,
    ).stdout
    assert stored.splitlines()[0].endswith("|t")
    assert secret.hex() not in stored and enroll["secret"] not in stored and '"' + code + '"' not in stored
    print("PASS TOTP contract, password recheck, binding isolation, session invalidation, replay rejection and throttling", flush=True)
