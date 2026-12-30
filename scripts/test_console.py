"""Console integration checks using test_enrollment's disposable database and signing key."""

import base64
import datetime as dt
import hashlib
import json
import secrets
import urllib.error
import urllib.request

from sign_delivery import statement


def exercise(url, session, cfg, signer, grant, contracts):
    def call(path, data=None, status=200, *, rev=1, key=None):
        headers = dict(session)
        headers.update(
            {
                "Idempotency-Key": key or secrets.token_hex(12),
                "If-Match": f'"{rev}"',
                "If-Device-Version": "1",
            }
        )
        binary = isinstance(data, bytes)
        headers["Content-Type"] = "application/octet-stream" if binary else "application/json"
        body = data if binary or data is None else json.dumps(data).encode()
        request = urllib.request.Request(url + "/api/v1" + path, data=body, headers=headers)
        try:
            response = urllib.request.urlopen(request, timeout=20)
        except urllib.error.HTTPError as err:
            response = err
        with response:
            raw = response.read()
            assert response.status == status, (
                path,
                response.status,
                status,
                raw[:160] if response.status >= 400 else "",
            )
            result = json.loads(raw) if raw and "json" in response.headers["Content-Type"] else raw
            if contracts:
                contracts[0](request, response, path, result)
            if path == "/auth/login" and status == 200:
                session.update(
                    {
                        "Cookie": response.headers["Set-Cookie"].split(";")[0],
                        "X-CSRF-Token": result["csrf"],
                    }
                )
            return result

    admin = session.copy()
    pwd = secrets.token_hex(18)

    def login(user, password=pwd, status=200):
        call("/auth/login", {"org_id": "demo", "user_id": user, "password": password}, status)

    def activate(invite, status=200):
        body = {k: invite[k] for k in ("org_id", "user_id", "invitation")}
        return call("/auth/activate", dict(body, password=pwd), status)

    assert not call("/users")["initialized"]
    person = {
        "user_id": "review",
        "display_name": "审批人",
        "first_approver": True,
        "reason": "initialization",
    }
    result = call("/users", person)
    call("/users", dict(person, user_id="review2"), 409)
    assert activate(result)["granted"]
    activate(result, 422)
    call("/users/review", {"action": "disable", "reason": "last"}, 409, rev=2)
    call("/users/review", {"action": "invite", "reason": "protected"}, 403, rev=2)
    other = call("/users", dict(person, user_id="view", display_name="巡检", first_approver=False))
    activate(dict(other, org_id="wrong_org"), 422)
    assert not call("/auth/activate", dict(user_id="view", invitation=other["invitation"], password=pwd))["granted"]
    login("view", status=401)

    def stamp(days):
        return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat(
            timespec="milliseconds"
        )

    binding = {
        "user_id": "view",
        "role": "viewer",
        "scope": {"scope": "org"},
        "valid_from": stamp(-1),
        "valid_until": stamp(1),
    }
    request = {
        "action": "bind_role",
        "targets": [],
        "parameters": binding,
        "ticket": "T-1",
        "reason": "permission",
        "redeem_by": stamp(0.01),
        "authorized_until": stamp(0.02),
    }
    approval = call("/approvals", request, 201)["approval_id"]
    decide = "/approvals/" + approval + "/decision"
    decision = {"decision": "approve", "reason": "review"}
    call(decide, decision, 403)
    login("review")
    call("/users", status=403)
    call(decide, decision)
    session.update(admin)
    call("/role-bindings", dict(binding, approval_id=approval), 201)
    login("view")
    viewer = session.copy()
    call("/agent-versions", status=403)
    session.update(admin)
    call("/users/view", {"action": "disable", "reason": "disable"}, rev=2)
    session.update(viewer)
    call("/me", status=401)
    session.update(admin)
    call("/users/view", {"action": "enable", "reason": "enable"}, rev=3)
    reset = call("/users/view", {"action": "invite", "reason": "reset"}, rev=4)
    login("view", status=401)
    activate(reset)
    login("view")
    call("/auth/password", {"current": pwd, "password": secrets.token_hex(20)})
    call("/me", status=401)
    session.update(admin)
    print(
        "PASS: initialization, invitations, independent role approval, deactivation, reset and logout"
    )

    # This fixture signs synthetic bytes only with the ephemeral test key.
    t = "linux_x86_64"
    v = "0.99.1"
    zip_data = b"PK\x03\x04" + secrets.token_bytes(177000)
    agent = b"\x7fELF\x02\x01" + bytes(12) + b">\0" + secrets.token_bytes(501)
    sha = lambda data: hashlib.sha256(data).hexdigest()
    sig = lambda msg: base64.b64encode(signer.sign(msg)).decode()
    header = {
        "target": t,
        "version": v,
        "installer_size": len(zip_data),
        "installer_signature": sig(statement(dict(cfg, version=v, packages={t: sha(zip_data)}), t)),
        "agent_signature": sig(f"remote-ops-v1\n{t}\n{v}\n{sha(agent)}\n".encode()),
    }
    data = b"ROPS1\n" + json.dumps(header, separators=(",", ":")).encode() + b"\n" + zip_data + agent

    def upload(data, status):
        root = "/agent-uploads/" + secrets.token_hex(16)
        for i in range(0, len(data), 163840):
            path = root + "/chunks/" + str(i // 163840)
            for _ in range(2):
                call(path, data[i : i + 163840], 204)
            call(path, b"bad", 409)
        call(root + "/commit", {"size": len(data), "sha256": sha(data)}, status)

    upload(data + b"x", 422)
    upload(data, 200)
    upload(data, 200)
    assert call(f"/agent-versions/{t}/{v}/export") == data

    def change(dest, previous, status=200):
        call(
            f"/agent-versions/{t}/{dest}/default",
            {"previous": previous, "reason": "installation"},
            status,
        )

    change(v, cfg["version"])
    change(cfg["version"], cfg["version"], 409)
    assert call("/agent-downloads/" + t) == zip_data
    assert call(grant)["version"] == v
    call(grant, {"action": "issue", "installer_version": cfg["version"]}, 409)
    call(grant, {"action": "issue", "installer_version": v})
    change(cfg["version"], v)
    call(f"/agent-versions/{t}/{v}/archive", {"archived": True, "reason": "pinned"}, 409)
    assert call(grant)["version"] == v
    assert call("/agent-downloads/" + t + "?version=" + v) == zip_data
    call(grant, {"action": "revoke"})
    assert call(grant)["version"] == cfg["version"]
    archive = f"/agent-versions/{t}/{v}/archive"
    call(archive, {"archived": True, "reason": "archive"})
    call(f"/agent-downloads/{t}?version={v}", status=409)
    change(v, cfg["version"], 409)
    call(archive, {"archived": False, "reason": "restore"})
    print("PASS: signed upload, tampering, repeated chunks, export, version pinning and rollback")
