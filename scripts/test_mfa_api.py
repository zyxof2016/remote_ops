"""Native TOTP contract and storage checks, only on demo.py's disposable database."""

import base64
import hashlib
import hmac
import time


def exercise(manager):
    assert manager.root.name.startswith("ops-demo-")
    api = manager.api
    credentials = {"user_id": "mfa_qa", "password": manager.passwords["mfa_qa"]}
    options = api("/auth/login/start", credentials, who=None)
    assert [(x["org_id"], x["mfa"]) for x in options["organizations"]] == [("org_01", "none")]
    selection = {"org_id": "org_01", "challenge": options["challenge"]}
    api("/auth/login/complete", dict(selection, org_id="org_02"), who=None, status=401)
    api("/auth/login/enroll", selection, who=None, status=401)
    api("/auth/login/complete", selection, who=None)
    api("/auth/login/complete", selection, who=None, status=401)
    stale = api("/auth/login/start", credentials, who=None)
    manager.run("psql", "-X", "-h", manager.root, "-U", "ops", "-d", "postgres", "-qAtc",
                "UPDATE ops.console_signins SET expires_at=now()-interval '1 minute' WHERE user_id='mfa_qa'")
    api("/auth/login/complete", dict(selection, challenge=stale["challenge"]), who=None, status=401)
    print("PASS password discovery, organization scope and single-use expiring proof", flush=True)
    first = manager.login("mfa_qa")
    other = manager.login("mfa_qa")
    password = manager.passwords["mfa_qa"]
    assert api("/auth/mfa", who=first) == {"available": True, "enabled": False, "locked": False, "devices": [], "required": False, "policy_version": 0}
    directory = api("/organizations", who=first)
    assert directory["home_org"] == "org_01" and directory["platform_until"] is None
    assert [o["org_id"] for o in directory["items"]] == ["org_01"]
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
    import secrets
    # Lost authenticator. The old login remains effective until the second
    # independent decision. Only then may the factor change.
    admin = manager.login("admin")
    reviewer = manager.login("review")
    api("/organizations", {"action":"disable", "org_id":"org_02", "reason":"denial", "revision":1, "code":"000000"}, who=reviewer, status=403)
    api("/inspection-access", who=first, status=403)
    assert all(x["status"]=="missing" for x in api("/inspection-access",who=admin)["backups"])
    claim = dict(auth, proof=secrets.token_hex(32))
    api("/auth/recovery",claim,who=None,origin="https://invalid.example",status=403)
    proposed = api("/auth/recovery",claim,who=None,origin=manager.url)
    key = base64.b32decode(proposed["secret"])
    mac = hmac.new(key,(int(time.time())//30).to_bytes(8,"big"),hashlib.sha1).digest()
    position = mac[-1]&15
    otp = f"{(int.from_bytes(mac[position:position+4],'big') & 0x7fffffff)%1000000:06d}"
    api("/auth/recovery",dict(claim,code=otp,proof=secrets.token_hex(32)),who=None,status=403)
    case = api("/auth/recovery",dict(claim,code=otp),who=None)
    route = "/approvals/"+case["approval_id"]
    approve = {"decision":"approve","reason":"confirmed locally"}
    api(route+"/decision",approve,who=reviewer,etag=1,status=422)
    approve["identity_verified"]=True
    a=api(route+"/decision",approve,who=reviewer,etag=1)
    assert a["state"]=="pending" and a["first_review"]["reviewer"]=="review"
    api(route+"/decision",approve,who=reviewer,etag=2,status=403)
    api("/me",who=first)
    final=api(route+"/decision",approve,who=admin,etag=2)
    assert final["consumed"] and final["state"]=="approved"
    api("/me",who=first,status=401)
    api("/auth/login",auth,who=None,status=401)
    assert manager.run("psql","-X","-h",manager.root,"-U","ops","-d","postgres","-qAtc",
                       "SELECT count(*) FROM ops.console_rebind",capture_output=True).stdout.strip()=="0"
    print("PASS independent recovery checks, prior session invalidation and no password-only fallback",flush=True)


def recovery_drill(root, env, server):
    """Disposable recipients, factor and source database. No external delivery."""
    import json
    import subprocess
    import sys
    from pathlib import Path
    assert root.name.startswith("ops-demo-")
    scripts=Path(__file__).resolve().parent
    stage=dict(env,OPS_RESTORE_DATABASE_URL=env["DATABASE_URL"])

    def call(script,*args):
        return subprocess.run([sys.executable,"-B",scripts/script,*args],env=stage,check=True,
                              text=True,stdout=subprocess.PIPE).stdout

    for name in ["db","key"]:
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=isolated-"+name,"-keyout",root/(name+".key"),"-out",root/(name+".crt")],
                       check=True,stderr=subprocess.DEVNULL)
    source=root/"dump"
    out=root/"cms"
    digest=json.loads(call("database.py","backup",source))["sha256"]
    call("backup_seal.py","seal",source,out,root/"totp.key",root/"db.crt",root/"key.crt")
    result=json.loads(call("backup_seal.py","drill",out,root/"db.key",root/"key.key",server))
    assert result["frozen"] and result["sha256"]==digest and result["counts"]["console_totp"]==1
    call("backup_seal.py","confirm-drill",digest)
    print("PASS encrypted database, separate MFA custodian, frozen restore, factor verification and receipt")
