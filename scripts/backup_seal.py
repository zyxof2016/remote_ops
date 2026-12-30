"""Encrypt verified backups for two independent custodians. Never transfer anything."""
import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

import database


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def envelope(src, dest, cert):
    run("openssl","x509","-in",cert,"-noout","-checkend","0",stdout=subprocess.DEVNULL)
    run("openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-in",src,
        "-out",dest,"-recip",cert,"-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256")


def seal(src, dest, key, db_cert, key_cert):
    if key.is_symlink() or not key.is_file() or key.stat().st_mode & 0o027:
        raise ValueError("protected local key required")
    recipients = [run("openssl","x509","-in",p,"-pubkey","-noout",capture_output=True).stdout for p in (db_cert,key_cert)]
    if recipients[0] == recipients[1]:
        raise ValueError("use two independent recipients")
    dump=src/"ops.dump"
    manifest=src/"manifest.json"
    meta=json.loads(manifest.read_text())
    if database.digest(dump)!=meta["sha256"] or not meta["counts"].get("console_totp",0):
        raise ValueError("expected verified backup with enrolled users")
    if not key.stat().st_size:
        raise ValueError('missing recovery key')
    if dest.exists():
        raise ValueError("new output directory required")
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        p=Path(temp)
        for item in (dump,manifest):
            envelope(item,p/(item.name+".cms"),db_cert)
        envelope(key,p/"factor.cms",key_cert)
        for item in p.iterdir():
            run("openssl","cms","-cmsout","-inform","DER","-in",item,"-noout")
        p.rename(dest)
    return meta["sha256"]


def drill(src,db_private,key_private,server):
    with tempfile.TemporaryDirectory() as tmp:
        dest=Path(tmp)
        for name in ("ops.dump","manifest.json","factor"):
            run("openssl","cms","-decrypt","-binary","-inform","DER","-in",src/(name+".cms"),
                "-inkey",key_private if name=="factor" else db_private,"-out",dest/name)
        restored=database.restore(dest)
        from urllib.parse import urlsplit
        target=urlsplit(os.environ["OPS_RESTORE_DATABASE_URL"])
        url=target._replace(path="/"+restored["isolated_database"]).geturl()
        env=dict(os.environ,DATABASE_URL=url,OPS_TOTP_KEY_FILE=str(dest/"factor"))
        run(server,"check-factors",env=env)
        return json.loads((dest/"manifest.json").read_text())["sha256"],restored


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_subparsers(dest="action",required=True)
    create=actions.add_parser("seal")
    restore=actions.add_parser("drill")
    receipt=actions.add_parser("confirm-drill",help="record an independently verified drill on the source")
    receipt.add_argument("sha256")
    for arg in ("src","dest","key","db_cert","key_cert"):
        create.add_argument(arg,type=Path)
    for arg in ("src","db_private","key_private","server"):
        restore.add_argument(arg,type=Path)
    args=parser.parse_args()
    if args.action=="confirm-drill":
        env=database.db_env("DATABASE_URL")
        if database.sql(env, "SELECT archive_sha256 FROM ops.console_backup_status WHERE kind='sealed'") != args.sha256:
            raise ValueError("receipt does not match the latest sealed archive")
        database.record(env, "drill",args.sha256)
    elif args.action=="seal":
        sha=seal(args.src,args.dest,args.key,args.db_cert,args.key_cert)
        database.record(database.db_env("DATABASE_URL"),"sealed",sha)
        print("Sealed locally. Deliver separately using the approved channels.")
    else:
        sha,data=drill(args.src,args.db_private,args.key_private,args.server)
        # Do not require or use production connectivity in an isolated drill.
        print(json.dumps(dict(data,sha256=sha)))
