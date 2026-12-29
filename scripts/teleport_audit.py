#!/usr/bin/env python3
"""Forward preselected Teleport audit JSON lines. Does not connect to Teleport.

Read trusted, per-cluster exports in order. Stop at the first rejected line so
the durable source can be retried. Replay of accepted UIDs is idempotent.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import urlsplit


def project(event, cluster):
    if not isinstance(event, dict) or event.get("cluster_name", cluster) != cluster:
        raise ValueError
    lock = event.get("event") in ("lock.created", "lock.deleted")
    if not lock and event.get("event") not in ("session.start", "session.end", "session.upload"):
        return None
    # Never forward commands, network addresses, tokens, URLs or raw identity.
    out = {"cluster_name": cluster}
    fields = ("event", "uid", "time")
    if not lock:
        fields += ("sid", "user", "server_id", "login")
    for name in fields:
        if name in event:
            if not isinstance(event[name], str) or len(event[name]) > 256:
                raise ValueError
            out[name] = event[name]
    if "success" in event:
        if event["success"] is not True:
            raise ValueError
        out["success"] = True
    if lock:
        # The lock creator isn't the SSH user. Never infer a session from a
        # user/role lock. Some versions also emit a deprecated top-level target.
        meta = event.get("lock", {})
        if not isinstance(meta, dict):
            raise ValueError
        target = meta.get("target") or event.get("target")
        if (not isinstance(target, dict) or set(target) != {"access_request"}
                or not isinstance(target["access_request"], str)
                or event.get("target") not in (None, {}, target)
                or "sid" in event):
            raise ValueError
        out["lock_request"] = target["access_request"]
    if out["event"] == "session.start":
        identity = event.get("identity") or {}
        if not isinstance(identity, dict):
            raise ValueError
        requests = event.get("access_requests", identity.get("access_requests"))
        if (not isinstance(requests, list) or len(requests) != 1
                or not isinstance(requests[0], str)
                or identity.get("access_requests", requests) != requests):
            raise ValueError
        out["access_requests"] = requests
        # Preserve evidence of MFA without exporting its device identifier.
        mfa = event.get("with_mfa")
        if mfa is not None:
            if not isinstance(mfa, str) or not re.fullmatch(
                    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", mfa
            ) or mfa == "00000000-0000-0000-0000-000000000000":
                raise ValueError
            out["mfa_present"] = True
    return out


def forward(origin, key_file, cluster, lines):
    addr = urlsplit(origin)
    if (addr.scheme != "https" or not addr.hostname or addr.username is not None
            or origin != "https://" + addr.netloc or not cluster):
        raise ValueError
    with os.fdopen(os.open(key_file, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
        mode = os.fstat(f.fileno()).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError
        key = f.read(128).strip()
    if not re.fullmatch(rb"[0-9a-f]{64}", key):
        raise ValueError
    conn = http.client.HTTPSConnection(addr.hostname, addr.port, timeout=8)
    count = 0
    try:
        for count, raw in enumerate(lines, 1):
            if len(raw) > 1024 * 1024:
                raise ValueError
            event = project(json.loads(raw), cluster)
            if not event:
                continue
            conn.request("POST", "/api/v1/teleport/audit", json.dumps(event), {
                "Content-Type": "application/json", "X-Ops-Teleport": key.decode("ascii")
            })
            response = conn.getresponse()
            data = response.read(4096)
            if response.status != 200 or json.loads(data).get("accepted") is not True:
                raise ValueError
    except (OSError, http.client.HTTPException, ValueError, AttributeError) as exc:
        raise SystemExit(f"未确认第 {count} 行，请检查来源、映射和事件顺序，保留原文件重试。") from exc
    finally:
        conn.close()
    print(f"已检查 {count} 行，仅转发 SSH 会话与申请锁定事件。")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    options = parser.parse_args()
    try:
        forward(options.origin, options.key_file, options.cluster, sys.stdin.buffer)
    except (OSError, ValueError):
        raise SystemExit("请检查 HTTPS 来源、集群、独立凭据文件及其权限。") from None
