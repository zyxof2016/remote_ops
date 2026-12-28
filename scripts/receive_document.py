#!/usr/bin/env python3
"""Receive a single approved maintenance note as non-executable UTF-8 text."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None


def receive(origin, device, deployment, stream):
    url = urllib.parse.urlsplit(origin)
    if (not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or url.path not in ("", "/")
            or not (url.scheme == "https" or (url.scheme == "http" and url.hostname == "127.0.0.1"))):
        raise ValueError("use an HTTPS origin")
    token = json.loads(stream.read(4097))
    if (set(token) != {"approval_id", "device_id", "deployment_id", "token", "sha256"}
            or token["device_id"] != device or token["deployment_id"] != deployment
            or not re.fullmatch("[a-zA-Z0-9_-]{1,64}", token["approval_id"])
            or any(not re.fullmatch("[a-f0-9]{64}", token[k]) for k in ("sha256", "token"))):
        raise ValueError("wrong target or ticket")
    inbox = Path.cwd() / "remote-ops-inbox"
    inbox.mkdir(exist_ok=True, mode=0o700)
    mode = inbox.lstat()
    if (not stat.S_ISDIR(mode.st_mode) or mode.st_mode & 0o077
            or (hasattr(os, "getuid") and mode.st_uid != os.getuid())):
        raise ValueError("private inbox required")
    path = inbox / (token["approval_id"] + ".txt")
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def request(action):
        body = json.dumps(dict(token, action=action)).encode()
        req = urllib.request.Request(origin.rstrip("/") + "/api/v1/workbench/exchange", body,
                                    {"Content-Type": "application/json"})
        with client.open(req, timeout=10) as res:
            data = json.loads(res.read(131072))
            if res.status != 200 or data.get("accepted") is not True:
                raise ValueError("exchange rejected")
            return data

    # A lost acknowledgement may be retried only for the same local content.
    if not os.path.lexists(path):
        data = request("collect")["text"].encode("utf-8")
        if not 0 < len(data) <= 16384 or hashlib.sha256(data).hexdigest() != token["sha256"]:
            raise ValueError("digest mismatch")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 16384 or st.st_nlink != 1
            or hashlib.sha256(path.read_bytes()).hexdigest() != token["sha256"]):
        raise ValueError("local verification failed")
    request("receipt")
    print(json.dumps({"received": path.name, "bytes": st.st_size, "sha256": token["sha256"]}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--device", required=True)
    parser.add_argument("--deployment", required=True)
    args = parser.parse_args()
    try:
        receive(args.origin, args.device, args.deployment, sys.stdin.buffer)
    except (ValueError, KeyError, TypeError, OSError, urllib.error.URLError):
        sys.exit("Receipt not confirmed. Check target, ticket lifetime, current session and local inbox.")
