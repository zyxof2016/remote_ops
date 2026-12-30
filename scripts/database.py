"""Logical backup or a restore drill into a new, isolated PostgreSQL database."""

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

# Count against the same snapshot as pg_dump, including changes made during backup.
COUNTS = """SELECT json_build_object(
 'incidents',(SELECT count(*) FROM ops.incidents),
 'handoffs',(SELECT count(*) FROM ops.deployment_handoffs),
 'devices',(SELECT count(*) FROM ops.devices),
 'packages',(SELECT count(*) FROM ops.package_assets),
 'defaults',(SELECT count(*) FROM ops.installer_defaults),
 'users',(SELECT count(*) FROM ops.members),
 'deployments',(SELECT count(*) FROM ops.deployments),
 'operations_open',(SELECT count(*) FROM ops.device_operations WHERE released_at IS NULL),
 'audit',(SELECT count(*) FROM ops.audit_log),
 'windows',(SELECT count(*) FROM ops.metric_windows),
 'corrections',(SELECT count(*) FROM ops.metric_corrections),
 'hourly',(SELECT count(*) FROM ops.metric_hourly),
 'alerts',(SELECT count(*) FROM ops.alert_instances),
 'events',(SELECT count(*) FROM ops.device_events),
 'rollouts',(SELECT count(*) FROM ops.rollouts),
 'migration',(SELECT max(version) FROM public._sqlx_migrations WHERE success));"""
WORK_COUNTS = """SELECT json_build_object(
 'work_documents',(SELECT count(*) FROM ops.work_documents),
 'work_rooms',(SELECT count(*) FROM ops.work_rooms),
 'work_tickets',(SELECT count(*) FROM ops.work_tickets));"""
PSQL = ["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1"]


def run(args, env, **kwargs):
    return subprocess.run(args, env=env, check=True, **kwargs)


def sql(env, statement):
    return run([*PSQL, "-c", statement], env, stdout=subprocess.PIPE, text=True).stdout.strip()


def db_env(key):
    url = os.environ[key]
    parts = urlsplit(url)
    if parts.scheme not in {"postgresql", "postgres"} or not parts.path.strip("/") or parts.fragment:
        raise ValueError("specify an explicit PostgreSQL database URL")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("PG") and k not in {"DATABASE_URL", "OPS_RESTORE_DATABASE_URL"}
    }
    env.update(PGDATABASE=unquote(parts.path[1:]), PGCONNECT_TIMEOUT="10")
    for name, value in [
        ("HOST", parts.hostname),
        ("PORT", parts.port),
        ("USER", parts.username),
        ("PASSWORD", parts.password),
    ]:
        if value is not None:
            env["PG" + name] = unquote(str(value))
    for param, values in parse_qs(parts.query, keep_blank_values=True).items():
        if (
            param not in {"host", "port", "sslmode", "sslrootcert", "sslcert", "sslkey", "passfile"}
            or len(values) != 1
            or not values[0]
        ):
            raise ValueError("unsupported database option")
        env["PG" + param.upper()] = values[0]
    if not env.get("PGHOST") or not env.get("PGUSER"):
        raise ValueError("specify host and user")
    return env


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for buf in iter(lambda: f.read(1024 * 1024), b""):
            h.update(buf)
    return h.hexdigest()


MFA_COUNTS = """SELECT json_build_object(
 'console_totp',(SELECT count(*) FROM ops.console_totp WHERE enabled_at IS NOT NULL),
 'console_inspectors',(SELECT count(*) FROM ops.console_inspectors));"""


def record(env, kind, sha):
    if kind not in ("database", "sealed", "drill") or len(sha) != 64 or set(sha) - set("0123456789abcdef"):
        raise ValueError("invalid backup metadata")
    if sql(env, "SELECT to_regclass('ops.console_backup_status') IS NOT NULL") == "t":
        sql(env, f"""INSERT INTO ops.console_backup_status VALUES('{kind}',clock_timestamp(),'{sha}')
           ON CONFLICT(kind) DO UPDATE SET completed_at=excluded.completed_at,archive_sha256=excluded.archive_sha256""")


def backup(directory):
    env = db_env("DATABASE_URL")
    directory.mkdir(mode=0o700)
    archive = directory / "ops.dump"
    with subprocess.Popen(PSQL, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env) as source:
        try:
            source.stdin.write(
                "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SELECT pg_export_snapshot();\n"
                + COUNTS
                + "\n"
            )
            source.stdin.flush()
            snapshot = source.stdout.readline().strip()
            counts = json.loads(source.stdout.readline())
            if not snapshot or counts["migration"] not in {16, 17, 18, 19, 20}:
                raise ValueError("expected migration 16, 17, 18, 19 or 20")
            if counts["migration"] >= 20:
                source.stdin.write(WORK_COUNTS + "\n")
                source.stdin.flush()
                counts.update(json.loads(source.stdout.readline()))
            source.stdin.write("SELECT to_regclass('ops.console_rebind') IS NOT NULL;\n")
            source.stdin.flush()
            if source.stdout.readline().strip() == "t":
                source.stdin.write(MFA_COUNTS + "\n")
                source.stdin.flush()
                counts.update(json.loads(source.stdout.readline()))
            with archive.open("xb") as out:
                run(
                    [
                        "pg_dump",
                        "--format=custom",
                        "--snapshot=" + snapshot,
                        "--exclude-table-data=ops.web_sessions",
                        "--exclude-table-data=ops.user_invitations",
                        "--exclude-table-data=ops.package_chunks",
                        "--exclude-table-data=ops.oidc_requests",
                        "--exclude-table-data=ops.login_limits",
                        "--exclude-table-data=ops.console_signins",
                        "--exclude-table-data=ops.agent_activation",
                        "--exclude-table-data=ops.console_rebind",
                    ],
                    env,
                    stdout=out,
                )
                out.flush()
                os.fsync(out.fileno())
        finally:
            source.stdin.close()
            source.wait()
    manifest = {"sha256": digest(archive), "counts": counts}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    run(["pg_restore","--list",str(archive)],env,stdout=subprocess.DEVNULL)
    if digest(archive) != manifest["sha256"]:
        raise ValueError("backup checksum failed")
    record(env, "database", manifest["sha256"])
    return manifest


def restore(directory):
    archive = directory / "ops.dump"
    manifest = json.loads((directory / "manifest.json").read_text())
    if digest(archive) != manifest["sha256"]:
        raise ValueError("archive digest mismatch")
    env = db_env("OPS_RESTORE_DATABASE_URL")
    name = "ops_drill_" + secrets.token_hex(8)
    # The maintenance database is never the restore destination. No existing DB is overwritten.
    sql(env, "CREATE DATABASE " + name + " TEMPLATE template0")
    env["PGDATABASE"] = name
    if sql(env, "SELECT current_database()") != name:
        raise ValueError("unexpected restore database")
    # Stream into the exact same connection settings used for the destination check.
    # Do not expose a connection URL in argv. An interrupted restore rolls back on disconnect.
    with subprocess.Popen(PSQL, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=env) as sink:
        sink.stdin.write(b"BEGIN;\n")
        sink.stdin.flush()
        run(["pg_restore", "--exit-on-error", "--no-owner", "--file=-", str(archive)], env, stdout=sink.stdin)
        sink.stdin.write(b"""
        UPDATE ops.ingest_lease SET frozen=true,subscribed_at=NULL,owner_id=NULL,expires_at='-infinity',epoch=epoch+1;
        DELETE FROM ops.web_sessions;
        DELETE FROM ops.oidc_requests;
        UPDATE ops.device_latest SET closed=true,link='unknown';
        COMMIT;
        """)
        sink.stdin.close()
        if sink.wait() != 0:
            raise ValueError("restore failed in " + name)
    counts = json.loads(sql(env, COUNTS))
    if counts["migration"] >= 20:
        counts.update(json.loads(sql(env, WORK_COUNTS)))
    if "console_totp" in manifest["counts"]:
        counts.update(json.loads(sql(env, MFA_COUNTS)))
        if sql(env,"SELECT count(*) FROM ops.console_rebind") != "0":
            raise ValueError("unexpected recovery challenges")
    if counts != manifest["counts"] or sql(env, "SELECT count(*) FROM ops.web_sessions") != "0":
        raise ValueError("restore reconciliation failed in " + name)
    return {"isolated_database": name, "counts": counts, "frozen": True}


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "restore"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    start = time.monotonic()
    result = (backup if args.action == "backup" else restore)(args.directory)
    print(json.dumps({**result, "seconds": round(time.monotonic() - start, 3)}))
