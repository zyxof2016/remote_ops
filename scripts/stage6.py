"""Destructive failover drills are confined to demo.py's private, disposable cluster."""

import contextlib
import os
import pathlib
import shutil
import signal
import sqlite3
import subprocess
import time

from authority import acl
from distribute import ROOT
from management import stamp
from revocation import check_tls
from stage5 import claims_test, metrics, request


def stop_database(directory):
    if (directory / "postmaster.pid").exists():
        subprocess.run(["pg_ctl", "-D", directory, "-m", "fast", "-t", "90", "-w", "stop"], check=True)


def sql(sock, statement):
    return subprocess.run(
        [
            "psql",
            "-X",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "ops",
            "-h",
            sock,
            "-d",
            "postgres",
            "-c",
            statement,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()


def promote(m, stack, env):
    root = m.root
    standby = root / "standby"
    secondary = root / "socket-b"
    secondary.mkdir()
    m.run(
        "pg_basebackup",
        "-D",
        standby,
        "-h",
        root,
        "-U",
        "ops",
        "-R",
        "--checkpoint=fast",
        "-X",
        "stream",
        "--no-sync",
        timeout=180,
    )
    with (standby / "postgresql.conf").open("a") as out:
        out.write(f"\nunix_socket_directories='{secondary}'\nhot_standby=on\n")
    stack.callback(stop_database, standby)
    m.run("pg_ctl", "-D", standby, "-l", root / "standby.log", "-w", "start")
    m.wait(lambda: sql(root, "SELECT count(*) FROM pg_stat_replication WHERE state='streaming'") == "1", 40)
    assert sql(secondary, "SELECT pg_is_in_recovery()") == "t"
    # Wait for the standby to replay a change committed after taking the base backup.
    sql(root, "CREATE TABLE public.drill_barrier(id int);INSERT INTO public.drill_barrier VALUES(6)")
    lsn = sql(root, "SELECT pg_current_wal_flush_lsn()")
    m.wait(lambda: sql(secondary, f"SELECT pg_last_wal_replay_lsn()>='{lsn}'::pg_lsn") == "t", 45)
    assert sql(secondary, "SELECT id FROM public.drill_barrier") == "6"
    before = sql(root, "SELECT count(*) FROM ops.devices")
    started = time.monotonic()
    stop_database(root / "pg")
    assert not (root / "pg/postmaster.pid").exists()
    request(env["OPS_LISTEN"], "/livez")
    request(env["OPS_LISTEN"], "/readyz", 503)
    m.run("pg_ctl", "-D", standby, "-w", "promote")
    assert sql(secondary, "SELECT pg_is_in_recovery()") == "f"
    assert sql(secondary, "SELECT count(*) FROM ops.devices") == before
    link = root / "next"
    link.symlink_to(secondary, target_is_directory=True)
    os.replace(link, root / "writer")
    m.wait(lambda: sql(secondary, "SELECT count(*) FROM ops.active_ingest") == "1", 50)
    m.wait(lambda: metrics(env["OPS_LISTEN"], env["OPS_METRICS_TOKEN"]).get("ops_mqtt_up") == "1", 45)
    request(env["OPS_LISTEN"], "/readyz")
    # Force an authenticated write through the running HTTP server and its original pool.
    assert m.api("/me", who=m.admin)["user_id"] == "admin"
    assert sql(secondary, "SELECT id FROM public.drill_barrier") == "6"
    print(
        f"PASS streaming standby, fenced old writer, promoted, original HTTP session resumed in {time.monotonic() - started:.2f}s"
    )
    return secondary


def pending(directory, device):
    path = directory / device / "1" / "telemetry.sqlite3"
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        rows = db.execute("SELECT id FROM pending WHERE kind='metric' AND historical=1").fetchall()
        assert db.execute("SELECT dropped FROM state").fetchone()[0] == 0
        return {r[0] for r in rows}


def exercise(m, register, local, broker, binaries, start, stop, stack, port, identity, env, contracts):
    root = m.root
    assert root.name.startswith("ops-demo-") and (root / "writer").resolve() == root
    assert local["MQTT_HOST"] == "127.0.0.1" and (root / "pg/postmaster.pid").exists()
    count = int(os.getenv("OPS_TEST_DEVICES", "32"))
    duration = int(os.getenv("OPS_TEST_SOAK_SECS", "30"))
    if not (1 <= count <= 512 and 0 <= duration <= 43200):
        raise ValueError("expected 1..512 devices and 0..43200 seconds")
    assert shutil.disk_usage(root).free >= 192 * 1024**2 + count * 1024**2
    claims_test(m, env, stack, start, stop, port, contracts)
    devices = [local]
    for i in range(1, count):
        device = m.api("/devices", dict(register, name=f"演练节点 {i}", asset_code=f"fleet-{i}"), status=201)[
            "device_id"
        ]
        creds = identity(root, device)
        serial = (
            m.run("openssl", "x509", "-in", creds["MQTT_CERT"], "-serial", "-noout", capture_output=True)
            .stdout.strip()
            .split("=")[1]
        )
        instance = dict(local, **creds, OPS_DEVICE_ID=device, OPS_DEPLOYMENT_ID=f"replica_{i}")
        m.run(
            m.server,
            "provision",
            env=dict(
                m.env,
                OPS_DEVICE_ID=device,
                OPS_DEPLOYMENT_ID=instance["OPS_DEPLOYMENT_ID"],
                OPS_CERT_SERIAL=serial,
                OPS_CERT_EXPIRES=stamp(24 * 3600 - 600),
                OPS_TARGET=register["target"],
                TOKIO_WORKER_THREADS="2",
            ),
            stdout=subprocess.DEVNULL,
        )
        m.api(
            "/devices/" + device + "/transitions",
            {"action": "enroll", "reason": "断线演练"},
            version=1,
            status=202,
        )
        devices.append(instance)
    active = {d["OPS_DEVICE_ID"]: 1 for d in devices}
    (root / "acl").write_text(acl(active))
    broker.send_signal(signal.SIGHUP)
    identity(root, "broker-b", True)
    secondary_conf = root / "broker-b.conf"
    secondary_conf.write_text(
        (root / "mosquitto.conf")
        .read_text()
        .replace("/broker.crt", "/broker-b.crt")
        .replace("/broker.key", "/broker-b.key")
    )
    time.sleep(0.5)
    online = """SELECT count(*) FROM ops.device_latest l JOIN ops.devices d USING(org_id,device_id)
       JOIN ops.active_ingest a ON a.subscribed_at<=l.heartbeat_at
       WHERE d.state='enabled' AND NOT l.closed AND l.heartbeat_at>now()-interval '60 seconds'"""

    def all_online(sock):
        assert all(p.poll() is None for p in agents), "agent exited"
        return int(sql(sock, online)) == count

    use_proxy = os.getenv("OPS_TEST_PROXY") == "1"
    if use_proxy:
        assert shutil.which("haproxy"), "HAProxy not found"
        front = int(local["MQTT_PORT"])
        a, b = port(), port()
        while b == a:
            b = port()
        first_conf = root / "broker-a.conf"
        for dest, source, backend in [
            (first_conf, root / "mosquitto.conf", a),
            (secondary_conf, secondary_conf, b),
        ]:
            dest.write_text(source.read_text().replace(f"listener {front} ", f"listener {backend} "))
        # Reuse the production MQTT routing policy. All test listeners stay on loopback.
        template = (ROOT / "deploy/ha/haproxy.cfg").read_text().split("# Patroni")[0]
        for ip, backend in [(10, front), (21, a), (22, b)]:
            template = template.replace(f"192.0.2.{ip}:8883", f"127.0.0.1:{backend}")
        assert "192.0.2." not in template
        config = root / "haproxy.cfg"
        config.write_text(template)
        m.run("haproxy", "-c", "-f", config)
        stop(broker)
        broker = start("mosquitto", "-c", first_conf)
        proxy = start("haproxy", "-db", "-f", config)
        m.wait(
            lambda: sql(root, "SELECT count(*) FROM ops.active_ingest") == "1" and proxy.poll() is None, 30
        )
    begin = time.monotonic()
    agents = []

    def terminate():
        for p in agents:
            if p.poll() is None:
                p.terminate()

    for index, instance in enumerate(devices):
        agents.append(start(binaries / "ops-agent", env=instance))
        if index % 8 == 7:
            time.sleep(0.1)
    m.wait(lambda: all_online(root), 100)
    print(f"PASS {count} distinct mTLS agents online in {time.monotonic() - begin:.2f}s")
    db = promote(m, stack, env)
    m.wait(lambda: all_online(db), 110)
    # Verify an independent broker with the same service endpoint and its own server certificate.
    stop(broker)
    assert broker.poll() is not None
    m.wait(lambda: sql(db, "SELECT count(*) FROM ops.active_ingest") == "0", 30)
    request(env["OPS_LISTEN"], "/readyz", 503)
    assert m.api("/devices/" + local["OPS_DEVICE_ID"])["link"] == "unknown"
    directory = pathlib.Path(local["OPS_STATE_DIR"])
    captured = {}

    def buffered():
        for dev in active:
            if dev not in captured:
                ids = pending(directory, dev)
                if ids:
                    captured[dev] = ids
        return len(captured) == count

    m.wait(buffered, 100)
    ids = set().union(*captured.values())
    print(f"PASS broker offline, {len(ids)} buffered windows on {len(captured)} agents")
    started = time.monotonic()
    replacement = start("mosquitto", "-c", secondary_conf)
    stack.callback(terminate)
    m.wait(lambda: sql(db, "SELECT count(*) FROM ops.active_ingest") == "1", 40)
    check_tls(
        local,
        {
            "MQTT_CERT": root / next(p.name for p in root.glob("dev_*.e2.crt")),
            "MQTT_KEY": root / next(p.name for p in root.glob("dev_*.e2.key")),
        },
        True,
    )
    m.wait(lambda: all_online(db), 140)
    joined = time.monotonic() - started

    def replayed():
        return all(not (pending(directory, dev) & original) for dev, original in captured.items())

    m.wait(replayed, 160)
    recovered = set(sql(db, "SELECT correction_id FROM ops.metric_corrections").splitlines())
    assert ids <= recovered, (len(ids), len(ids & recovered))
    assert replacement.poll() is None
    print(
        f"PASS standby broker, {count} reconnected in {joined:.2f}s, {len(ids)} buffered windows durably acknowledged in {time.monotonic() - started:.2f}s"
    )
    start_time = time.monotonic()
    first = sql(db, "SELECT epoch FROM ops.active_ingest")
    while time.monotonic() - start_time < duration:
        assert all_online(db) and sql(db, "SELECT epoch FROM ops.active_ingest") == first
        time.sleep(min(5, max(0, duration - time.monotonic() + start_time)))

    # All clients must submit a new, non-historical sample after the outage.
    def fresh():
        return (
            int(
                sql(
                    db,
                    "SELECT count(DISTINCT device_id) FROM ops.metric_windows WHERE window_start>=(SELECT subscribed_at FROM ops.active_ingest)",
                )
            )
            == count
        )

    m.wait(fresh, 140)
    assert all_online(db)
    print("PASS stable ingestion", duration, "seconds, live windows for every agent")
    if use_proxy:
        # Both brokers are running at failback. Old standby sessions must move back together.
        previous = int(sql(db, "SELECT epoch FROM ops.active_ingest"))
        primary = start("mosquitto", "-c", first_conf)

        def moved():
            return int(sql(db, "SELECT coalesce(max(epoch),0) FROM ops.active_ingest")) > previous

        m.wait(moved, 45)
        m.wait(lambda: all_online(db), 135)
        previous = int(sql(db, "SELECT epoch FROM ops.active_ingest"))
        then = time.monotonic()
        stop(primary)
        m.wait(moved, 45)
        m.wait(lambda: all_online(db), 135)
        assert replacement.poll() is None and proxy.poll() is None
        print(
            f"PASS HAProxy failback and hot standby takeover with {count} agents online in {time.monotonic() - then:.2f}s"
        )
    return agents[0]
