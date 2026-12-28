"""Restart real collectors, checking the combined live and correction view.

Only used by the disposable, loopback-only automatic release fixture.
"""
import json
import sqlite3
import time
from contextlib import closing


def verify(m, devices, since, restart):
    url = m.env["DATABASE_URL"]
    assert str(m.root) in url and m.env["OPS_ORG_ID"] == "org_01"
    pilot, second = devices

    def query(sql):
        return m.run("psql", "-XqtA", url, "-v", "ON_ERROR_STOP=1", "-c", sql,
                     capture_output=True).stdout.strip()

    def points(device, start, end):
        rows = query(f"""SELECT extract(epoch from window_start)::bigint,metric,
            sample->>'slots',historical FROM ops.metric_points
            WHERE org_id='org_01' AND device_id='{device}' AND trusted
            AND window_start>=to_timestamp({start}) AND window_start<to_timestamp({end})
            AND (metric IN ('memory_pct','cpu_pct') OR (metric='disk_free_pct' AND dimension='/'))
            ORDER BY window_start,metric""")
        result = {}
        for row in rows.splitlines():
            at, metric, slots, history = row.split("|")
            key = (int(at), metric)
            assert key not in result, ("duplicate point", key)
            result[key] = (slots, history)
        return result

    # Check both directions across the legacy version boundary. A historical
    # correction and a live point count exactly once in the time series API.
    end = int(time.time() - 8) // 60 * 60
    series = points(pilot, since, end)
    for t in range(since, end, 30):
        for metric in ["cpu_pct", "memory_pct"] + (["disk_free_pct"] if t % 60 == 0 else []):
            assert "1" in series[t, metric][0], (t, metric, series)
    assert end > since
    print("PASS signed upgrade and rollback, uninterrupted 30s/60s windows",
          since, end, len(series), "points including",
          sum(h == "t" for _, h in series.values()), "historical")
    print("Observed partial coverage", [(t, k, s) for (t, k), (s, _) in series.items() if "0" in s])

    journal = m.root / "state" / second / "1" / "telemetry.sqlite3"

    def read():
        with closing(sqlite3.connect(journal.as_uri()+"?mode=ro", uri=True, timeout=3)) as db:
            return json.loads(db.execute("SELECT body FROM sampling_v1").fetchone()[0])["sampler"]

    for crash in (False, True):
        def midway():
            series = read()
            start = series["start"]
            if start and 11 < time.time() - start < 17 and sum(x is not None for x in series["cpu"]) >= 2:
                return series
        before = m.wait(midway, 55)
        start = before["start"]
        start_again = restart(crash)
        saved = read()
        assert before["start"] == saved["start"]
        if crash:
            # No collector is alive over this interval. Do not make up samples.
            time.sleep(max(0, start + 31 - time.time()))
        start_again()
        def reported():
            if time.time() < start + 30:
                return None
            result = points(second, start, start+30)
            if (start, "cpu_pct") in result:
                return result
        data = m.wait(reported, 55)
        for metric in ["cpu", "memory"]:
            slots, history = data[start, metric+"_pct"]
            expected = "".join("1" if v is not None else "0" for v in saved[metric])
            assert history == "t" and all(a <= b for a, b in zip(expected,slots)), (expected, slots, data)
            if crash:
                assert slots == expected and "0" in slots
            else:
                assert slots.count("1") > expected.count("1")
            print("PASS", "forced stop" if crash else "same-window restart", metric, expected, "->", slots)
        def drained():
            with closing(sqlite3.connect(journal.as_uri()+"?mode=ro", uri=True)) as db:
                return db.execute("SELECT count(*) FROM pending WHERE kind='metric' AND at<=?",
                                  (start + 30,)).fetchone()[0] == 0
        m.wait(drained, 15)
        print("PASS historical replay acknowledged, no duplicate point")
