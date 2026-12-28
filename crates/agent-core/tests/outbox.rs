use chrono::{DateTime, Utc};
use ops_agent_core::{journal::Journal, rate, Sampler};
use ops_protocol::{Ack, Body, Event, Health, Origin};
use std::{fs, path::PathBuf, time::Duration};
use uuid::Uuid;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("ops-test-{}", Uuid::new_v4()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn open(&self) -> Journal {
        Journal::open(&self.0, "dev", "deployment").unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn at(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(t, 0).unwrap()
}
fn origin(n: u64) -> Origin {
    Origin {
        identity_epoch: 1,
        connect_seq: n,
        connection_id: format!("c{n}"),
    }
}

#[test]
fn counters_reset_and_missed_ticks_do_not_fabricate_rates() {
    assert_eq!(rate(20, 31, Duration::from_millis(5500)), Some(2.));
    assert_eq!(rate(20, 0, Duration::from_secs(5)), None);
    assert_eq!(rate(20, 1000, Duration::from_secs(15)), None);
    assert_eq!(rate(1, 1, Duration::ZERO), None);
    assert_eq!(rate(1, 1, Duration::from_secs(5)), Some(0.));
}
#[test]
fn interface_windows_preserve_missing_slots_and_original_connection() {
    let mut sampler = Sampler::default();
    for n in 0..6 {
        let t = at(5 * n);
        sampler.record(t, &origin(1), None, None);
        sampler.extra(
            t,
            Some(5000),
            [("nic0".to_owned(), [Some(4.), (n > 0).then_some(8.)])],
        );
    }
    let window = sampler.record(at(30), &origin(2), None, None).unwrap();
    assert_eq!(window.origin, origin(1));
    for point in &window.items {
        point.validate(30).unwrap();
    }
    let item = |s: &str| window.items.iter().find(|i| i.metric == s).unwrap();
    assert_eq!(item("net_tx_Bps").slots, "011111");
    assert_eq!(item("net_rx_Bps").dimension, "nic0");
    assert_eq!(
        item("memory_available_bytes").stats.as_ref().unwrap().mean,
        5000.
    );
}
#[test]
fn reboot_preserves_events_revisions_and_exact_acknowledgements() {
    let path = Temp::new();
    let mut j = path.open();
    for (i, h) in [
        Health::Healthy,
        Health::Unhealthy,
        Health::Unhealthy,
        Health::Healthy,
    ]
    .into_iter()
    .enumerate()
    {
        j.observe(&origin(2), "web", h, at(i as i64), true).unwrap();
    }
    assert_eq!(j.count(true).unwrap(), 2);
    drop(j);
    let mut j = path.open();
    let p = j.pending(true, at(4)).unwrap().unwrap();
    assert!(p.historical);
    assert_eq!(p.origin(), &origin(2));
    let Body::Event(Event::ServiceChanged {
        event_seq, service, ..
    }) = &p.body
    else {
        panic!()
    };
    assert_eq!((*event_seq, service.revision), (1, 2));
    for (epoch, n, id) in [
        (1, 2, &p.id),
        (2, 1, &p.id),
        (1, 1, &"other".to_string()),
        (1, 1, &p.id),
    ] {
        let ack = Ack::Event {
            origin_epoch: epoch,
            event_id: id.clone(),
            event_seq: n,
        };
        assert_eq!(
            j.confirm(&p, &ack, &origin(3), at(5)).unwrap(),
            epoch == 1 && n == 1 && id == &p.id
        );
    }
    assert_eq!(j.count(true).unwrap(), 1);
    assert_eq!(
        j.observe(&origin(3), "web", Health::Healthy, at(5), false)
            .unwrap()
            .revision,
        3
    );
    assert_eq!(j.count(true).unwrap(), 1);
}
#[test]
fn acknowledgments_and_retention_do_not_clear_other_streams() {
    let path = Temp::new();
    let mut j = path.open();
    j.observe(&origin(1), "web", Health::Unhealthy, at(0), false)
        .unwrap();
    let mut sampler = Sampler::default();
    sampler.record(at(0), &origin(1), Some(70.), Some(50.));
    let window = sampler.record(at(30), &origin(1), None, None).unwrap();
    j.window(&window, false).unwrap();
    let p = j.pending(false, at(49)).unwrap().unwrap();
    assert!(p.historical);
    assert!(!j
        .confirm(
            &p,
            &Ack::Metrics {
                origin_epoch: 2,
                window_id: p.id.clone()
            },
            &origin(2),
            at(50)
        )
        .unwrap());
    assert!(j
        .confirm(
            &p,
            &Ack::Metrics {
                origin_epoch: 1,
                window_id: p.id.clone()
            },
            &origin(2),
            at(50)
        )
        .unwrap());
    j.window(&window, true).unwrap();
    j.expire(at(700000)).unwrap();
    assert_eq!(j.count(false).unwrap(), 0);
    assert_eq!(j.count(true).unwrap(), 1);
    assert_eq!(j.dropped().unwrap(), 1);
}
#[test]
fn missing_journal_or_foreign_deployment_stops_startup() {
    let path = Temp::new();
    drop(path.open());
    assert!(Journal::open(&path.0, "dev", "another").is_err());
    fs::remove_file(path.0.join("telemetry.sqlite3")).unwrap();
    assert!(Journal::open(&path.0, "dev", "deployment").is_err());
}
#[test]
fn event_overflow_preserves_fifo_and_reports_one_exact_gap() {
    let path = Temp::new();
    let mut j = path.open();
    j.observe(&origin(1), "api", Health::Unhealthy, at(0), true)
        .unwrap();
    let first = j.pending(true, at(1)).unwrap().unwrap();
    // Fill the remaining slots in one transaction without 1023 separate disk syncs.
    let cache = rusqlite::Connection::open(path.0.join("telemetry.sqlite3")).unwrap();
    cache
        .execute_batch(
            "BEGIN;
         WITH RECURSIVE ids(n) AS (VALUES(2) UNION ALL SELECT n+1 FROM ids WHERE n<1024)
         INSERT INTO pending SELECT 'ev_'||n,'event',
           json_set(body,'$.event_id','ev_'||n,'$.event_seq',n),1,at FROM ids,pending WHERE rowid=1;
         UPDATE state SET seq=1024;
         COMMIT;",
        )
        .unwrap();
    j.observe(&origin(1), "api", Health::Healthy, at(2), true)
        .unwrap();
    j.observe(&origin(1), "api", Health::Unhealthy, at(3), true)
        .unwrap();
    assert_eq!(j.dropped().unwrap(), 2);
    assert_eq!(j.count(true).unwrap(), 1024);
    assert_eq!(j.pending(true, at(4)).unwrap().unwrap().id, first.id);
    let ack = Ack::Event {
        event_id: first.id.clone(),
        event_seq: 1,
        origin_epoch: 1,
    };
    assert!(j.confirm(&first, &ack, &origin(2), at(5)).unwrap());
    assert!(!j.confirm(&first, &ack, &origin(2), at(5)).unwrap());
    assert_eq!(j.count(true).unwrap(), 1024);
    assert_eq!(j.pending(true, at(6)).unwrap().unwrap().id, "ev_2");
    let raw: String = cache
        .query_row(
            "SELECT body FROM pending WHERE historical=1 ORDER BY rowid DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(matches!(
        serde_json::from_str::<Event>(&raw).unwrap(),
        Event::DataGap {
            event_seq: 1027,
            first_missing: 1025,
            last_missing: 1026,
            ..
        }
    ));
}
#[test]
fn explicit_deployment_transition_preserves_history_and_service_revision() {
    let path = Temp::new();
    let mut journal = path.open();
    journal
        .observe(&origin(1), "svc", Health::Unhealthy, at(1), false)
        .unwrap();
    let prior = journal.pending(true, at(2)).unwrap().unwrap();
    assert!(!prior.historical);
    drop(journal);
    assert!(Journal::open_profile(&path.0, "other", "next", Some("deployment")).is_err());
    assert!(Journal::open_profile(&path.0, "dev", "next", Some("wrong")).is_err());
    let mut j = Journal::open_profile(&path.0, "dev", "next", Some("deployment")).unwrap();
    let old = j.pending(true, at(2)).unwrap().unwrap();
    assert!(old.historical);
    assert_eq!(old.origin(), prior.origin());
    assert_eq!(
        j.observe(&origin(2), "svc", Health::Healthy, at(3), false)
            .unwrap()
            .revision,
        2
    );
    drop(j);
    assert!(Journal::open(&path.0, "dev", "deployment").is_err());
    assert!(Journal::open_profile(&path.0, "dev", "next", Some("deployment")).is_ok());
}

fn tick(s: &mut ops_agent_core::Sampling, t: i64, seq: u64) -> Vec<ops_protocol::Window> {
    let ready = s.record(
        at(t),
        &origin(seq),
        Some((t % 100) as f64),
        Some(55.),
        || {
            let mut disk = ops_agent_core::summarize("disk_free_pct", &[Some(77.)]);
            disk.dimension = "/".into();
            vec![disk]
        },
    );
    s.extra(at(t), Some(4567), [("eth0".into(), [Some(1.), Some(2.)])]);
    ready
}

#[test]
fn upgrade_then_rollback_resume_exact_slots_and_keep_first_origin() {
    let root = Temp::new();
    let mut j = root.open();
    let mut s = j.resume(&origin(1), 1, at(0)).unwrap();
    for t in [0, 5] {
        let w = tick(&mut s, t, 1);
        j.checkpoint(&s, &w, false).unwrap();
    }
    drop(j);
    let mut j = Journal::open_profile(&root.0, "dev", "trial", Some("deployment")).unwrap();
    let mut s = j.resume(&origin(2), 1, at(8)).unwrap();
    for t in [8, 10, 15] {
        let w = tick(&mut s, t, 2);
        j.checkpoint(&s, &w, false).unwrap();
    }
    drop(j);
    let mut j = Journal::open_profile(&root.0, "dev", "rollback", Some("trial")).unwrap();
    let mut s = j.resume(&origin(3), 1, at(20)).unwrap();
    for t in [20, 25, 30] {
        let w = tick(&mut s, t, 3);
        j.checkpoint(&s, &w, false).unwrap();
    }
    let p = j.pending(false, at(31)).unwrap().unwrap();
    let Body::Window(w) = &p.body else { panic!() };
    assert_eq!(w.origin, origin(1));
    for i in &w.items {
        i.validate(30).unwrap();
        assert_eq!(i.slots, "111111");
    }
    assert_eq!(w.items[0].stats.as_ref().unwrap().mean, 12.5);
    drop(j); // crash after commit but before acknowledgement
    let mut j = Journal::open(&root.0, "dev", "rollback").unwrap();
    j.resume(&origin(4), 1, at(31)).unwrap();
    assert_eq!(j.count(false).unwrap(), 1);
    let again = j.pending(false, at(32)).unwrap().unwrap();
    assert_eq!(again.id, p.id);
    let ack = Ack::Metrics {
        origin_epoch: 1,
        window_id: p.id,
    };
    assert!(j.confirm(&again, &ack, &origin(4), at(32)).unwrap());
    assert!(!j.confirm(&again, &ack, &origin(4), at(32)).unwrap());
}

#[test]
fn restart_after_both_boundaries_sends_partial_history_without_inventing_ticks() {
    let root = Temp::new();
    let mut j = root.open();
    let mut s = j.resume(&origin(1), 1, at(35)).unwrap();
    for t in [35, 50] {
        let ready = tick(&mut s, t, 1);
        j.checkpoint(&s, &ready, false).unwrap();
    }
    drop(j);
    let mut j = root.open();
    j.resume(&origin(2), 1, at(148)).unwrap();
    assert_eq!(j.count(false).unwrap(), 2);
    let mut widths = vec![];
    for _ in 0..2 {
        let p = j.pending(false, at(148)).unwrap().unwrap();
        assert!(p.historical);
        let Body::Window(w) = &p.body else { panic!() };
        widths.push(w.window_s);
        assert_eq!(w.origin, origin(1));
        for i in &w.items {
            i.validate(w.window_s).unwrap();
            assert_eq!(i.slots, if w.window_s == 30 { "010010" } else { "1" });
        }
        j.confirm(
            &p,
            &Ack::Metrics {
                origin_epoch: 1,
                window_id: p.id.clone(),
            },
            &origin(2),
            at(148),
        )
        .unwrap();
    }
    widths.sort();
    assert_eq!(widths, [30, 60]);
    assert_eq!(j.count(false).unwrap(), 0);
}

#[test]
fn changed_config_defers_old_points_and_never_mixes_series() {
    let root = Temp::new();
    let mut j = root.open();
    let mut s = j.resume(&origin(1), 1, at(0)).unwrap();
    tick(&mut s, 0, 1);
    j.checkpoint(&s, &[], false).unwrap();
    drop(j);
    let mut j = Journal::open_profile(&root.0, "dev", "trial", Some("deployment")).unwrap();
    let mut s = j.resume(&origin(2), 2, at(10)).unwrap();
    assert!(j.pending(false, at(29)).unwrap().is_none());
    let p = j.pending(false, at(30)).unwrap().unwrap();
    let Body::Window(w) = p.body else { panic!() };
    assert!(p.historical);
    assert_eq!(w.config_version, 1);
    tick(&mut s, 10, 2);
    let ready = tick(&mut s, 30, 2);
    assert_eq!(ready[0].config_version, 2);
    assert_eq!(ready[0].items[0].slots, "001000");
}

#[test]
fn failed_checkpoint_rolls_back_both_outbox_and_sample_progress() {
    let root = Temp::new();
    let mut j = root.open();
    let mut s = j.resume(&origin(1), 1, at(0)).unwrap();
    tick(&mut s, 0, 1);
    j.checkpoint(&s, &[], false).unwrap();
    let db = rusqlite::Connection::open(root.0.join("telemetry.sqlite3")).unwrap();
    db.execute_batch("CREATE TRIGGER full BEFORE INSERT ON sampling_v1 BEGIN SELECT RAISE(ABORT,'simulated full disk'); END;").unwrap();
    let ready = tick(&mut s, 30, 1);
    assert!(j.checkpoint(&s, &ready, false).is_err());
    assert_eq!(j.count(false).unwrap(), 0);
    db.execute_batch("DROP TRIGGER full").unwrap();
    drop(j);
    let mut j = root.open();
    j.resume(&origin(2), 1, at(31)).unwrap();
    assert_eq!(j.count(false).unwrap(), 1);
    assert_eq!(
        j.pending(false, at(31)).unwrap().unwrap().origin(),
        &origin(1)
    );
}

#[test]
fn superseded_legacy_or_invalid_checkpoints_do_not_replay() {
    for cause in ["legacy", "corrupt", "epoch", "future", "sequence"] {
        let root = Temp::new();
        let mut j = root.open();
        let mut s = j.resume(&origin(1), 1, at(30)).unwrap();
        tick(&mut s, 30, 1);
        j.checkpoint(&s, &[], false).unwrap();
        drop(j);
        let mut o = origin(2);
        let db = rusqlite::Connection::open(root.0.join("telemetry.sqlite3")).unwrap();
        match cause {
            "legacy" => db
                .execute_batch("UPDATE state SET deployment='old'")
                .unwrap(),
            "corrupt" => db.execute_batch("UPDATE sampling_v1 SET body='{'").unwrap(),
            "epoch" => o.identity_epoch = 2,
            "sequence" => o = origin(1),
            _ => {}
        }
        let mut j = if cause == "legacy" {
            Journal::open_profile(&root.0, "dev", "next", Some("old")).unwrap()
        } else {
            root.open()
        };
        let mut s = j
            .resume(&o, 1, if cause == "future" { at(0) } else { at(60) })
            .unwrap();
        assert!(s.close(at(100)).is_empty());
        assert_eq!(j.count(false).unwrap(), 0);
    }
}
