use chrono::DateTime;
use ops_agent_core::{Counter, Sampler};
use ops_protocol::Origin;

#[test]
fn missed_slots_and_warmup_stay_missing() {
    let origin = Origin {
        identity_epoch: 1,
        connect_seq: 1,
        connection_id: "demo".into(),
    };
    let mut s = Sampler::default();
    for t in [0, 5, 6, 15, 20, 25] {
        let cpu = if t == 0 { None } else { Some(t as f64) };
        assert!(s
            .record(
                DateTime::from_timestamp(t, 0).unwrap(),
                &origin,
                cpu,
                Some(10.0)
            )
            .is_none());
    }
    let w = s
        .record(
            DateTime::from_timestamp(30, 0).unwrap(),
            &origin,
            Some(25.0),
            Some(10.0),
        )
        .unwrap();
    assert_eq!(w.items[0].slots, "010111");
    assert_eq!(w.items[1].slots, "110111");
    assert_eq!(w.items[0].stats.as_ref().unwrap().mean, 16.25);
    for v in w.items {
        v.validate(30).unwrap();
    }
}
#[test]
fn reconnect_counter_is_locked_and_survives_restart() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ops-test-counter-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let one = Counter::open(&dir).unwrap();
    assert!(Counter::open(&dir).is_err());
    assert_eq!(one.reserve().unwrap(), 1);
    drop(one);
    assert_eq!(Counter::open(&dir).unwrap().reserve().unwrap(), 2);
    std::fs::write(dir.join("connection.seq"), "damaged").unwrap();
    assert!(Counter::open(&dir).unwrap().reserve().is_err());
    std::fs::remove_file(dir.join("connection.seq")).unwrap();
    assert!(Counter::open(&dir).unwrap().reserve().is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
