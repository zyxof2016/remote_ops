use chrono::{DateTime, Utc};
use ops_domain::cpu_progress;
use ops_protocol::{Origin, Sample, Stats, Window};

fn at(slot: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(slot * 30, 0).unwrap()
}

fn cpu(slot: i64, values: [f64; 6]) -> Window {
    let last = values[5];
    let stats = Stats {
        min: values.iter().copied().fold(last, f64::min),
        max: values.iter().copied().fold(last, f64::max),
        mean: values.iter().sum::<f64>() / 6.0,
        last,
    };
    Window {
        origin: Origin {
            identity_epoch: 1,
            connect_seq: 1,
            connection_id: "c1".into(),
        },
        window_start: at(slot),
        window_s: 30,
        config_version: 1,
        clock_trusted: true,
        items: vec![Sample {
            metric: "cpu_pct".into(),
            dimension: String::new(),
            period_s: 5,
            slots: "111111".into(),
            count: 6,
            stats: Some(stats),
        }],
    }
}

#[test]
fn equal_means_and_peaks_do_not_prove_sustained_load() {
    for (samples, expected) in [
        ([95., 95., 95., 95., 99., 95.], 10),
        ([89., 97., 97., 97., 99., 95.], 0),
        ([90.; 6], 0),
    ] {
        let mut progress = None;
        for n in 1..=10 {
            let w = cpu(n, samples);
            let (above, below) = cpu_progress(progress, &w).unwrap();
            assert_eq!(above, (n as i32).min(expected));
            assert_eq!(below, 0);
            progress = Some((w.window_start, above, below));
        }
    }
}

#[test]
fn recovery_requires_four_consecutive_complete_windows() {
    let mut progress = Some((at(0), 10, 0));
    for n in 1..=4 {
        let w = cpu(n, [74.; 6]);
        let (above, below) = cpu_progress(progress, &w).unwrap();
        assert_eq!((above, below), (0, n as i32));
        progress = Some((w.window_start, above, below));
        assert_eq!(cpu_progress(progress, &w), None);
    }
    let prior = Some((at(3), 0, 3));
    let mut missing = cpu(4, [74.; 6]);
    missing.items[0].slots = "011111".into();
    missing.items[0].count = 5;
    assert_eq!(cpu_progress(prior, &missing), Some((0, 0)));
    assert_eq!(cpu_progress(prior, &cpu(4, [75.; 6])), Some((0, 0)));
    assert_eq!(cpu_progress(prior, &cpu(5, [74.; 6])), Some((0, 1)));
    assert_eq!(cpu_progress(prior, &cpu(1, [74.; 6])), None);
}
#[test]
fn memory_rule_uses_strict_limits_and_resets_after_gaps() {
    let progress =
        |p, w: &Window| ops_domain::threshold_progress(p, w, "memory_pct", (82., 2), (62., 3));
    let prev = Some((at(1), 1, 0));
    let mut w = cpu(2, [83.; 6]);
    assert_eq!(progress(prev, &w), Some((0, 0)));
    w.items[0].metric = "memory_pct".into();
    assert_eq!(progress(prev, &w), Some((2, 0)));
    w.window_start = at(3);
    assert_eq!(progress(prev, &w), Some((1, 0)));
    w.items[0].stats.as_mut().unwrap().min = 82.;
    assert_eq!(progress(prev, &w), Some((0, 0)));
    let mut recovery = cpu(3, [61.; 6]);
    recovery.items[0].metric = "memory_pct".into();
    assert_eq!(progress(Some((at(2), 0, 2)), &recovery), Some((0, 3)));
    recovery.items[0].stats.as_mut().unwrap().max = 62.;
    assert_eq!(progress(Some((at(2), 0, 2)), &recovery), Some((0, 0)));
}
