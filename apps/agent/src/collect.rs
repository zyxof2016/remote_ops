use chrono::Utc;
use ops_agent_core::{rate, summarize, Sampling};
use ops_protocol::{Origin, Sample, Window};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use sysinfo::{Disks, Networks, System};

// Buckets are UTC aligned. A fixed 5s timer started close to a boundary can
// alternate between duplicate and empty buckets with only millisecond jitter.
// Keep monotonic delays inside the CPU delta range, and realign on every tick.
// Collection still timestamps each reading after the OS refresh.
pub(super) fn next_sample(now_ms: i64, warmup: bool) -> Duration {
    let phase = now_ms.rem_euclid(5_000);
    let delay = if warmup && phase <= 1_500 {
        // Two real reads fit in the first slot, with room for refresh jitter.
        2_800
    } else {
        (7_500 - phase).clamp(3_000, 7_000)
    };
    Duration::from_millis(delay as u64)
}

#[derive(Default)]
pub struct Collector {
    system: System,
    nets: Networks,
    previous: BTreeMap<String, [u64; 2]>,
    last: Option<Instant>,
}

fn valid_dimension(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

fn disk_points() -> Vec<Sample> {
    let disks = Disks::new_with_refreshed_list();
    let mut by_mount = BTreeMap::new();
    for d in &disks {
        if let Some(name) = d.mount_point().to_str().filter(|n| valid_dimension(n)) {
            let total = d.total_space();
            let free = d.available_space();
            if total > 0 && free <= total && free <= ops_protocol::MAX_SEQ {
                by_mount.insert(name, (free, total));
            }
        }
    }
    let mut out = Vec::new();
    for (dimension, (free, total)) in by_mount.into_iter().take(32) {
        for (metric, n) in [
            ("disk_free_bytes", free as f64),
            ("disk_free_pct", 100.0 * free as f64 / total as f64),
        ] {
            let mut point = summarize(metric, &[Some(n)]);
            point.dimension = dimension.into();
            out.push(point);
        }
    }
    out
}

impl Collector {
    pub fn collect(&mut self, sampling: &mut Sampling, origin: &Origin) -> Vec<Window> {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.nets.refresh_list();
        let instant = Instant::now();
        let at = Utc::now();
        let elapsed = self
            .last
            .replace(instant)
            .map(|last| instant.duration_since(last));
        let cpu = elapsed
            .filter(|d| (2.5..=7.5).contains(&d.as_secs_f64()) && !self.system.cpus().is_empty())
            .map(|_| self.system.global_cpu_info().cpu_usage() as f64);
        let total = self.system.total_memory();
        let memory = (total > 0).then(|| 100.0 * self.system.used_memory() as f64 / total as f64);
        let ready = sampling.record(at, origin, cpu, memory, disk_points);
        let mut next = BTreeMap::new();
        for (name, d) in &self.nets {
            if valid_dimension(name) {
                next.insert(name.clone(), [d.total_received(), d.total_transmitted()]);
            }
        }
        let rates = next.iter().take(32).map(|(name, now)| {
            let values =
                std::array::from_fn(|i| rate(self.previous.get(name)?[i], now[i], elapsed?));
            (name.clone(), values)
        });
        sampling.extra(
            at,
            (total > 0).then(|| self.system.available_memory()),
            rates,
        );
        self.previous = next;

        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;
    use ops_agent_core::Sampler;

    #[test]
    fn every_start_phase_recovers_a_centered_cadence() {
        for phase in 0..5_000 {
            let warmup = next_sample(phase, true).as_millis() as i64;
            assert!((2_800..=7_000).contains(&warmup));
            let second = (phase + warmup) % 5_000;
            assert!((2_000..=4_300).contains(&second));
            let delay = next_sample(phase, false).as_millis() as i64;
            assert!((3_000..=7_000).contains(&delay));
            assert!((7_000..=8_000).contains(&(phase + delay)));
        }
    }

    #[test]
    fn boundary_jitter_cannot_lose_slots_after_warmup() {
        let origin = Origin {
            identity_epoch: 1,
            connect_seq: 1,
            connection_id: "test".into(),
        };
        let simulate = |fixed: bool| {
            let mut sampler = Sampler::default();
            // The old warmup delay places the second read exactly at 5 seconds.
            let mut tick = 2_300;
            let mut previous = None;
            let mut complete = 0;
            for n in 0..128 {
                let time = tick + if n % 2 == 0 { 8 } else { -8 };
                let delta = previous.replace(time).map(|last| time - last);
                let cpu = delta.filter(|d| (2_500..=7_500).contains(d)).map(|_| 10.0);
                if let Some(w) = sampler.record(
                    DateTime::from_timestamp_millis(time).unwrap(),
                    &origin,
                    cpu,
                    Some(20.0),
                ) {
                    if w.window_start.timestamp() >= 30
                        && w.items[0].complete()
                        && w.items[1].complete()
                    {
                        complete += 1;
                    }
                }
                tick += if fixed {
                    if n == 0 {
                        2_700
                    } else {
                        5_000
                    }
                } else {
                    next_sample(tick, n == 0).as_millis() as i64
                };
            }
            complete
        };
        assert_eq!(simulate(true), 0);
        assert!(simulate(false) >= 20);
    }
}
