use chrono::Utc;
use ops_agent_core::{rate, summarize, Sampling};
use ops_protocol::{Origin, Sample, Window};
use std::{collections::BTreeMap, time::Instant};
use sysinfo::{Disks, Networks, System};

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
