//! Bounded 30s windows and a per-identity connection counter.
#![forbid(unsafe_code)]
pub mod journal;
mod sampling;
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use ops_protocol::{Origin, Sample, Stats, Window, MAX_SEQ};
pub use sampling::Sampling;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

pub struct Counter {
    dir: PathBuf,
    lock: File,
}
impl Counter {
    pub fn open(path: &Path) -> Result<Self> {
        fs::create_dir_all(path)?;
        let lock = File::options()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path.join("agent.lock"))?;
        lock.try_lock()
            .context("another publisher owns this identity")?;
        Ok(Self {
            dir: path.into(),
            lock,
        })
    }
    pub fn reserve(&self) -> Result<u64> {
        let path = self.dir.join("connection.seq");
        let previous = match fs::read_to_string(&path) {
            Ok(s) => s
                .trim()
                .parse::<u64>()
                .context("corrupt connection sequence")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    self.lock.metadata()?.len() == 0,
                    "lost connection sequence, verify identity before reconnecting"
                );
                0
            }
            Err(e) => return Err(e.into()),
        };
        ensure!(previous < MAX_SEQ, "sequence exhausted");
        let next = previous + 1;
        let tmp = self.dir.join("connection.tmp");
        let mut file = File::create(&tmp)?;
        writeln!(file, "{next}")?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, path)?;
        // Mark this identity as used before attempting the first network connection.
        if self.lock.metadata()?.len() == 0 {
            (&self.lock).write_all(b"initialized\n")?;
            self.lock.sync_all()?;
        }
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(next)
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sampler {
    start: Option<i64>,
    first_origin: Option<Origin>,
    cpu: [Option<f64>; 6],
    memory: [Option<f64>; 6],
    available: [Option<f64>; 6],
    interfaces: std::collections::BTreeMap<String, [[Option<f64>; 6]; 2]>,
}
impl Sampler {
    /// Only one observation per 5s slot. A missed tick stays missing.
    pub fn record(
        &mut self,
        at: DateTime<Utc>,
        origin: &Origin,
        cpu: Option<f64>,
        memory: Option<f64>,
    ) -> Option<Window> {
        let sec = at.timestamp();
        let start = sec.div_euclid(30) * 30;
        if self.start.is_some_and(|old| start < old) {
            return None;
        }
        let ready = self.close_before(start);
        self.start.get_or_insert(start);
        self.first_origin.get_or_insert_with(|| origin.clone());
        let i = (sec - start) as usize / 5;
        let valid = |n: &f64| (0.0..=100.0).contains(n);
        self.cpu[i] = self.cpu[i].or(cpu.filter(valid));
        self.memory[i] = self.memory[i].or(memory.filter(valid));
        ready
    }
    fn close_before(&mut self, start: i64) -> Option<Window> {
        let old = self.start?;
        if start > old {
            let mut items = vec![
                summarize("cpu_pct", &self.cpu),
                summarize("memory_pct", &self.memory),
                summarize("memory_available_bytes", &self.available),
            ];
            for (name, pair) in &self.interfaces {
                for (metric, points) in ["net_rx_Bps", "net_tx_Bps"].into_iter().zip(pair) {
                    let mut item = summarize(metric, points);
                    item.dimension = name.clone();
                    items.push(item);
                }
            }
            let first_origin = self.first_origin.take()?;
            *self = Self::default();
            Some(Window {
                origin: first_origin,
                window_start: DateTime::from_timestamp(old, 0)?,
                window_s: 30,
                config_version: 1,
                clock_trusted: true,
                items,
            })
        } else {
            None
        }
    }
    pub fn extra(
        &mut self,
        at: DateTime<Utc>,
        available: Option<u64>,
        rates: impl IntoIterator<Item = (String, [Option<f64>; 2])>,
    ) {
        let i = at.timestamp().rem_euclid(30) as usize / 5;
        if self.start != Some(at.timestamp().div_euclid(30) * 30) {
            return;
        }
        self.available[i] =
            self.available[i].or(available.filter(|v| *v <= MAX_SEQ).map(|v| v as f64));
        for (name, pair) in rates {
            if self.interfaces.len() >= 32 && !self.interfaces.contains_key(&name) {
                continue;
            }
            let samples = self.interfaces.entry(name).or_default();
            for (slots, n) in samples.iter_mut().zip(pair) {
                slots[i] = slots[i].or(n.filter(|v| (0.0..=MAX_SEQ as f64).contains(v)));
            }
        }
    }
}
pub fn rate(previous: u64, current: u64, elapsed: std::time::Duration) -> Option<f64> {
    let seconds = elapsed.as_secs_f64();
    if !(2.5..=7.5).contains(&seconds) {
        return None;
    }
    Some(current.checked_sub(previous)? as f64 / seconds)
}
pub fn summarize(metric: &str, values: &[Option<f64>]) -> Sample {
    let points: Vec<_> = values.iter().flatten().copied().collect();
    let count = points.len() as u32;
    let stats = points.last().map(|&last| {
        let min = points.iter().copied().fold(last, f64::min);
        let max = points.iter().copied().fold(last, f64::max);
        let mean = (points.iter().sum::<f64>() / count as f64).clamp(min, max);
        Stats {
            min,
            max,
            mean,
            last,
        }
    });
    Sample {
        metric: metric.into(),
        dimension: String::new(),
        period_s: if metric.starts_with("disk_") { 60 } else { 5 },
        slots: values
            .iter()
            .map(|v| if v.is_some() { '1' } else { '0' })
            .collect(),
        count,
        stats,
    }
}
