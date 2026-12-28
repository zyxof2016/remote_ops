//! The only open intervals are the current 30 s series and one minute of disk data.
//! Counters and Instants are process-local and must warm up again after a restart.
use crate::Sampler;
use chrono::{DateTime, Utc};
use ops_protocol::{valid_id, Origin, Sample, Window, MAX_SEQ};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sampling {
    config: u64,
    sampler: Sampler,
    disk: Option<Window>,
}

impl Sampling {
    pub fn new(config: u64) -> Self {
        Self {
            config,
            sampler: Sampler::default(),
            disk: None,
        }
    }

    pub fn record(
        &mut self,
        at: DateTime<Utc>,
        origin: &Origin,
        cpu: Option<f64>,
        memory: Option<f64>,
        disks: impl FnOnce() -> Vec<Sample>,
    ) -> Vec<Window> {
        let ready = self.close(at);
        // close() already advanced the previous interval, if any.
        let previous = self.sampler.record(at, origin, cpu, memory);
        debug_assert!(previous.is_none());
        if self.disk.is_none() {
            self.disk = Some(Window {
                origin: origin.clone(),
                window_start: DateTime::from_timestamp(at.timestamp().div_euclid(60) * 60, 0)
                    .unwrap(),
                window_s: 60,
                config_version: self.config,
                clock_trusted: true,
                items: disks(),
            });
        }
        ready
    }

    pub fn extra(
        &mut self,
        at: DateTime<Utc>,
        available: Option<u64>,
        rates: impl IntoIterator<Item = (String, [Option<f64>; 2])>,
    ) {
        self.sampler.extra(at, available, rates)
    }

    /// No synthetic tick on recovery: close only intervals whose end has passed.
    pub fn close(&mut self, at: DateTime<Utc>) -> Vec<Window> {
        let mut ready = Vec::new();
        if let Some(mut w) = self
            .sampler
            .close_before(at.timestamp().div_euclid(30) * 30)
        {
            w.config_version = self.config;
            ready.push(w);
        }
        if self
            .disk
            .as_ref()
            .is_some_and(|w| w.window_start.timestamp() + 60 <= at.timestamp())
        {
            if let Some(w) = self.disk.take().filter(|w| !w.items.is_empty()) {
                ready.push(w);
            }
        }
        ready
    }

    pub(crate) fn resume(&mut self, at: DateTime<Utc>, config: u64) -> Vec<Window> {
        if config != self.config {
            // Distinct config versions have distinct window keys. Defer sending
            // the old, partial window until its real end, even on a rapid switch.
            let ready = self.close(DateTime::<Utc>::MAX_UTC);
            *self = Self::new(config);
            ready
        } else {
            self.close(at)
        }
    }

    pub(crate) fn valid(&self, next: &Origin, at: DateTime<Utc>) -> bool {
        let source = |o: &Origin| {
            o.identity_epoch == next.identity_epoch
                && (1..next.connect_seq).contains(&o.connect_seq)
                && valid_id(&o.connection_id)
        };
        let s = &self.sampler;
        let valid_values = |values: &[Option<f64>; 6], max: f64| {
            values.iter().flatten().all(|v| (0.0..=max).contains(v))
        };
        let series = match (s.start, &s.first_origin) {
            (None, None) => {
                s.interfaces.is_empty()
                    && s.cpu == [None; 6]
                    && s.memory == [None; 6]
                    && s.available == [None; 6]
            }
            (Some(t), Some(o)) => {
                source(o)
                    && t % 30 == 0
                    && t <= at.timestamp()
                    && DateTime::from_timestamp(t, 0).is_some()
                    && valid_values(&s.cpu, 100.)
                    && valid_values(&s.memory, 100.)
                    && valid_values(&s.available, MAX_SEQ as f64)
                    && s.interfaces.len() <= 32
                    && s.interfaces.iter().all(|(name, pair)| {
                        !name.is_empty()
                            && name.len() <= 128
                            && !name.chars().any(char::is_control)
                            && pair
                                .iter()
                                .all(|values| valid_values(values, MAX_SEQ as f64))
                    })
            }
            _ => false,
        };
        let mut seen = HashSet::new();
        (1..=MAX_SEQ).contains(&self.config)
            && series
            && self.disk.as_ref().is_none_or(|d| {
                source(&d.origin)
                    && d.clock_trusted
                    && d.config_version == self.config
                    && d.window_s == 60
                    && d.window_start <= at
                    && d.window_start.timestamp() % 60 == 0
                    && d.window_start.timestamp_subsec_nanos() == 0
                    && d.items.len() <= 64
                    && d.items
                        .iter()
                        .all(|p| p.validate(60).is_ok() && seen.insert((&p.metric, &p.dimension)))
            })
    }
}
