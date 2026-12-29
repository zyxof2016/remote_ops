//! Device state is ordered by the registered identity epoch and connection sequence.
//! The caller must first establish the registration and lock the device row.
#![forbid(unsafe_code)]
use chrono::{DateTime, Duration, Utc};
use ops_protocol::{Body, Event, Frame, Health, Origin, PresenceKind, Service, Window};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub agent_version: Option<String>,
    pub deployment_id: Option<String>,
    pub config_version: Option<u64>,
    pub degraded: bool,
    pub outbox: Option<ops_protocol::QueueStats>,
    pub services: BTreeMap<String, Service>,
    pub probe_reports: BTreeMap<String, ops_protocol::ProbeReport>,
    pub metrics: BTreeMap<String, DateTime<Utc>>,
    pub last_metric_seq: u64,
}
#[derive(Debug, Clone)]
pub struct Latest {
    pub origin: Origin,
    pub closed: bool,
    pub presence_seq: u64,
    pub heartbeat_at: Option<DateTime<Utc>>,
    pub snapshot: Snapshot,
}
#[derive(Debug, PartialEq)]
pub enum Decision {
    Update,
    Ignore,
    Conflict,
}

pub fn recent(at: DateTime<Utc>, now: DateTime<Utc>, max_age: i64) -> bool {
    at >= now - Duration::seconds(max_age) && at <= now + Duration::seconds(5)
}
impl Latest {
    pub fn pending(origin: Origin) -> Self {
        Self {
            origin,
            closed: false,
            presence_seq: 0,
            heartbeat_at: None,
            snapshot: Snapshot::default(),
        }
    }
    pub fn is_current(&self, f: &Frame) -> bool {
        !self.closed && self.heartbeat_at.is_some() && self.origin == f.origin()
    }
    pub fn observe(&mut self, f: &Frame, now: DateTime<Utc>) -> Decision {
        use Decision::*;
        let previous = (self.origin.identity_epoch, self.origin.connect_seq);
        let incoming = (f.identity_epoch, f.connect_seq);
        if incoming < previous || f.historical == Some(true) {
            return Ignore;
        }
        if incoming == previous && f.connection_id != self.origin.connection_id {
            return Conflict;
        }
        if incoming > previous {
            if f.stream != "presence" {
                return Ignore;
            }
            *self = Self::pending(f.origin());
        } else if self.closed {
            return Ignore;
        }
        match &f.body {
            Body::End { .. } => self.closed = true,
            Body::Presence(p) => {
                if !p.clock_trusted || !recent(f.sent_at, now, 60) {
                    return Ignore;
                }
                if self.heartbeat_at.is_none() && p.kind != PresenceKind::Online {
                    return Update;
                }
                if self.heartbeat_at.is_some() && p.kind == PresenceKind::Online {
                    return Ignore;
                }
                if f.stream_seq <= self.presence_seq {
                    return Ignore;
                }
                self.heartbeat_at = Some(now);
                self.presence_seq = f.stream_seq;
                self.snapshot.agent_version = Some(p.agent_version.clone());
                self.snapshot.deployment_id = Some(p.deployment_id.clone());
                self.snapshot.degraded = p.degraded;
                self.snapshot.outbox = p.outbox;
                if self.snapshot.config_version != Some(p.config_version) {
                    self.snapshot.metrics.clear();
                }
                self.snapshot.config_version = Some(p.config_version);
                self.snapshot.probe_reports.clear();
                for s in &p.services {
                    self.snapshot.observe_service(s, now);
                    // A change event can win the race against its heartbeat. Only
                    // associate details with the exact same observation.
                    if let Some(r) = p.probe_reports.get(&s.target).filter(|_| {
                        self.snapshot.services.get(&s.target).is_some_and(|v| {
                            (v.revision, v.checked_at, v.health)
                                == (s.revision, s.checked_at, s.health)
                        })
                    }) {
                        self.snapshot.probe_reports.insert(s.target.clone(), *r);
                    }
                }
            }
            Body::Window(w) => {
                if !self.is_current(f)
                    || !recent(f.sent_at, now, 60)
                    || !self.snapshot.timely(w, now)
                    || f.stream_seq <= self.snapshot.last_metric_seq
                {
                    return Ignore;
                }
                self.snapshot.last_metric_seq = f.stream_seq;
                let end = w.window_start + Duration::seconds(w.window_s.into());
                for s in &w.items {
                    if s.complete() && matches!(s.metric.as_str(), "cpu_pct" | "memory_pct") {
                        let t = self.snapshot.metrics.entry(s.metric.clone()).or_insert(end);
                        *t = (*t).max(end);
                    }
                }
            }
            Body::Event(Event::ServiceChanged {
                service,
                clock_trusted: true,
                occurred_at,
                ..
            }) if self.is_current(f) && recent(*occurred_at, now, 90) => {
                if !self.snapshot.observe_service(service, now) {
                    return Ignore;
                }
            }
            Body::Event(_) => return Ignore,
        }
        Update
    }
    pub fn link(&self, now: DateTime<Utc>) -> &'static str {
        if self.closed {
            "offline"
        } else if let Some(t) = self.heartbeat_at {
            if now < t {
                "unknown"
            } else if now - t >= Duration::seconds(90) {
                "lost"
            } else {
                "online"
            }
        } else {
            "pending"
        }
    }
}
impl Snapshot {
    pub fn timely(&self, w: &Window, now: DateTime<Utc>) -> bool {
        w.clock_trusted
            && self.config_version == Some(w.config_version)
            && recent(
                w.window_start + Duration::seconds(w.window_s.into()),
                now,
                15,
            )
    }
    fn observe_service(&mut self, s: &Service, now: DateTime<Utc>) -> bool {
        if !recent(s.checked_at, now, 90) {
            return false;
        }
        if let Some(old) = self.services.get(&s.target) {
            if s.revision < old.revision
                || (s.revision == old.revision
                    && (s.health != old.health || s.checked_at <= old.checked_at))
            {
                return false;
            }
        } else if self.services.len() >= 32 {
            return false;
        }
        self.probe_reports.remove(&s.target);
        self.services.insert(s.target.clone(), s.clone());
        true
    }
    pub fn freshness(&self, now: DateTime<Utc>) -> &'static str {
        if self.metrics.is_empty() {
            "unknown"
        } else if ["cpu_pct", "memory_pct"]
            .iter()
            .all(|name| self.metrics.get(*name).is_some_and(|t| recent(*t, now, 59)))
        {
            "fresh"
        } else {
            "stale"
        }
    }
    pub fn health(&self, now: DateTime<Utc>) -> Health {
        let mut health = if self.services.is_empty() {
            Health::Unknown
        } else {
            Health::Healthy
        };
        for s in self.services.values() {
            if !recent(s.checked_at, now, 90) || s.health == Health::Unknown {
                health = Health::Unknown
            } else if s.health == Health::Unhealthy {
                return Health::Unhealthy;
            }
        }
        health
    }
}

/// Advance the fixed CPU rule only for a new, validated live window.
/// A gap breaks the streak and never clears an existing alert by itself.
pub fn cpu_progress(previous: Option<(DateTime<Utc>, i32, i32)>, w: &Window) -> Option<(i32, i32)> {
    threshold_progress(previous, w, "cpu_pct", (90., 10), (75., 4))
}
pub fn threshold_progress(
    previous: Option<(DateTime<Utc>, i32, i32)>,
    w: &Window,
    metric: &str,
    trigger: (f64, i32),
    recover: (f64, i32),
) -> Option<(i32, i32)> {
    if !w.clock_trusted || w.window_s != 30 {
        return None;
    }
    if previous.is_some_and(|(t, ..)| t >= w.window_start) {
        return None;
    }
    let (mut above, mut below) = previous
        .filter(|(t, ..)| w.window_start - *t == Duration::seconds(30))
        .map(|(_, a, b)| (a, b))
        .unwrap_or_default();
    let stats = w
        .items
        .iter()
        .find(|s| s.metric == metric && s.complete())
        .and_then(|s| s.stats.as_ref());
    above = if stats.is_some_and(|s| s.min > trigger.0) {
        (above + 1).min(trigger.1)
    } else {
        0
    };
    below = if stats.is_some_and(|s| s.max < recover.0) {
        (below + 1).min(recover.1)
    } else {
        0
    };
    Some((above, below))
}
