//! MQTT v1 telemetry. No device-control messages are accepted here.
#![forbid(unsafe_code)]
pub mod repair;
use anyhow::{bail, ensure, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MAX_BYTES: usize = 65536;
pub const MAX_SEQ: u64 = (1 << 53) - 1;
pub const STREAMS: [&str; 3] = ["presence", "metrics", "events"];

pub fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
pub fn topic(device: &str, epoch: u64, stream: &str) -> String {
    format!("v1/devices/{device}/{epoch}/{stream}")
}
fn seq(s: u64) -> bool {
    (1..=MAX_SEQ).contains(&s)
}
fn time<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
    let raw = String::deserialize(d)?;
    if !raw.ends_with('Z')
        || raw.as_bytes().get(10) != Some(&b'T')
        || !(raw.len() == 20 || (22..=24).contains(&raw.len()))
    {
        return Err(serde::de::Error::custom(
            "expected UTC with at most milliseconds",
        ));
    }
    raw.parse().map_err(serde::de::Error::custom)
}
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub identity_epoch: u64,
    pub connect_seq: u64,
    pub connection_id: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Healthy,
    Unhealthy,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub target: String,
    pub revision: u64,
    pub health: Health,
    #[serde(deserialize_with = "time")]
    pub checked_at: DateTime<Utc>,
}
/// A bounded summary of a local check. Never transmit URLs, response bodies or OS errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    Ok,
    NativeUnhealthy,
    NativeUnknown,
    Timeout,
    Connect,
    HttpRedirect,
    HttpClient,
    HttpServer,
    HttpOther,
}
impl ProbeOutcome {
    pub fn health(self) -> Health {
        match self {
            Self::Ok => Health::Healthy,
            Self::NativeUnknown => Health::Unknown,
            _ => Health::Unhealthy,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeReport {
    pub outcome: ProbeOutcome,
    pub elapsed_ms: u16,
    pub consecutive_failures: u16,
}
impl ProbeReport {
    pub fn consistent(self, health: Health) -> bool {
        self.outcome.health() == health
            && (health == Health::Unhealthy) == (self.consecutive_failures > 0)
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresenceKind {
    Online,
    Heartbeat,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndKind {
    Offline,
    Will,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presence {
    pub kind: PresenceKind,
    pub deployment_id: String,
    pub agent_version: String,
    pub config_version: u64,
    pub clock_trusted: bool,
    pub services: Vec<Service>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub probe_reports: BTreeMap<String, ProbeReport>,
    pub degraded: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "queue_stats"
    )]
    pub outbox: Option<QueueStats>,
}
fn queue_stats<'de, D: Deserializer<'de>>(d: D) -> Result<Option<QueueStats>, D::Error> {
    QueueStats::deserialize(d).map(Some)
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueStats {
    pub events: u32,
    pub windows: u32,
    pub dropped: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub last: f64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub metric: String,
    pub dimension: String,
    pub period_s: u32,
    pub slots: String,
    pub count: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub stats: Option<Stats>,
}
impl Sample {
    pub fn complete(&self) -> bool {
        self.slots.bytes().all(|b| b == b'1')
    }
    pub fn validate(&self, window: u32) -> Result<()> {
        let disk = match self.metric.as_str() {
            "disk_free_bytes" | "disk_free_pct" => true,
            "net_rx_Bps" | "net_tx_Bps" | "cpu_pct" | "memory_pct" | "memory_available_bytes" => {
                false
            }
            _ => bail!("unsupported metric"),
        };
        let per_device = matches!(
            self.metric.as_str(),
            "cpu_pct" | "memory_pct" | "memory_available_bytes"
        );
        ensure!(
            self.dimension.chars().count() <= 128
                && !self.dimension.contains('\0')
                && per_device == self.dimension.is_empty(),
            "invalid dimension"
        );
        ensure!(
            (window, self.period_s) == if disk { (60, 60) } else { (30, 5) },
            "bad cadence"
        );
        ensure!(
            self.slots.len() == (window / self.period_s) as usize
                && self.slots.bytes().all(|b| b == b'0' || b == b'1')
                && self.count == self.slots.matches('1').count() as u32
                && self.stats.is_some() == (self.count > 0),
            "bad coverage"
        );
        if let Some(s) = &self.stats {
            let limit = if self.metric.ends_with("_pct") {
                100.0
            } else {
                MAX_SEQ as f64
            };
            ensure!(
                0.0 <= s.min
                    && s.max <= limit
                    && (s.min..=s.max).contains(&s.mean)
                    && (s.min..=s.max).contains(&s.last),
                "bad sample"
            );
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub origin: Origin,
    #[serde(deserialize_with = "time")]
    pub window_start: DateTime<Utc>,
    pub window_s: u32,
    pub config_version: u64,
    pub clock_trusted: bool,
    pub items: Vec<Sample>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    ServiceChanged {
        origin: Origin,
        event_id: String,
        event_seq: u64,
        #[serde(deserialize_with = "time")]
        occurred_at: DateTime<Utc>,
        clock_trusted: bool,
        service: Service,
    },
    DataGap {
        origin: Origin,
        event_id: String,
        event_seq: u64,
        #[serde(deserialize_with = "time")]
        occurred_at: DateTime<Utc>,
        clock_trusted: bool,
        first_missing: u64,
        last_missing: u64,
        reason: String,
    },
}
impl Event {
    pub fn key(&self) -> (&Origin, &str, u64, DateTime<Utc>, bool) {
        match self {
            Self::ServiceChanged {
                origin,
                event_id,
                event_seq,
                occurred_at,
                clock_trusted,
                ..
            }
            | Self::DataGap {
                origin,
                event_id,
                event_seq,
                occurred_at,
                clock_trusted,
                ..
            } => (origin, event_id, *event_seq, *occurred_at, *clock_trusted),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Body {
    Presence(Presence),
    End { kind: EndKind },
    Window(Window),
    Event(Event),
}
impl Body {
    pub fn stream(&self) -> &'static str {
        match self {
            Self::Presence(_) | Self::End { .. } => "presence",
            Self::Window(_) => "metrics",
            Self::Event(_) => "events",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub v: u8,
    #[serde(rename = "type")]
    pub stream: String,
    pub message_id: String,
    pub device_id: String,
    pub identity_epoch: u64,
    pub connect_seq: u64,
    pub connection_id: String,
    #[serde(deserialize_with = "time")]
    pub sent_at: DateTime<Utc>,
    pub stream_seq: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub historical: Option<bool>,
    pub body: Body,
}
impl Frame {
    pub fn origin(&self) -> Origin {
        Origin {
            identity_epoch: self.identity_epoch,
            connect_seq: self.connect_seq,
            connection_id: self.connection_id.clone(),
        }
    }
    pub fn topic(&self) -> String {
        topic(&self.device_id, self.identity_epoch, &self.stream)
    }
    pub fn decode(source: &str, bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_BYTES, "message too large");
        let frame: Self = serde_json::from_slice(bytes)?;
        frame.validate()?;
        ensure!(source == frame.topic(), "topic mismatch");
        Ok(frame)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        ensure!(bytes.len() <= MAX_BYTES, "message too large");
        Ok(bytes)
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.v == 1
                && self.stream == self.body.stream()
                && valid_id(&self.message_id)
                && valid_id(&self.device_id)
                && valid_id(&self.connection_id)
                && seq(self.identity_epoch)
                && seq(self.connect_seq)
                && seq(self.stream_seq),
            "bad envelope"
        );
        let service_valid = |s: &Service| valid_id(&s.target) && seq(s.revision);
        let origin = match &self.body {
            Body::End { .. } => None,
            Body::Presence(p) => {
                let mut seen = HashSet::new();
                ensure!(
                    valid_id(&p.deployment_id)
                        && seq(p.config_version)
                        && (1..=64).contains(&p.agent_version.len())
                        && !p.agent_version.contains('\0')
                        && p.outbox.is_none_or(|q| q.dropped <= MAX_SEQ)
                        && p.services.len() <= 32
                        && p.services
                            .iter()
                            .all(|s| service_valid(s) && seen.insert(&s.target))
                        && p.probe_reports.len() <= p.services.len()
                        && p.probe_reports.iter().all(|(k, r)| p
                            .services
                            .iter()
                            .any(|s| &s.target == k && r.consistent(s.health))),
                    "bad presence"
                );
                None
            }
            Body::Window(w) => {
                ensure!(
                    matches!(w.window_s, 30 | 60)
                        && w.window_start.timestamp() % i64::from(w.window_s) == 0
                        && w.window_start.timestamp_subsec_nanos() == 0
                        && seq(w.config_version)
                        && (1..=128).contains(&w.items.len()),
                    "bad window"
                );
                let mut keys = HashSet::new();
                for item in &w.items {
                    item.validate(w.window_s)?;
                    ensure!(
                        keys.insert((&item.metric, &item.dimension)),
                        "duplicate metric"
                    );
                }
                Some(&w.origin)
            }
            Body::Event(e) => {
                let (origin, id, n, ..) = e.key();
                ensure!(valid_id(id) && seq(n), "bad event");
                match e {
                    Event::ServiceChanged { service, .. } => {
                        ensure!(service_valid(service), "bad service")
                    }
                    Event::DataGap {
                        first_missing,
                        last_missing,
                        reason,
                        ..
                    } => ensure!(
                        seq(*first_missing)
                            && seq(*last_missing)
                            && first_missing <= last_missing
                            && valid_id(reason),
                        "bad gap"
                    ),
                }
                Some(origin)
            }
        };
        ensure!(
            origin.is_some() == self.historical.is_some(),
            "invalid history flag"
        );
        if let Some(o) = origin {
            ensure!(
                seq(o.identity_epoch)
                    && seq(o.connect_seq)
                    && valid_id(&o.connection_id)
                    && (o.identity_epoch, o.connect_seq) <= (self.identity_epoch, self.connect_seq),
                "bad origin"
            );
            ensure!(
                o == &self.origin() || self.historical == Some(true),
                "nonhistorical origin mismatch"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub v: u8,
    #[serde(rename = "type")]
    pub stream: String,
    pub message_id: String,
    pub device_id: String,
    pub identity_epoch: u64,
    pub connect_seq: u64,
    pub connection_id: String,
    #[serde(deserialize_with = "time")]
    pub sent_at: DateTime<Utc>,
    pub body: Ack,
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ack {
    Event {
        origin_epoch: u64,
        event_id: String,
        event_seq: u64,
    },
    Metrics {
        origin_epoch: u64,
        window_id: String,
    },
}

impl Receipt {
    /// Validate the envelope. The caller still matches the active connection and pending event.
    pub fn decode(source: &str, bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_BYTES, "receipt too large");
        let r: Self = serde_json::from_slice(bytes)?;
        let (epoch, id) = match &r.body {
            Ack::Event {
                origin_epoch,
                event_id,
                event_seq,
            } => {
                ensure!(seq(*event_seq), "invalid event sequence");
                (*origin_epoch, event_id)
            }
            Ack::Metrics {
                origin_epoch,
                window_id,
            } => (*origin_epoch, window_id),
        };
        ensure!(
            r.v == 1
                && r.stream == "receipts"
                && valid_id(&r.message_id)
                && valid_id(&r.device_id)
                && valid_id(&r.connection_id)
                && seq(r.identity_epoch)
                && seq(r.connect_seq)
                && source == topic(&r.device_id, r.identity_epoch, "receipts")
                && valid_id(id)
                && seq(epoch)
                && epoch <= r.identity_epoch,
            "invalid receipt"
        );
        Ok(r)
    }
}
/// Installed locally by a trusted deployment operator. Never decoded from MQTT.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentProfile {
    pub device_id: String,
    pub target: String,
    pub previous_deployment: String,
    pub deployment_id: String,
    pub operation_id: String,
    pub agent_version: String,
    pub config_version: u64,
    pub probe_interval_secs: Option<u64>,
}
impl DeploymentProfile {
    pub fn validate(&self, device: &str, target: &str, agent: &str) -> Result<()> {
        ensure!(
            self.device_id == device
                && valid_id(device)
                && self.target == target
                && self.agent_version == agent
                && valid_id(&self.previous_deployment)
                && valid_id(&self.deployment_id)
                && self.previous_deployment != self.deployment_id
                && valid_id(&self.operation_id)
                && seq(self.config_version)
                && match self.probe_interval_secs {
                    None => self.config_version == 1,
                    Some(n) => self.config_version > 1 && (5..=30).contains(&n),
                },
            "profile does not match installation"
        );
        Ok(())
    }
}
