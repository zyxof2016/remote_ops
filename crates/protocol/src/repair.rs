//! Strict, signed control messages, isolated from MQTT telemetry.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub const ALPN: &[u8] = b"ops-repair/1";
/// Shared by the local registry and the commissioning form. The Agent always enforces it.
pub const PROTECTED_SERVICE_PREFIXES: &[&str] = &[
    "systemd",
    "remote-ops",
    "remoteops",
    "dbus",
    "polkit",
    "ssh",
    "sshd",
    "nginx",
    "mosquitto",
    "postgresql",
    "docker",
    "containerd",
    "networkmanager",
    "networking",
    "cron",
    "winmgmt",
    "eventlog",
    "rpcss",
    "dcomlaunch",
    "mpssvc",
    "windefend",
    "wuauserv",
    "lsass",
    "samss",
    "lanmanserver",
    "dhcp",
    "termservice",
    "cryptsvc",
    "securityhealthservice",
    "sense",
    "wscsvc",
    "bfe",
];

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Recheck,
    Diagnose,
    Restart, // 0.2.6 application callback, never upgraded to a manager action.
    ServiceStart,
    ServiceRestart,
    ServiceRecover,
}
impl Action {
    pub fn native(self) -> bool {
        matches!(
            self,
            Self::ServiceStart | Self::ServiceRestart | Self::ServiceRecover
        )
    }
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitState {
    Running,
    Stopped,
    Failed,
    Pending,
    Disabled,
    Unknown,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeResult {
    Started,
    Restarted,
    AlreadyHealthy,
    NotRunning,
    AlreadyRunning,
    Busy,
    Denied,
    Unavailable,
    Disabled,
    Dependency,
    Cooldown,
    Expired,
    Failed,
    Uncertain,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Manager {
    Systemd,
    Scm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeStatus {
    pub manager: Manager,
    pub service: String,
    pub state: UnitState,
    pub pid: Option<u32>,
    pub start: bool,
    pub restart: bool,
    pub has_probe: bool,
    pub blocked: Option<NativeResult>,
}
impl NativeStatus {
    pub fn allows(&self, a: Action) -> bool {
        match a {
            Action::ServiceStart => self.start,
            Action::ServiceRestart => self.restart && self.has_probe,
            Action::ServiceRecover => self.start && self.restart && self.has_probe,
            _ => false,
        }
    }
    pub fn eligible(&self, a: Action) -> bool {
        self.allows(a)
            && match self.state {
                UnitState::Stopped | UnitState::Failed => {
                    matches!(a, Action::ServiceStart | Action::ServiceRecover)
                }
                UnitState::Running => matches!(a, Action::ServiceRestart | Action::ServiceRecover),
                _ => false,
            }
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeEvidence {
    pub result: NativeResult,
    pub before: UnitState,
    pub after: UnitState,
    pub prior_pid: Option<u32>,
    pub pid: Option<u32>,
}
#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Healthy,
    Unhealthy,
    Accepted,
    Refused,
    Unknown,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub id: String,
    pub outcome: Outcome,
    pub http: Option<u16>,
    pub elapsed_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<NativeEvidence>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Poll {
    pub nonce: String,
    pub deployment: String,
    pub version: String,
    /// Presence grants read-only rechecks. Only true permits a local restart.
    pub probes: BTreeMap<String, bool>,
    pub report: Option<Report>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub native: BTreeMap<String, NativeStatus>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub id: String,
    pub probe: String,
    pub action: Action,
    pub until: i64,
    // Immutable confirmation of a local mapping. Never pass this field to the OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub protocol: String,
    pub nonce: String,
    pub device: String,
    pub deployment: String,
    pub issued: i64,
    pub ack: Option<String>,
    pub job: Option<Job>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub payload: String,
    pub signature: String,
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_dynamic_actions_or_args() {
        for v in [
            r#"{"id":"j","probe":"a","until":100,"action":"exec"}"#,
            r#"{"id":"j","probe":"a","until":100,"action":"restart","url":"http://localhost"}"#,
        ] {
            assert!(serde_json::from_str::<Job>(v).is_err());
        }
    }
}
