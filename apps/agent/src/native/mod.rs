//! A local administrator binds service aliases. Neither names nor arguments
//! from a remote job are ever passed to a service manager.
use anyhow::{ensure, Result};
use ops_protocol::{repair::*, valid_id};
use rusqlite::Connection;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use NativeResult as R;
use UnitState as S;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod backend;
#[cfg(windows)]
#[path = "windows.rs"]
mod backend;
#[cfg(not(any(target_os = "linux", windows)))]
mod backend {
    use super::*;
    pub async fn inspect(_: &Binding, _: bool) -> Result<NativeStatus> {
        anyhow::bail!("unsupported")
    }
    pub async fn apply(_: &Binding, _: bool, _: i64) -> NativeResult {
        R::Unavailable
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    service: String,
    #[serde(default)]
    start: bool,
    #[serde(default)]
    restart: bool,
}
pub type Registry = BTreeMap<String, Binding>;
fn permitted_name(s: &str) -> bool {
    let name = s.to_ascii_lowercase();
    let stem = name.strip_suffix(".service").unwrap_or(&name);
    let protected = [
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
    if stem.is_empty()
        || s.len() > 128
        || !s.as_bytes()[0].is_ascii_alphanumeric()
        || s.contains("..")
        || !s
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
        || protected.iter().any(|p| stem.starts_with(p))
    {
        return false;
    }
    !cfg!(target_os = "linux") || s.ends_with(".service")
}
fn parse(raw: &str) -> Result<Registry> {
    let map: Registry = serde_json::from_str(raw)?;
    let mut unique = BTreeSet::new();
    ensure!(
        map.len() <= 16
            && map.iter().all(|(alias, b)| valid_id(alias)
                && permitted_name(&b.service)
                && unique.insert(b.service.to_ascii_lowercase())),
        "invalid or protected service binding"
    );
    Ok(map)
}
pub fn load() -> Result<Registry> {
    parse(&std::env::var("OPS_NATIVE_SERVICES").unwrap_or_else(|_| "{}".into()))
}
impl Binding {
    pub fn matches(&self, j: &Job) -> bool {
        j.service.as_deref() == Some(&self.service)
            && match j.action {
                Action::ServiceStart => self.start,
                Action::ServiceRestart => self.restart,
                Action::ServiceRecover => self.start && self.restart,
                _ => false,
            }
    }
    pub async fn inspect(&self, permissions: bool) -> NativeStatus {
        tokio::time::timeout(Duration::from_secs(3), backend::inspect(self, permissions))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(|| self.status(S::Unknown, None, false, false, Some(R::Unavailable)))
    }
    fn status(
        &self,
        state: S,
        pid: Option<u32>,
        start: bool,
        restart: bool,
        blocked: Option<R>,
    ) -> NativeStatus {
        let enabled = !matches!(state, S::Disabled | S::Unknown);
        NativeStatus {
            manager: if cfg!(windows) {
                Manager::Scm
            } else {
                Manager::Systemd
            },
            service: self.service.clone(),
            state,
            pid,
            start: enabled && self.start && start,
            restart: enabled && self.restart && restart,
            has_probe: false,
            blocked,
        }
    }
    pub async fn health(&self) -> ops_protocol::Health {
        match self.inspect(false).await.state {
            S::Running => ops_protocol::Health::Healthy,
            S::Unknown | S::Pending => ops_protocol::Health::Unknown,
            _ => ops_protocol::Health::Unhealthy,
        }
    }
}
pub async fn capabilities(
    map: &Registry,
    http: &BTreeMap<String, reqwest::Url>,
) -> BTreeMap<String, NativeStatus> {
    let mut tasks = tokio::task::JoinSet::new();
    for (alias, b) in map {
        let (a, b, has_probe) = (alias.clone(), b.clone(), http.contains_key(alias));
        tasks.spawn(async move {
            let mut v = b.inspect(true).await;
            v.has_probe = has_probe;
            (a, v)
        });
    }
    let mut out = BTreeMap::new();
    while let Some(Ok((k, v))) = tasks.join_next().await {
        out.insert(k, v);
    }
    out
}
fn choose(a: Action, s: &NativeStatus, healthy: bool) -> std::result::Result<bool, R> {
    match s.state {
        S::Disabled => Err(R::Disabled),
        S::Pending => Err(R::Busy),
        S::Unknown => Err(R::Unavailable),
        S::Running if healthy => Err(R::AlreadyHealthy),
        S::Running if a == Action::ServiceStart => Err(R::AlreadyRunning),
        S::Stopped | S::Failed if a == Action::ServiceRestart => Err(R::NotRunning),
        _ if !s.eligible(a) => Err(s.blocked.unwrap_or(R::Denied)),
        _ => Ok(s.state == S::Running),
    }
}
fn throttle(db: &Connection, service: &str, now: i64) -> Result<bool> {
    // One durable budget shared by start, restart and automatic recovery.
    Ok(db.execute("INSERT INTO service_budget(service,used) VALUES(lower(?1),?2) ON CONFLICT(service) DO UPDATE SET used=excluded.used WHERE service_budget.used<=excluded.used-300",rusqlite::params![service,now])?==1)
}
pub async fn execute(
    db: &mut Connection,
    b: &Binding,
    j: &Job,
    http_ok: Option<bool>,
) -> Result<Report> {
    let t = Instant::now();
    let mut old = b.inspect(true).await;
    old.has_probe = http_ok.is_some();
    let now = chrono::Utc::now().timestamp();
    let result = match choose(j.action, &old, http_ok.unwrap_or(true)) {
        Err(r) => r,
        Ok(_) if !b.matches(j) => R::Denied,
        Ok(_) if now >= j.until => R::Expired,
        Ok(_) if !throttle(db, &b.service, now)? => R::Cooldown,
        Ok(restart) => {
            tokio::time::timeout(Duration::from_secs(32), backend::apply(b, restart, j.until))
                .await
                .unwrap_or(R::Uncertain)
        }
    };
    let new = b.inspect(false).await;
    let outcome = match result {
        R::AlreadyHealthy => Outcome::Healthy,
        R::Started | R::Restarted
            if new.state == S::Running
                && new.pid.is_some_and(|id| id > 0)
                && (result == R::Started || old.pid != new.pid) =>
        {
            Outcome::Accepted
        }
        R::Uncertain | R::Started | R::Restarted => Outcome::Unknown,
        _ => Outcome::Refused,
    };
    Ok(Report {
        id: j.id.clone(),
        outcome,
        http: None,
        elapsed_ms: t.elapsed().as_millis().min(60000) as u32,
        native: Some(NativeEvidence {
            result,
            before: old.state,
            after: new.state,
            prior_pid: old.pid,
            pid: new.pid,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_authorize_system_services_arguments_or_duplicate_bindings() {
        for name in [
            "remote-ops-agent.service",
            "RemoteOpsAgent",
            "ssh.service",
            "WinDefend",
            "../demo.service",
            "foo@bar.service",
            "-x",
            "demo.service --foo",
        ] {
            assert!(!permitted_name(name));
        }
        assert!(parse(r#"{"x":{"service":"demo.service","start":true,"args":[]}}"#).is_err());
        assert!(
            parse(r#"{"x":{"service":"demo.service"},"y":{"service":"DEMO.service"}}"#).is_err()
        );
        let b = &parse(r#"{"x":{"service":"demo.service","start":true}}"#).unwrap()["x"];
        let mut j = Job {
            id: "test".into(),
            probe: "x".into(),
            action: Action::ServiceStart,
            service: Some("other.service".into()),
            until: 1,
        };
        assert!(!b.matches(&j));
        j.service = Some("demo.service".into());
        assert!(b.matches(&j));
        j.action = Action::ServiceRecover;
        assert!(!b.matches(&j));
    }
    #[test]
    fn stopped_start_and_degraded_restart_are_distinct() {
        let b = Binding {
            service: "demo.service".into(),
            start: true,
            restart: true,
        };
        let mut v = b.status(S::Stopped, None, true, true, None);
        assert_eq!(choose(Action::ServiceStart, &v, true), Ok(false));
        assert_eq!(
            choose(Action::ServiceRestart, &v, false),
            Err(R::NotRunning)
        );
        v.state = S::Running;
        assert_eq!(
            choose(Action::ServiceStart, &v, false),
            Err(R::AlreadyRunning)
        );
        assert_eq!(
            choose(Action::ServiceRecover, &v, true),
            Err(R::AlreadyHealthy)
        );
        assert_eq!(choose(Action::ServiceRestart, &v, false), Err(R::Denied));
        v.has_probe = true;
        assert_eq!(choose(Action::ServiceRecover, &v, false), Ok(true));
        v.state = S::Failed;
        assert_eq!(choose(Action::ServiceRecover, &v, false), Ok(false));
        for state in [S::Pending, S::Disabled, S::Unknown] {
            v.state = state;
            assert!(choose(Action::ServiceRecover, &v, false).is_err());
        }
    }
    #[test]
    fn budget_survives_reopen_and_service_case_change() {
        let file = std::env::temp_dir().join(ops_mqtt::id());
        let db = Connection::open(&file).unwrap();
        db.execute_batch(
            "CREATE TABLE service_budget(service TEXT PRIMARY KEY,used INTEGER NOT NULL)",
        )
        .unwrap();
        assert!(throttle(&db, "Demo", 123).unwrap());
        drop(db);
        let db = Connection::open(&file).unwrap();
        assert!(!throttle(&db, "demo", 422).unwrap());
        assert!(throttle(&db, "Demo", 423).unwrap());
        drop(db);
        std::fs::remove_file(file).unwrap();
    }
}
