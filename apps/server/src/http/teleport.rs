//! Receive only Teleport audit metadata. No cluster credentials, approval API,
//! shell transport or host login links. The independent gateway enforces access.
use super::{
    manage::{check, Tx},
    *,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    org_id: String,
    origin: String,
    cluster: String,
    token_sha256: String,
    profiles: Vec<Profile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    profile: String,
    device_id: String,
    deployment_id: String,
    node_id: String,
    operator: String,
    user: String,
    login: String,
    level: Level,
}
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Level {
    Routine,
    Elevated,
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s != "00000000-0000-0000-0000-000000000000"
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        })
}
fn bad() -> Problem {
    Problem(422, "teleport_mismatch")
}
fn disabled() -> Problem {
    Problem(409, "teleport_unavailable")
}

impl Settings {
    fn validate(&self) -> anyhow::Result<()> {
        let url = reqwest::Url::parse(&self.origin)?;
        ensure!(
            url.scheme() == "https"
                && url.origin().ascii_serialization() == self.origin
                && valid_id(&self.org_id)
                && self.cluster.len() <= 253
                && self.cluster.split('.').all(valid_id)
                && self.token_sha256.len() == 64
                && self
                    .token_sha256
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                && (1..=64).contains(&self.profiles.len()),
            "invalid Teleport audit configuration"
        );
        for (i, p) in self.profiles.iter().enumerate() {
            ensure!(
                [
                    &p.profile,
                    &p.device_id,
                    &p.deployment_id,
                    &p.operator,
                    &p.login
                ]
                .iter()
                .all(|k| valid_id(k))
                    && uuid(&p.node_id)
                    && p.login != "root"
                    && (1..=128).contains(&p.user.len())
                    && p.user
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.@+".contains(&c))
                    && !self.profiles[..i]
                        .iter()
                        .any(|other| other.profile == p.profile
                            || (other.user == p.user && other.operator != p.operator)
                            || (other.node_id == p.node_id
                                && (other.device_id != p.device_id
                                    || other.deployment_id != p.deployment_id
                                    || (other.login == p.login && other.user == p.user)))),
                "invalid or ambiguous Teleport profile"
            );
        }
        Ok(())
    }
    fn snapshot(&self, p: &Profile) -> Value {
        let mut v = json!(p);
        v["cluster"] = json!(self.cluster);
        v["origin"] = json!(self.origin);
        v
    }
    fn bound(&self, host: &Value) -> bool {
        self.profiles.iter().any(|p| {
            let mut v = self.snapshot(p);
            v["request_id"] = host["request_id"].clone();
            v == *host
        })
    }
}

pub(super) fn settings() -> anyhow::Result<Option<Arc<Settings>>> {
    let Some(raw) = std::env::var_os("OPS_TELEPORT_AUDIT") else {
        return Ok(None);
    };
    let cfg: Settings = serde_json::from_str(
        raw.to_str()
            .ok_or_else(|| anyhow::anyhow!("invalid audit settings"))?,
    )?;
    cfg.validate()?;
    Ok(Some(Arc::new(cfg)))
}

pub(super) async fn profiles(app: &App, u: &User) -> Api<Vec<Value>> {
    let mut rows = vec![];
    if let Some(cfg) = app.teleport.as_deref().filter(|c| c.org_id == u.org) {
        let visible:Vec<String>=sqlx::query_scalar(
            "SELECT device_id::text FROM ops.devices WHERE org_id=$1 AND device_id=ANY($3::text[])
            AND ops.visible_device(org_id,$2,device_id) AND
            (ops.allowed(org_id,$2,'operator',group_id,device_id) OR ops.allowed(org_id,$2,'approver',NULL,NULL)
              OR ops.allowed(org_id,$2,'auditor',group_id,device_id) OR ops.allowed(org_id,$2,'security_admin',NULL,NULL))"
        ).bind(&u.org).bind(&u.user).bind(cfg.profiles.iter().map(|p|&p.device_id).collect::<Vec<_>>()).fetch_all(&app.db).await?;
        let supervisor:bool=sqlx::query_scalar("SELECT ops.allowed($1,$2,'approver',NULL,NULL) OR ops.allowed($1,$2,'security_admin',NULL,NULL)")
          .bind(&u.org).bind(&u.user).fetch_one(&app.db).await?;
        for p in &cfg.profiles {
            if visible.contains(&p.device_id) && (p.operator == u.user || supervisor) {
                rows.push(cfg.snapshot(p));
            }
        }
    }
    Ok(rows)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    profile: String,
    request_id: String,
}

pub(super) async fn prepare(
    tx: &mut Tx,
    app: &App,
    u: &User,
    t: &approvals::Target,
    input: Value,
    minutes: i32,
) -> Api<Value> {
    let cfg = app
        .teleport
        .as_deref()
        .filter(|c| c.org_id == u.org)
        .ok_or_else(disabled)?;
    let selection: Selection = serde_json::from_value(input).map_err(|_| bad())?;
    let p = cfg
        .profiles
        .iter()
        .find(|p| {
            p.profile == selection.profile
                && p.operator == u.user
                && p.device_id == t.device_id
                && Some(&p.deployment_id) == t.deployment_id.as_ref()
        })
        .ok_or_else(bad)?;
    check(
        uuid(&selection.request_id) && minutes <= if p.level == Level::Elevated { 5 } else { 15 },
    )?;
    // Serialized by the existing organization transaction. An external request
    // can belong to at most one plan, including plans already closed.
    let used: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM ops.approvals WHERE org_id=$1 AND action='remote_session'
        AND scope#>>'{parameters,host,request_id}'=$2)",
    )
    .bind(&u.org)
    .bind(&selection.request_id)
    .fetch_one(&mut **tx)
    .await?;
    if used {
        return Err(Problem(409, "teleport_request_used"));
    }
    let mut host = cfg.snapshot(p);
    host["request_id"] = json!(selection.request_id);
    Ok(host)
}

pub(super) fn verify(app: &App, org: &str, a: &Value) -> Api<()> {
    let h = &a["parameters"]["host"];
    if !h.is_null()
        && !app
            .teleport
            .as_deref()
            .is_some_and(|c| c.org_id == org && c.bound(h))
    {
        return Err(disabled());
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct Event {
    event: String,
    uid: String,
    sid: Option<String>,
    lock_request: Option<String>,
    mfa_present: Option<bool>,
    time: DateTime<Utc>,
    cluster_name: String,
    user: Option<String>,
    login: Option<String>,
    server_id: Option<String>,
    access_requests: Option<Vec<String>>,
    identity: Option<Identity>,
    success: Option<bool>,
}
#[derive(Deserialize)]
struct Identity {
    access_requests: Option<Vec<String>>,
}
impl Event {
    fn kind(&self, cfg: &Settings) -> Api<&'static str> {
        if !uuid(&self.uid)
            || self.cluster_name != cfg.cluster
            || self.success == Some(false)
            || self.time > Utc::now() + chrono::Duration::seconds(30)
            || (self.mfa_present.is_some() && self.event != "session.start")
        {
            return Err(bad());
        }
        if let Some(request) = &self.lock_request {
            if !uuid(request)
                || self.sid.is_some()
                || self.user.is_some()
                || self.login.is_some()
                || self.server_id.is_some()
                || self.identity.is_some()
                || self.access_requests.is_some()
            {
                return Err(bad());
            }
            return match self.event.as_str() {
                "lock.created" => Ok("teleport_lock"),
                "lock.deleted" => Ok("teleport_unlock"),
                _ => Err(bad()),
            };
        }
        if !self.sid.as_deref().is_some_and(uuid) {
            return Err(bad());
        }
        match self.event.as_str() {
            "session.start" => Ok("teleport_start"),
            "session.end" => Ok("teleport_end"),
            "session.upload" => Ok("teleport_upload"),
            _ => Err(bad()),
        }
    }
    fn request(&self) -> Api<&str> {
        let nested = self
            .identity
            .as_ref()
            .and_then(|i| i.access_requests.as_ref());
        if nested.is_some()
            && self.access_requests.is_some()
            && nested != self.access_requests.as_ref()
        {
            return Err(bad());
        }
        match nested.or(self.access_requests.as_ref()).map(Vec::as_slice) {
            Some([id]) if uuid(id) => Ok(id.as_str()),
            _ => Err(bad()),
        }
    }
    fn matches(&self, h: &Value, start: bool) -> bool {
        [
            (&self.user, "user"),
            (&self.login, "login"),
            (&self.server_id, "node_id"),
        ]
        .iter()
        .all(|(value, key)| value.as_ref().map_or(!start, |v| h[*key] == *v))
    }
}

// Only a trusted audit exporter can submit evidence. Browser cookies, ordinary
// API tokens and the sandbox gateway credential cannot stand in for its key.
pub(super) async fn ingest(
    State(app): State<App>,
    Extension(trace): Extension<Trace>,
    headers: HeaderMap,
    Json(e): Json<Event>,
) -> Api<Json<Value>> {
    let cfg = app.teleport.as_deref().ok_or_else(disabled)?;
    let secret = header(&headers, "x-ops-teleport").unwrap_or_default();
    if headers.contains_key("cookie")
        || headers.contains_key("origin")
        || secret.len() != 64
        || !secret
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || !matches_secret(&auth::digest(secret), &cfg.token_sha256)
    {
        return Err(Problem(403, "forbidden"));
    }
    let kind = e.kind(cfg)?;
    let start = kind == "teleport_start";
    let org = &cfg.org_id;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(org)
        .fetch_one(&mut *tx)
        .await?;
    let key: String = if start || e.lock_request.is_some() {
        let request = match &e.lock_request {
            Some(id) => id.as_str(),
            None => e.request()?,
        };
        sqlx::query_scalar("SELECT approval_id::text FROM ops.approvals WHERE org_id=$1 AND action='remote_session'
            AND scope#>>'{parameters,host,request_id}'=$2").bind(org).bind(request).fetch_optional(&mut *tx).await?.ok_or_else(bad)?
    } else {
        let prior:Option<(String,Value)>=sqlx::query_as("SELECT details->>'approval_id',details->'result' FROM ops.audit_log WHERE org_id=$1 AND action='work_event'
        AND details->>'kind'='teleport_start' AND details#>>'{result,sid}'=$2 AND details#>>'{result,cluster}'=$3")
        .bind(org).bind(&e.sid).bind(&cfg.cluster).fetch_optional(&mut *tx).await?;
        let (key, first) = prior
            .as_ref()
            .ok_or(Problem(409, "teleport_start_missing"))?;
        let opened: DateTime<Utc> =
            serde_json::from_value(first["time"].clone()).map_err(|_| bad())?;
        check(e.time >= opened)?;
        key.clone()
    };
    let (h,opened,deadline,state):(Value,DateTime<Utc>,DateTime<Utc>,String)=sqlx::query_as(
        "SELECT a.scope#>'{parameters,host}',r.opened_at,r.deadline,a.state
         FROM ops.approvals a JOIN ops.work_rooms r USING(org_id,approval_id)
         WHERE a.org_id=$1 AND a.approval_id=$2 AND a.action='remote_session' AND a.reviewer IS NOT NULL")
        .bind(org).bind(&key).fetch_optional(&mut *tx).await?.ok_or_else(bad)?;
    if h["cluster"] != cfg.cluster || h["origin"] != cfg.origin || !e.matches(&h, start) {
        return Err(bad());
    }
    let dev = h["device_id"].as_str().ok_or_else(bad)?;
    let mut result = json!({"cluster":cfg.cluster,"uid":e.uid,"time":e.time});
    if let Some(request) = &e.lock_request {
        result["lock_request"] = json!(request);
    } else {
        result["sid"] = json!(e.sid);
    }
    if start && e.mfa_present == Some(true) {
        result["mfa_present"] = json!(true);
    }
    let old:Option<Value>=sqlx::query_scalar("SELECT details FROM ops.audit_log WHERE org_id=$1 AND action='work_event' AND
        details->>'kind' IN ('teleport_start','teleport_end','teleport_upload','teleport_lock','teleport_unlock') AND
        (details#>>'{result,uid}'=$2 OR (details#>>'{result,sid}'=$3 AND details->>'kind'=$4 AND details#>>'{result,cluster}'=$5))")
        .bind(org).bind(&e.uid).bind(&e.sid).bind(kind).bind(&cfg.cluster).fetch_optional(&mut *tx).await?;
    if let Some(old) = old {
        let r = &old["result"];
        if old["approval_id"] != key
            || old["kind"] != kind
            || r["sid"] != result["sid"]
            || r["mfa_present"] != result["mfa_present"]
            || r["lock_request"] != result["lock_request"]
            || r["uid"] != e.uid
            || r["time"] != result["time"]
        {
            return Err(Problem(409, "teleport_conflict"));
        }
        return Ok(Json(json!({"accepted":true,"duplicate":true})));
    }
    if start {
        // A delayed event is still evidence. Never reinterpret the event as a grant.
        let revoked: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT min(at) FROM ops.audit_log WHERE org_id=$1 AND device_id=$2
          AND action='revoke_approval' AND details->>'approval_id'=$3",
        )
        .bind(org)
        .bind(dev)
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
        result["outside_window"] = json!(
            e.time < opened
                || e.time >= deadline
                || revoked.is_some_and(|at| e.time >= at)
                || (state == "revoked" && revoked.is_none())
        );
    }
    let source = User {
        org: org.clone(),
        user: "teleport_audit".into(),
        trace: trace.0,
        roles: vec![],
        grants: json!([]),
        session: None,
        policy: 0,
    };
    register::audit(
        &mut tx,
        &source,
        Some(dev),
        "work_event",
        json!({"approval_id":key,"kind":kind,"result":result}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"accepted":true,"duplicate":false})))
}

pub(super) async fn replay(tx: &mut Tx, app: &App, u: &User, a: &Value, sid: &str) -> Api<Value> {
    let cfg = app
        .teleport
        .as_deref()
        .filter(|c| c.org_id == u.org)
        .ok_or_else(disabled)?;
    let host = &a["parameters"]["host"];
    if !uuid(sid) || host["cluster"] != cfg.cluster || host["origin"] != cfg.origin {
        return Err(bad());
    }
    let ready:bool=sqlx::query_scalar("SELECT count(DISTINCT details->>'kind')=3 FROM ops.audit_log
        WHERE org_id=$1 AND device_id=$2 AND action='work_event' AND details->>'approval_id'=$3
        AND details#>>'{result,sid}'=$4 AND details->>'kind' IN ('teleport_start','teleport_end','teleport_upload')")
        .bind(&u.org).bind(remote::device_id(&a["targets"][0])?).bind(a["approval_id"].as_str()).bind(sid)
        .fetch_one(&mut **tx).await?;
    if !ready {
        return Err(Problem(409, "teleport_pending"));
    }
    Ok(json!({"url":format!("{}/web/cluster/{}/session/{sid}/player",cfg.origin,cfg.cluster)}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Value {
        json!({"org_id":"org1","origin":"https://example.invalid","cluster":"audit.test",
           "token_sha256":"1".repeat(64),
           "profiles":[{"profile":"p1","device_id":"dev1","deployment_id":"dep1",
             "operator":"ops","user":"personal@test.invalid","login":"ops",
             "level":"elevated","node_id":"12345678-abcd-4321-abcd-123456789012"}]})
    }
    #[test]
    fn ambiguity_or_untrusted_playback_host_rejected() {
        let valid = |v| {
            serde_json::from_value::<Settings>(v)
                .unwrap()
                .validate()
                .is_ok()
        };
        assert!(valid(config()));
        for uri in [
            "https://example.invalid/login",
            "http://example.invalid",
            "https://user@example.invalid",
        ] {
            let mut v = config();
            v["origin"] = json!(uri);
            assert!(!valid(v));
        }
        let mut v = config();
        v["profiles"][0]["login"] = json!("root");
        assert!(!valid(v));
        let mut v = config();
        let clone = v["profiles"][0].clone();
        v["profiles"].as_array_mut().unwrap().push(clone);
        v["profiles"][1]["profile"] = json!("other");
        v["profiles"][1]["level"] = json!("routine");
        assert!(!valid(v));
    }
    #[test]
    fn profile_change_invalidates_the_frozen_mapping() {
        let cfg: Settings = serde_json::from_value(config()).unwrap();
        let mut h = cfg.snapshot(&cfg.profiles[0]);
        h["request_id"] = json!("a58c8d3a-5ad7-49ab-88ef-55a268388b99");
        assert!(cfg.bound(&h));
        for field in [
            "operator",
            "user",
            "level",
            "node_id",
            "device_id",
            "deployment_id",
            "cluster",
            "origin",
            "login",
        ] {
            let mut other = h.clone();
            other[field] = json!("changed");
            assert!(!cfg.bound(&other));
        }
    }
}
