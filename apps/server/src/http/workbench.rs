//! Windowed maintenance, fixed-purpose text handoff and delegated recording.
//! No device shell, path, executable or network destination comes from a request.
use super::{
    manage::{begin, check, Tx},
    register::{audit, label, reserve},
    *,
};
use axum::extract::Path;
use chrono::{DateTime, Utc};
use serde::Serialize;
#[cfg(unix)]
pub(super) mod sandbox;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Gateway {
    origin: String,
    token: String,
    org_id: String,
    device_id: String,
    #[cfg(unix)]
    sandbox: Option<sandbox::Settings>,
}
impl Gateway {
    fn isolated(&self) -> bool {
        #[cfg(unix)]
        return self.sandbox.is_some();
        #[cfg(not(unix))]
        false
    }
    fn binding(&self) -> String {
        if self.isolated() {
            format!("{}/isolated", self.origin)
        } else {
            self.origin.clone()
        }
    }
}
mod host;
pub(super) mod providers;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    name: String,
    text: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    starts_at: DateTime<Utc>,
    minutes: i32,
    actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inspection_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    factor_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dual_review: bool,
    /// Dedicated, read-only maintenance with a separate incident approval path.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    follow_service: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    probe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    document: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_access: Option<Value>,
}
fn bad() -> Problem {
    Problem(422, "invalid_scope")
}
fn parse(mut data: Value) -> Api<Plan> {
    check(data["purpose"] == "workbench")?;
    data.as_object_mut().ok_or_else(bad)?.remove("purpose");
    serde_json::from_value(data).map_err(|_| bad())
}
fn allowed_name(s: &str) -> bool {
    s.len() <= 84
        && s.ends_with(".txt")
        && s.len() > 4
        && !s.starts_with('.')
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
impl Plan {
    pub(super) fn native(&self) -> bool {
        self.inspection_level.is_some()
    }
    pub(super) async fn check_candidate(&self, tx: &mut Tx, u: &User, t: &Value) -> Api<()> {
        let bound = mfa::candidate(
            tx,
            u,
            remote::device_id(t)?,
            t["deployment_id"].as_str().ok_or_else(bad)?,
            Utc::now(),
        )
        .await?;
        if self.factor_at != Some(bound) {
            return Err(Problem(403, "inspection_denied"));
        }
        Ok(())
    }
    fn has(&self, action: &str) -> bool {
        self.actions.iter().any(|s| s == action)
    }
    pub(super) fn require(&self, action: &str) -> Api<()> {
        if self.has(action) {
            Ok(())
        } else {
            Err(Problem(403, "not_in_plan"))
        }
    }
    fn validate(&self, end: DateTime<Utc>) -> Api<()> {
        check(
            self.starts_at < end
                && self.starts_at >= Utc::now() - chrono::Duration::minutes(5)
                && (5..=60).contains(&self.minutes)
                && end - self.starts_at >= chrono::Duration::minutes(i64::from(self.minutes))
                && !self.actions.is_empty()
                && self.actions.iter().enumerate().all(|(i, k)| {
                    matches!(
                        k.as_str(),
                        "overview"
                            | "inspection"
                            | "metrics"
                            | "services"
                            | "maintenance"
                            | "document"
                            | "terminal"
                            | "teleport"
                    ) && !self.actions[..i].contains(k)
                })
                && self.has("teleport") == self.host.is_some()
                && (!self.has("teleport") || self.actions.len() == 1)
                && self.has("document") == self.document.is_some()
                && self.factor_at.is_none()
                && self.gateway.is_none()
                && self.host_access.is_none()
                && self
                    .provider
                    .as_deref()
                    .is_none_or(|id| self.has("terminal") && valid_id(id) && id != "default")
                && self.has("maintenance") == self.probe.is_some()
                && self.has("maintenance") == self.recovery.is_some()
                && (!self.follow_service
                    || (self.actions.len() == 2
                        && self.has("inspection")
                        && self.has("maintenance")))
                && self.probe.as_deref().is_none_or(valid_id)
                && self.recovery.as_deref().is_none_or(|s| label(s, 240)),
        )
    }
    fn connector<'a>(
        &self,
        app: &'a App,
        org: &str,
        dev: &str,
    ) -> Api<&'a dyn providers::AccessProvider> {
        let p = app.providers.resolve(self.provider.as_deref(), org, dev)?;
        if self.gateway.as_ref() != Some(&p.gateway().binding())
            || self.host_access != p.host().map(host::Policy::snapshot)
        {
            return Err(Problem(409, "gateway_unavailable"));
        }
        Ok(p)
    }
    pub(super) fn check_target(&self, d: &Value) -> Api<()> {
        if self.probe.as_ref().is_some_and(|probe| {
            !repair::service(d, probe).is_some_and(|s| s["health"] == "healthy")
        }) {
            return Err(Problem(409, "remote_not_ready"));
        }
        Ok(())
    }
}
pub(super) fn verify(app: &App, org: &str, a: &Value) -> Api<()> {
    if a["parameters"]["purpose"] != "workbench" {
        return Ok(());
    }
    let p = parse(a["parameters"].clone())?;
    if p.native() && app.totp.is_none() {
        return Err(Problem(403, "mfa_unavailable"));
    }
    if p.has("terminal")
        && !p
            .connector(app, org, remote::device_id(&a["targets"][0])?)?
            .permits(a["applicant"].as_str().ok_or_else(bad)?)
    {
        return Err(Problem(403, "forbidden"));
    }
    Ok(())
}

pub(super) async fn prepare(
    tx: &mut Tx,
    app: &App,
    u: &User,
    t: &approvals::Target,
    body: Value,
    end: DateTime<Utc>,
) -> Api<Value> {
    let mut p = parse(body)?;
    p.validate(end)?;
    if let Some(level) = &p.inspection_level {
        if app.totp.is_none() || u.session.is_none() {
            return Err(Problem(403, "mfa_unavailable"));
        }
        match level.as_str() {
            "routine" => check(p.actions == ["inspection"] && p.minutes <= 15)?,
            "extended" => {
                check(
                    p.actions == ["inspection", "overview", "metrics", "services"]
                        && p.minutes == 5,
                )?;
                p.dual_review = true;
            }
            _ => return Err(bad()),
        }
        p.factor_at = Some(
            mfa::candidate(
                tx,
                u,
                &t.device_id,
                t.deployment_id.as_deref().ok_or_else(bad)?,
                end,
            )
            .await?,
        );
    }
    if let Some(host) = p.host.take() {
        let grant = teleport::prepare(tx, app, u, t, host, p.minutes).await?;
        p.dual_review |= grant["level"] == "elevated";
        p.host = Some(grant);
    }
    if p.has("terminal") {
        let gateway = app
            .providers
            .resolve(p.provider.as_deref(), &u.org, &t.device_id)?;
        if !gateway.permits(&u.user) {
            return Err(Problem(403, "forbidden"));
        }
        if let Some(policy) = gateway.host() {
            policy.bind(&mut p, t.deployment_id.as_deref())?;
        }
        p.gateway = Some(gateway.gateway().binding());
    }
    if let Some(input) = p.document.take() {
        let f: Upload = serde_json::from_value(input).map_err(|_| bad())?;
        check(
            allowed_name(&f.name)
                && !f.text.trim().is_empty()
                && f.text.len() <= 16384
                && !f
                    .text
                    .chars()
                    .any(|x| x.is_control() && !matches!(x, '\t' | '\r' | '\n')),
        )?;
        let doc = id();
        let sha = auth::digest(&f.text);
        // The caller holds the organization and device locks. Rollback removes
        // the document if any remaining approval validation fails.
        let revision:i64=sqlx::query_scalar("INSERT INTO ops.work_documents(org_id,document_id,device_id,deployment_id,revision,filename,body,sha256)
         SELECT $1::text,$2::text,$3::text,$4::text,coalesce(max(revision),0)+1,$5,$6,$7 FROM ops.work_documents WHERE org_id=$1 AND device_id=$3
         RETURNING revision::bigint")
         .bind(&u.org).bind(&doc).bind(&t.device_id).bind(t.deployment_id.as_deref().ok_or_else(bad)?)
         .bind(&f.name).bind(&f.text).bind(&sha).fetch_one(&mut **tx).await?;
        p.document = Some(
            json!({"id":doc,"revision":revision,"name":f.name,"bytes":f.text.len(),"sha256":sha}),
        );
    }
    let mut data = json!(p);
    data["purpose"] = json!("workbench");
    Ok(data)
}

async fn log(tx: &mut Tx, u: &User, key: &str, dev: &str, kind: &str, result: Value) -> Api<()> {
    audit(
        tx,
        u,
        Some(dev),
        "work_event",
        json!({"approval_id":key,"kind":kind,"result":result}),
    )
    .await
}
fn login(u: &User) -> Api<&str> {
    u.session.as_deref().ok_or(Problem(403, "login_required"))
}
fn unavailable() -> Problem {
    Problem(409, "approval_unavailable")
}

pub(super) async fn check_first(tx: &mut Tx, org: &str, a: &Value) -> Api<()> {
    if a["parameters"]["dual_review"] == true {
        let first = a["first_review"]["reviewer"]
            .as_str()
            .ok_or_else(unavailable)?;
        if a["applicant"] == first
            || a["reviewer"] == first
            || !sqlx::query_scalar::<_, bool>("SELECT ops.allowed($1,$2,'approver',NULL,NULL)")
                .bind(org)
                .bind(first)
                .fetch_one(&mut **tx)
                .await?
        {
            return Err(unavailable());
        }
    }
    Ok(())
}
pub(super) async fn lease(tx: &mut Tx, u: &User, a: &Value) -> Api<()> {
    check_first(tx, &u.org, a).await?;
    let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.work_rooms r JOIN ops.approvals a USING(org_id,approval_id)
     WHERE r.org_id=$1 AND r.approval_id=$2 AND r.login_digest=$3 AND a.applicant=$4 AND a.state='approved'
     AND r.seen_at>clock_timestamp()-interval '45s' AND least(r.deadline,a.redeem_by)>clock_timestamp()
     AND ops.allowed(r.org_id,a.reviewer,'approver',NULL,NULL))")
     .bind(&u.org).bind(a["approval_id"].as_str()).bind(login(u)?).bind(&u.user).fetch_one(&mut **tx).await?;
    if ok {
        Ok(())
    } else {
        Err(Problem(409, "lease_expired"))
    }
}
pub(super) async fn rooms(
    State(app): State<App>,
    Extension(u): Extension<User>,
) -> Api<Json<Value>> {
    let rows:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',r.approval_id,'opened',r.opened_at,'seen',r.seen_at,'deadline',r.deadline,
        'mine',r.login_digest IS NOT DISTINCT FROM $3::text,
        'online',coalesce(r.seen_at>now()-interval '45s' AND s.digest IS NOT NULL AND a.state='approved'
        AND least(r.deadline,a.redeem_by)>now() AND ops.allowed(a.org_id,a.reviewer,'approver',NULL,NULL)
        AND (a.scope->'parameters'->>'dual_review' IS DISTINCT FROM 'true' OR EXISTS(
          SELECT 1 FROM ops.audit_log e WHERE e.org_id=a.org_id AND e.device_id=d.device_id AND e.action='work_event'
          AND e.details->>'approval_id'=a.approval_id AND e.details->>'kind'='first_review'
          AND ops.allowed(a.org_id,e.actor_id,'approver',NULL,NULL)))
        AND ops.allowed(a.org_id,a.applicant,CASE WHEN a.scope->'parameters' ? 'inspection_level' THEN 'read' ELSE 'operator' END,d.group_id,d.device_id),false))
      FROM ops.work_rooms r JOIN ops.approvals a USING(org_id,approval_id)
      JOIN ops.approval_items i USING(org_id,approval_id) JOIN ops.devices d USING(org_id,device_id)
      LEFT JOIN ops.web_sessions s ON s.digest=r.login_digest AND s.idle_until>now() AND s.expires_at>now()
      WHERE r.org_id=$1 AND r.deadline>now() AND a.state='approved' AND
      ((a.applicant=$2 AND ops.allowed(d.org_id,$2,CASE WHEN a.scope->'parameters' ? 'inspection_level' THEN 'read' ELSE 'operator' END,d.group_id,d.device_id))
       OR ops.allowed(d.org_id,$2,'auditor',d.group_id,d.device_id) OR ops.allowed(d.org_id,$2,'approver',NULL,NULL))
       ORDER BY r.opened_at DESC LIMIT 500")
      .bind(&u.org).bind(&u.user).bind(&u.session).fetch_all(&app.db).await?;
    let providers = app.providers.catalog(&app, &u).await?;
    let pending = host::pending(&app, &u).await?;
    let default = providers.iter().find(|p| p["id"] == "default");
    Ok(Json(
        json!({"items":rows,"host_pending":pending,"protected_service_prefixes":ops_protocol::repair::PROTECTED_SERVICE_PREFIXES,"host_profiles":teleport::profiles(&app,&u).await?,"providers":providers,"gateway_device":default.map(|p|&p["device_id"]),"isolated":default.is_some_and(|p|p["isolated"]==true),"now":Utc::now()}),
    ))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Work {
    Join {
        #[serde(skip_serializing)]
        code: Option<String>,
    },
    Pulse {},
    Leave {},
    Begin {},
    Inspect {},
    Accept {},
    Preview {},
    Document {
        digest: String,
    },
    Terminal {
        digest: String,
    },
    Recording {},
    Playback {},
    TeleportReplay {
        sid: String,
    },
}
async fn join(tx: &mut Tx, u: &User, key: &str, p: &Plan) -> Api<Value> {
    // A fresh lease must never reactivate a previous handoff, even in the
    // same browser. Keep claimed tickets for receipts and recording history.
    sqlx::query(
        "UPDATE ops.work_tickets t SET login_digest=''
         FROM ops.work_rooms r WHERE t.org_id=r.org_id AND t.approval_id=r.approval_id
         AND r.org_id=$1 AND r.approval_id=$2 AND t.closed_at IS NULL
         AND (r.login_digest<>$3 OR r.seen_at IS NULL OR r.seen_at<=clock_timestamp()-interval '45s')",
    )
    .bind(&u.org)
    .bind(key)
    .bind(login(u)?)
    .execute(&mut **tx)
    .await?;
    let (opened,deadline):(DateTime<Utc>,DateTime<Utc>)=sqlx::query_as("INSERT INTO ops.work_rooms(org_id,approval_id,login_digest,seen_at,deadline)
       SELECT org_id,approval_id,$3,clock_timestamp(),least(redeem_by,clock_timestamp()+$4::int*interval '1 minute')
       FROM ops.approvals WHERE org_id=$1 AND approval_id=$2 AND redeem_by>clock_timestamp()
       ON CONFLICT(org_id,approval_id) DO UPDATE SET login_digest=$3,seen_at=clock_timestamp()
       WHERE work_rooms.deadline>clock_timestamp() AND (work_rooms.login_digest=$3 OR work_rooms.seen_at IS NULL OR
       work_rooms.seen_at<=clock_timestamp()-interval '45s' OR NOT EXISTS(SELECT FROM ops.web_sessions s WHERE s.digest=work_rooms.login_digest AND s.idle_until>now() AND s.expires_at>now()))
       RETURNING opened_at,deadline")
       .bind(&u.org).bind(key).bind(login(u)?).bind(p.minutes).fetch_optional(&mut **tx).await?.ok_or(Problem(409,"room_busy"))?;
    Ok(json!({"opened":opened,"deadline":deadline}))
}
async fn require_open(tx: &mut Tx, org: &str, dev: &str, key: &str, p: &Plan) -> Api<()> {
    if p.has("maintenance") {
        let open: bool = sqlx::query_scalar(
            "SELECT count(*) FILTER (WHERE details->>'kind'='begin')=1
           AND count(*) FILTER (WHERE details->>'kind'='accept')=0
           FROM ops.audit_log WHERE org_id=$1 AND device_id=$2
           AND action='work_event' AND details->>'approval_id'=$3",
        )
        .bind(org)
        .bind(dev)
        .bind(key)
        .fetch_one(&mut **tx)
        .await?;
        if !open {
            return Err(Problem(409, "invalid_state"));
        }
    }
    Ok(())
}

// Join only sanitized reports from the same locked snapshot. Old Agents supply health alone.
async fn inspect(tx: &mut Tx, org: &str, dev: &str, d: &Value) -> Api<Value> {
    let reports: Value = sqlx::query_scalar(
        "SELECT coalesce(snapshot->'probe_reports','{}'::jsonb)
      FROM ops.device_latest WHERE org_id=$1 AND device_id=$2 AND version=$3",
    )
    .bind(org)
    .bind(dev)
    .bind(d["snapshot_version"].as_i64())
    .fetch_one(&mut **tx)
    .await?;
    let mut services = d["services"].as_array().cloned().unwrap_or_default();
    let mut failures = 0;
    let mut unknown = 0;
    for service in &mut services {
        let name = service["target"].as_str().ok_or_else(bad)?;
        let health: ops_protocol::Health =
            serde_json::from_value(service["health"].clone()).map_err(|_| bad())?;
        let detail = serde_json::from_value::<ops_protocol::ProbeReport>(reports[name].clone())
            .ok()
            .filter(|r| r.consistent(health));
        match health {
            ops_protocol::Health::Unhealthy => failures += 1,
            ops_protocol::Health::Unknown => unknown += 1,
            _ => {}
        }
        service["report"] = json!(detail);
    }
    Ok(
        json!({"provider":"agent","agent":d["agent_version"],"heartbeat":d["heartbeat_at"],
        "snapshot":d["snapshot_version"],"outbox":d["outbox"],"services":services,
        "failures":failures,"unknown":unknown}),
    )
}

enum FollowStep {
    Begin,
    Inspect,
    Accept,
}

// Scope is derived from the approved deployment, probe and server-side begin
// event. Neither alert identifiers nor incident status come from the browser.
async fn follow_service(
    tx: &mut Tx,
    org: &str,
    key: &str,
    dev: &str,
    probe: &str,
    action: FollowStep,
) -> Api<Vec<String>> {
    type ServiceHistory = (
        Vec<String>,
        bool,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let (alerts, busy, recovered, inspected_ok): ServiceHistory =
        sqlx::query_as(
            "WITH history AS (
              SELECT at, details->>'kind' AS kind, details->'result' AS result
              FROM ops.audit_log WHERE org_id=$1 AND device_id=$2 AND action='work_event'
              AND details->>'approval_id'=$3
            ), inspected AS (
              SELECT at,result FROM history WHERE kind='inspect' ORDER BY at DESC LIMIT 1
            )
            SELECT coalesce(array_agg(a.alert_id::text ORDER BY a.fired_at),ARRAY[]::text[]),
              coalesce(bool_or(a.recovered_at IS NULL OR i.state <> 'closed'),false),
              max(a.recovered_at),
              (SELECT at FROM inspected WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(result->'services') s
                  WHERE s->>'target'=$4 AND s->>'health'='healthy'))
            FROM ops.alert_instances a LEFT JOIN ops.incidents i USING(org_id,alert_id)
            WHERE a.org_id=$1 AND a.device_id=$2 AND a.rule_id='service_down' AND a.dimension=$4
              AND (a.fired_at >= (SELECT max(at) FROM history WHERE kind='begin')
                OR a.recovered_at IS NULL OR i.state <> 'closed')",
        )
        .bind(org).bind(dev).bind(key).bind(probe)
        .fetch_one(&mut **tx).await?;
    if !matches!(action, FollowStep::Inspect) && busy {
        return Err(Problem(409, "service_case_open"));
    }
    if matches!(action, FollowStep::Accept)
        && inspected_ok.is_none_or(|at| recovered.is_some_and(|end| at <= end))
    {
        return Err(Problem(409, "service_reinspect"));
    }
    Ok(alerts)
}

async fn maintain(
    tx: &mut Tx,
    u: &User,
    key: &str,
    p: &Plan,
    d: &Value,
    accept: bool,
) -> Api<Value> {
    p.require("maintenance")?;
    p.check_target(d)?;
    let probe = p.probe.as_deref().ok_or_else(bad)?;
    let dev = remote::device_id(d)?;
    let service = repair::service(d, probe).ok_or_else(bad)?;
    let (start, done, inspected): (Option<DateTime<Utc>>, bool,Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT max(at) FILTER (WHERE details->>'kind'='begin'),
         coalesce(bool_or(details->>'kind'='accept'),false),max(at) FILTER (WHERE details->>'kind'='inspect') FROM ops.audit_log
         WHERE org_id=$1 AND device_id=$2 AND action='work_event' AND details->>'approval_id'=$3",
    )
    .bind(&u.org)
    .bind(dev)
    .bind(key)
    .fetch_one(&mut **tx)
    .await?;
    if done || accept != start.is_some() {
        return Err(Problem(409, "invalid_state"));
    }
    if let Some(at) = start {
        let at = if p.has("inspection") {
            inspected
                .filter(|t| *t > at)
                .ok_or(Problem(409, "inspection_pending"))?
        } else {
            at
        };
        for v in [&service["checked_at"], &d["heartbeat_at"]] {
            if serde_json::from_value::<DateTime<Utc>>(v.clone()).map_err(|_| bad())? <= at {
                return Err(Problem(409, "recovery_pending"));
            }
        }
        let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.alert_instances WHERE org_id=$1 AND device_id=$2
            AND rule_id='service_down' AND dimension=$3 AND recovered_at IS NULL)
            OR EXISTS(SELECT FROM ops.work_tickets t WHERE t.org_id=$1 AND t.approval_id=$4 AND kind='document' AND closed_at IS NULL)
            OR ($5 AND NOT EXISTS(SELECT FROM ops.work_tickets t WHERE t.org_id=$1 AND t.approval_id=$4 AND kind='document' AND closed_at IS NOT NULL))")
            .bind(&u.org).bind(dev).bind(probe).bind(key).bind(p.has("document")).fetch_one(&mut **tx).await?;
        if waiting {
            return Err(Problem(409, "recovery_pending"));
        }
    }
    let mut evidence = json!({"probe":service,"heartbeat":d["heartbeat_at"],"version":d["version"],"snapshot":d["snapshot_version"]});
    if p.follow_service {
        let action = if accept {
            FollowStep::Accept
        } else {
            FollowStep::Begin
        };
        evidence["tracked_alerts"] =
            json!(follow_service(tx, &u.org, key, dev, probe, action).await?);
    }
    Ok(evidence)
}
async fn issue(tx: &mut Tx, u: &User, key: &str, kind: &str, digest: &str) -> Api<Value> {
    check(
        digest.len() == 64
            && digest
                .bytes()
                .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase()),
    )?;
    let until:DateTime<Utc>=sqlx::query_scalar("INSERT INTO ops.work_tickets(org_id,approval_id,kind,login_digest,digest,expires_at)
        SELECT org_id,approval_id,$3,login_digest,$4,least(deadline,clock_timestamp()+interval '120s') FROM ops.work_rooms WHERE org_id=$1 AND approval_id=$2
        ON CONFLICT(org_id,approval_id,kind) DO UPDATE SET login_digest=excluded.login_digest,digest=$4,expires_at=excluded.expires_at
        WHERE work_tickets.claimed_at IS NULL RETURNING expires_at")
        .bind(&u.org).bind(key).bind(kind).bind(digest).fetch_optional(&mut **tx).await?.ok_or(Problem(409,"ticket_used"))?;
    Ok(json!({"until":until}))
}
async fn text(tx: &mut Tx, org: &str, t: &Value, p: &Plan) -> Api<String> {
    let meta = p.document.as_ref().ok_or_else(bad)?;
    let value:String=sqlx::query_scalar("SELECT body FROM ops.work_documents WHERE org_id=$1 AND device_id=$2 AND deployment_id=$3 AND document_id=$4")
        .bind(org).bind(remote::device_id(t)?).bind(t["deployment_id"].as_str()).bind(meta["id"].as_str())
        .fetch_one(&mut **tx).await?;
    if meta["sha256"] != auth::digest(&value) {
        return Err(Problem(409, "document_changed"));
    }
    Ok(value)
}

pub(super) async fn work(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(op): Json<Work>,
) -> Api<Json<Value>> {
    if matches!(&op, Work::Join { code: Some(_) }) {
        mfa::limit(&app, &u).await?
    }
    let mut tx = begin(&app, &u).await?;
    let a = remote::access(&mut tx, &u, &key).await?;
    let t = &a["targets"][0];
    let dev = remote::device_id(t)?;
    let plan = parse(a["parameters"].clone())?;
    let kind = json!(&op)["action"].as_str().ok_or_else(bad)?.to_owned();
    let mut result = json!({});
    let mut evidence = json!({});
    let observe = matches!(
        op,
        Work::Preview {} | Work::Recording {} | Work::Playback {} | Work::TeleportReplay { .. }
    );
    if !observe && a["applicant"] != u.user {
        return Err(Problem(403, "forbidden"));
    }
    if !matches!(op, Work::Pulse {})
        && reserve(
            &mut tx,
            &u,
            &h,
            &format!("/remote-sessions/{key}/work"),
            &op,
            &key,
        )
        .await?
        .is_some()
    {
        return Err(Problem(409, "already_processed"));
    }
    match op {
        Work::Playback {} => {
            check(plan.native())?;
            evidence = json!({"source":"operation_events"});
        }
        Work::Preview {} => {
            plan.require("document")?;
            result["text"] = json!(text(&mut tx, &u.org, t, &plan).await?);
            evidence = json!(plan.document);
        }
        Work::TeleportReplay { ref sid } => {
            plan.require("teleport")?;
            result = teleport::replay(&mut tx, &app, &u, &a, sid).await?;
            evidence = json!({"sid":sid});
        }
        Work::Recording {} => {
            plan.require("terminal")?;
            let provider = plan.connector(&app, &u.org, dev)?;
            if plan.host_access.is_some() {
                let archive: Option<Value> = sqlx::query_scalar(
                    "SELECT details#>'{result,attestation}' FROM ops.audit_log e
                     JOIN ops.work_tickets t ON t.org_id=e.org_id AND t.approval_id=e.details->>'approval_id'
                     WHERE e.org_id=$1 AND e.device_id=$2 AND t.approval_id=$3 AND t.kind='terminal'
                     AND t.closed_at IS NOT NULL AND e.action='work_event' AND e.details->>'kind'='recorded'
                     AND e.details#>>'{result,recording_id}'=t.recording_id
                     AND e.details#>>'{result,attestation,complete}'='true'"
                ).bind(&u.org).bind(dev).bind(&key).fetch_optional(&mut *tx).await?;
                result["archive"] = archive.ok_or(Problem(409, "gateway_recording_unverified"))?;
            }
            let rec:String=sqlx::query_scalar("SELECT recording_id::text FROM ops.work_tickets WHERE org_id=$1 AND approval_id=$2 AND kind='terminal' AND closed_at IS NOT NULL AND recording_id IS NOT NULL")
            .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
            #[cfg(unix)]
            if let Some(sandbox) = &provider.gateway().sandbox {
                let sha: String = sqlx::query_scalar("SELECT details->'result'->>'sha256' FROM ops.audit_log
                     WHERE org_id=$1 AND device_id=$2 AND action='work_event' AND details->>'kind'='recorded'
                     AND details->>'approval_id'=$3 AND details->'result'->>'recording_id'=$4")
                     .bind(&u.org).bind(dev).bind(&key).bind(&rec).fetch_one(&mut *tx).await?;
                log(&mut tx, &u, &key, dev, &kind, json!({"recording_id":rec})).await?;
                tx.commit().await?;
                return sandbox.playback(&rec, &sha).await;
            }
            result["url"] = json!(provider.replay(&rec));
            evidence = json!({"recording_id":rec});
        }
        Work::Leave {} => {
            let n=sqlx::query("UPDATE ops.work_rooms SET seen_at=NULL WHERE org_id=$1 AND approval_id=$2 AND login_digest=$3 AND seen_at IS NOT NULL")
                .bind(&u.org).bind(&key).bind(login(&u)?).execute(&mut *tx).await?;
            if n.rows_affected() != 1 {
                return Err(Problem(409, "lease_expired"));
            }
        }
        _ => {
            if a["state"] != "approved" || plan.starts_at > Utc::now() {
                return Err(unavailable());
            }
            teleport::verify(&app, &u.org, &a)?;
            verify(&app, &u.org, &a)?;
            let d = remote::live(&mut tx, &u, t, Some(&plan)).await?;
            if let Work::Join { code } = &op {
                if plan.native() {
                    let verified = match code.as_deref() {
                        Some(code) => {
                            mfa::consume(&mut tx, &app, &u.org, &u.user, code, None).await
                        }
                        None => Err(Problem(403, "mfa_required")),
                    };
                    if let Err(e) = verified {
                        if e.0 == 403 {
                            sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
                                VALUES($1,gen_random_uuid()::text,$2,$3,'work_event','denied',$4,$5)")
                                .bind(&u.org).bind(&u.user).bind(dev).bind(&u.trace)
                                .bind(json!({"approval_id":key,"kind":"mfa_denied"})).execute(&mut *tx).await?;
                            tx.commit().await?;
                        }
                        return Err(e);
                    }
                } else {
                    check(code.is_none())?
                }
                evidence = join(&mut tx, &u, &key, &plan).await?;
                if plan.native() {
                    evidence["mfa"] = json!("totp");
                }
                result = evidence.clone();
            }
            lease(&mut tx, &u, &a).await?;
            match &op {
                Work::Pulse {} => {
                    let deadline:DateTime<Utc>=sqlx::query_scalar("UPDATE ops.work_rooms SET seen_at=clock_timestamp() WHERE org_id=$1 AND approval_id=$2 RETURNING deadline")
                    .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
                    result = json!({"deadline":deadline});
                }
                Work::Inspect {} => {
                    plan.require("inspection")?;
                    require_open(&mut tx, &u.org, dev, &key, &plan).await?;
                    result = inspect(&mut tx, &u.org, dev, &d).await?;
                    if plan.follow_service {
                        let probe = plan.probe.as_deref().ok_or_else(bad)?;
                        result["tracked_alerts"] = json!(
                            follow_service(&mut tx, &u.org, &key, dev, probe, FollowStep::Inspect)
                                .await?
                        );
                    }
                    evidence = result.clone();
                }
                Work::Begin {} | Work::Accept {} => {
                    evidence =
                        maintain(&mut tx, &u, &key, &plan, &d, matches!(op, Work::Accept {}))
                            .await?;
                }
                Work::Document { digest } | Work::Terminal { digest } => {
                    plan.require(&kind)?;
                    require_open(&mut tx, u.org.as_str(), dev, &key, &plan).await?;
                    if kind == "terminal" {
                        result = plan.connector(&app, &u.org, dev)?.launch();
                    }
                    evidence = issue(&mut tx, &u, &key, &kind, digest).await?;
                    result["until"] = evidence["until"].clone();
                    if kind == "document" {
                        evidence["document"] = json!(plan.document)
                    }
                }
                _ => {}
            }
        }
    }
    if !matches!(op, Work::Pulse {}) {
        if plan.has("terminal")
            && matches!(
                &op,
                Work::Join { .. } | Work::Recording {} | Work::Terminal { .. }
            )
        {
            evidence["provider"] = json!(plan.provider.as_deref().unwrap_or("default"));
        }
        log(&mut tx, &u, &key, dev, &kind, evidence).await?;
    }
    tx.commit().await?;
    Ok(Json(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    action: String,
    approval_id: String,
    device_id: String,
    deployment_id: String,
    token: String,
    sha256: Option<String>,
    actor: Option<String>,
    recording_id: Option<String>,
    proof: Option<String>,
}

// No cookie authentication on this endpoint. A ticket binds the claim to one
// plan and browser lease. The gateway must additionally authenticate itself.
pub(super) async fn exchange(
    State(app): State<App>,
    Extension(trace): Extension<Trace>,
    h: HeaderMap,
    Json(b): Json<Exchange>,
) -> Api<Json<Value>> {
    if h.contains_key("cookie") || h.contains_key("origin") {
        return Err(Problem(403, "invalid_ticket"));
    }
    exchange_inner(&app, trace, &h, b, false).await
}
async fn exchange_inner(
    app: &App,
    trace: Trace,
    h: &HeaderMap,
    b: Exchange,
    internal: bool,
) -> Api<Json<Value>> {
    let denied = || Problem(403, "invalid_ticket");
    check(
        b.token.len() == 64
            && b.token.bytes().all(|x| x.is_ascii_hexdigit())
            && valid_id(&b.approval_id),
    )?;
    let kind = match b.action.as_str() {
        "collect" | "receipt" => "document",
        "redeem" | "authorize" | "disconnected" | "recorded" => "terminal",
        _ => return Err(bad()),
    };
    let digest = auth::digest(&b.token);
    let key = &b.approval_id;
    let mut tx = app.db.begin().await?;
    let org: String = sqlx::query_scalar(
        "SELECT org_id::text FROM ops.work_tickets WHERE digest=$1 AND approval_id=$2 AND kind=$3",
    )
    .bind(&digest)
    .bind(key)
    .bind(kind)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(denied)?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(&org)
        .fetch_one(&mut *tx)
        .await?;
    let (actor,session,claimed,closed,usable,record):(String,String,bool,bool,bool,Option<String>)=sqlx::query_as(
        "SELECT a.applicant::text,r.login_digest,t.claimed_at IS NOT NULL,t.closed_at IS NOT NULL,t.expires_at>clock_timestamp(),t.recording_id::text
         FROM ops.work_tickets t JOIN ops.work_rooms r USING(org_id,approval_id) JOIN ops.approvals a USING(org_id,approval_id)
         WHERE t.org_id=$1 AND t.approval_id=$2 AND t.kind=$3 AND t.digest=$4 FOR UPDATE OF t")
         .bind(&org).bind(key).bind(kind).bind(&digest).fetch_optional(&mut *tx).await?.ok_or_else(denied)?;
    let u = User {
        org: org.clone(),
        user: actor.clone(),
        trace: trace.0,
        roles: vec![],
        grants: json!([]),
        session: Some(session),
        policy: 0,
    };
    let a:Value=sqlx::query_scalar("SELECT scope FROM ops.approvals WHERE org_id=$1 AND approval_id=$2 AND action='remote_session'")
        .bind(&org).bind(key).fetch_one(&mut *tx).await?;
    let t = &a["targets"][0];
    let p = parse(a["parameters"].clone())?;
    p.require(kind)?;
    let receipt = matches!(b.action.as_str(), "recorded" | "disconnected");
    let strict = p.host_access.is_some();
    if (closed && !(strict && receipt))
        || (receipt && !claimed)
        || (b.action == "disconnected" && !strict)
        || b.proof.is_some() != (strict && b.action != "authorize")
        || (strict && b.sha256.is_some())
    {
        return Err(denied());
    }
    if t["device_id"] != b.device_id || t["deployment_id"] != b.deployment_id {
        return Err(denied());
    }
    let mut evidence = json!({"device_id":b.device_id,"deployment_id":b.deployment_id});
    if kind == "terminal" {
        let provider = p.connector(app, &org, &b.device_id)?;
        if !receipt && !provider.permits(&actor) {
            return Err(denied());
        }
        evidence["provider"] = json!(p.provider.as_deref().unwrap_or("default"));
        let g = provider.gateway();
        let rec = b
            .recording_id
            .as_deref()
            .filter(|s| valid_id(s))
            .ok_or_else(denied)?;
        if g.isolated() != internal
            || !matches_secret(header(h, "x-ops-gateway").unwrap_or(""), &g.token)
            || b.actor.as_deref() != Some(&actor)
            || p.gateway.as_ref() != Some(&g.binding())
            || (claimed && record.as_deref() != Some(rec))
        {
            return Err(denied());
        }
        evidence["recording_id"] = json!(rec);
        if let Some(policy) = provider.host().filter(|_| b.action != "authorize") {
            if host::attest(&mut tx, &u, &b, &p, policy, &mut evidence).await? {
                return Ok(Json(json!({"accepted":true,"duplicate":true})));
            }
            if closed {
                return Err(denied());
            }
        }
        if internal && b.action == "recorded" {
            evidence["sha256"] = json!(b.sha256.as_deref().ok_or_else(denied)?);
        }
    } else {
        let doc = p.document.as_ref().ok_or_else(denied)?;
        if b.recording_id.is_some()
            || b.actor.is_some()
            || doc["sha256"] != b.sha256.as_deref().ok_or_else(denied)?
        {
            return Err(denied());
        }
        evidence["document"] = doc.clone();
    }
    let first = matches!(b.action.as_str(), "collect" | "redeem");
    // A recording may be finalized after early revocation. This never grants access.
    if !receipt {
        let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.web_sessions s JOIN ops.work_tickets t ON t.org_id=s.org_id
            WHERE s.org_id=$1 AND s.digest=$2 AND s.user_id=$3 AND s.expires_at>now() AND s.idle_until>now()
              AND t.digest=$4 AND t.login_digest=s.digest)")
            .bind(&org).bind(login(&u)?).bind(&actor).bind(&digest).fetch_one(&mut *tx).await?;
        if !active {
            return Err(denied());
        }
        let approval = approvals::get(&mut tx, &u, key).await?;
        lease(&mut tx, &u, &approval).await?;
        remote::live(&mut tx, &u, t, None).await?;
    }
    if first == claimed || (!usable && (first || kind == "document")) {
        return Err(denied());
    }
    let mut reply = json!({"accepted":true});
    if first {
        if kind == "document" {
            reply["text"] = json!(text(&mut tx, &org, t, &p).await?);
        }
        sqlx::query("UPDATE ops.work_tickets SET claimed_at=clock_timestamp(),recording_id=$2 WHERE digest=$1")
         .bind(&digest).bind(b.recording_id.as_deref()).execute(&mut *tx).await?;
    } else if b.action != "authorize" && b.action != "disconnected" {
        sqlx::query("UPDATE ops.work_tickets SET closed_at=clock_timestamp() WHERE digest=$1")
            .bind(&digest)
            .execute(&mut *tx)
            .await?;
    }
    if kind == "terminal" && !receipt {
        reply["valid_until"]=sqlx::query_scalar("SELECT to_jsonb(least(r.deadline,r.seen_at+interval '45 seconds',
          s.idle_until,s.expires_at,clock_timestamp()+$3::int*interval '1 second'))
          FROM ops.work_rooms r JOIN ops.web_sessions s ON s.org_id=r.org_id AND s.digest=r.login_digest
          WHERE r.org_id=$1 AND r.approval_id=$2")
          .bind(&org).bind(key).bind(if strict { 5 } else { 10 }).fetch_one(&mut *tx).await?;
    }
    if b.action != "authorize" {
        let mut source = u.clone();
        source.user = if kind == "terminal" {
            "terminal_gateway"
        } else {
            "document_receiver"
        }
        .to_owned();
        log(&mut tx, &source, key, &b.device_id, &b.action, evidence).await?;
    }
    tx.commit().await?;
    Ok(Json(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_followup_is_limited_to_inspection_and_maintenance() {
        let now = Utc::now();
        for (actions, ok) in [
            (json!(["inspection", "maintenance"]), true),
            (json!(["maintenance"]), false),
            (json!(["inspection", "maintenance", "terminal"]), false),
        ] {
            let p = parse(json!({"purpose":"workbench","actions":actions,
                "starts_at":now,"minutes":15,"follow_service":true,
                "probe":"orders","recovery":"notify owner"}))
            .unwrap_or_else(|_| panic!("valid plan shape"));
            assert_eq!(p.validate(now + chrono::Duration::hours(1)).is_ok(), ok);
        }
    }
    #[test]
    fn reject_paths_or_other_file_types() {
        for s in [
            "../x.txt", "/a.txt", "run.exe", "a.txt.sh", "a\\b.txt", ".txt", "a\n.txt",
        ] {
            assert!(!allowed_name(s));
        }
        assert!(allowed_name("巡检-1.txt"));
    }
}
