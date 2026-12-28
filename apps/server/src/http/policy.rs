use super::manage::{begin, check, require, response, same, Tx};
use super::register::{audit, reserve};
use super::*;
use axum::extract::Query;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    rule_id: String,
    metric: String,
    severity: String,
    trigger_min_pct: f64,
    trigger_windows: i32,
    recover_max_pct: f64,
    recover_windows: i32,
    #[serde(default)]
    expected_version: i64,
    #[serde(default)]
    disabled: bool,
}
impl Rule {
    fn validate(&self) -> Api<()> {
        check(
            valid_id(&self.rule_id)
                && self.rule_id.starts_with("custom_")
                && matches!(self.metric.as_str(), "cpu_pct" | "memory_pct")
                && matches!(self.severity.as_str(), "critical" | "warning" | "info")
                && (1..=2880).contains(&self.trigger_windows)
                && (1..=2880).contains(&self.recover_windows)
                && self.recover_max_pct >= 0.
                && self.trigger_min_pct <= 100.
                && self.trigger_min_pct > self.recover_max_pct
                && self.expected_version >= 0
                && self.expected_version < ops_protocol::MAX_SEQ as i64
                && (!self.disabled || self.expected_version > 0),
        )
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Shift {
    group_id: String,
    user_id: String,
    tier: i16,
    starts_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cancel_shift_id: Option<String>,
}
pub(super) async fn validate(tx: &mut Tx, u: &User, action: &str, params: Value) -> Api<Value> {
    require(tx, u, "monitoring_admin", None, None).await?;
    if action == "rule_change" {
        let r: Rule = serde_json::from_value(params).map_err(|_| Problem(422, "invalid_scope"))?;
        r.validate()?;
        let v:i64=sqlx::query_scalar("SELECT coalesce(max(version),0)::bigint FROM ops.alert_rules WHERE org_id=$1 AND rule_id=$2")
            .bind(&u.org).bind(&r.rule_id).fetch_one(&mut **tx).await?;
        same(v, r.expected_version)?;
        return Ok(json!(r));
    }
    let b: Shift = serde_json::from_value(params).map_err(|_| Problem(422, "invalid_scope"))?;
    check(
        valid_id(&b.group_id)
            && valid_id(&b.user_id)
            && (0..=2).contains(&b.tier)
            && b.ends_at > b.starts_at
            && b.ends_at > Utc::now()
            && b.ends_at - b.starts_at <= Duration::days(31),
    )?;
    if let Some(key) = &b.cancel_shift_id {
        check(valid_id(key))?;
    } else {
        let eligible:bool=sqlx::query_scalar("SELECT ops.allowed($1,$2,'operator',$3,NULL) AND EXISTS(SELECT 1 FROM ops.device_groups WHERE org_id=$1 AND group_id=$3)")
            .bind(&u.org).bind(&b.user_id).bind(&b.group_id).fetch_one(&mut **tx).await?;
        check(eligible)?;
    }
    Ok(json!(b))
}
const RULES:&str="SELECT (definition - 'disabled' - 'expected_version') || jsonb_build_object('rule_id',rule_id,'version',version,
   'status',status) FROM ops.alert_rules WHERE org_id=$1 AND rule_id LIKE 'custom\\_%'";
pub(super) async fn rules(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "rules")?;
    let rows = sqlx::query_scalar(&format!(
        "{RULES} ORDER BY rule_id,version DESC LIMIT $2 OFFSET $3"
    ))
    .bind(&u.org)
    .bind(p.limit + 1)
    .bind(p.offset)
    .fetch_all(&a.db)
    .await?;
    Ok(p.result(rows))
}
pub(super) async fn publish(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Api<Response> {
    let (approval, b) = approvals::approved::<Rule>(body)?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "monitoring_admin", None, None).await?;
    b.validate()?;
    let next = b.expected_version + 1;
    let fresh = reserve(&mut tx, &u, &h, "/alert-rules", (&approval, &b), &b.rule_id)
        .await?
        .is_none();
    if fresh {
        validate(&mut tx, &u, "rule_change", json!(b)).await?;
        approvals::consume(
            &mut tx,
            &u,
            &approval,
            "rule_change",
            None,
            json!(b),
            &b.rule_id,
        )
        .await?;
        sqlx::query("UPDATE ops.alert_rules SET status='disabled' WHERE org_id=$1 AND rule_id=$2 AND status='active'")
            .bind(&u.org).bind(&b.rule_id).execute(&mut *tx).await?;
        let blocked:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ops.alert_instances WHERE org_id=$1 AND rule_id=$2 AND recovered_at IS NULL)
            OR (NOT $3 AND (SELECT count(*) FROM ops.alert_rules WHERE org_id=$1 AND status='active')>=34)")
            .bind(&u.org).bind(&b.rule_id).bind(b.disabled).fetch_one(&mut *tx).await?;
        if blocked {
            return Err(Problem(409, "rule_busy"));
        }
        sqlx::query("INSERT INTO ops.alert_rules(org_id,rule_id,version,status,definition) VALUES($1,$2,$3,$4,$5)")
            .bind(&u.org).bind(&b.rule_id).bind(next).bind(if b.disabled{"disabled"}else{"active"}).bind(json!(b)).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            None,
            "publish_rule",
            json!({"approval_id":approval,"rule_id":b.rule_id,"version":next}),
        )
        .await?;
    }
    let row = sqlx::query_scalar(&format!("{RULES} AND rule_id=$2 AND version=$3"))
        .bind(&u.org)
        .bind(&b.rule_id)
        .bind(next)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(response(fresh, row))
}
const SHIFTS:&str="SELECT jsonb_strip_nulls(jsonb_build_object('shift_id',shift_id,'group_id',group_id,'tier',tier,'user_id',user_id,
    'starts_at',ops.utc_stamp(starts_at),'ends_at',ops.utc_stamp(ends_at),'cancelled_at',ops.utc_stamp(cancelled_at),
    'eligible',ops.allowed(org_id,user_id,'operator',group_id,NULL))) FROM ops.duty_shifts WHERE org_id=$1";
pub(super) async fn shifts(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "shifts")?;
    let rows=sqlx::query_scalar(&format!("{SHIFTS} AND ops.allowed(org_id,$2,'read',group_id,NULL) ORDER BY starts_at DESC,tier,shift_id LIMIT $3 OFFSET $4"))
        .bind(&u.org).bind(&u.user).bind(p.limit+1).bind(p.offset).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
pub(super) async fn schedule(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Api<Response> {
    let (approval, b) = approvals::approved::<Shift>(body)?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "monitoring_admin", None, None).await?;
    let mut key = b.cancel_shift_id.clone().unwrap_or_else(id);
    let old = reserve(&mut tx, &u, &h, "/duty-shifts", (&approval, &b), &key).await?;
    let fresh = old.is_none();
    if let Some(old) = old {
        key = old
    } else {
        validate(&mut tx, &u, "schedule", json!(b)).await?;
        approvals::consume(&mut tx, &u, &approval, "schedule", None, json!(b), &key).await?;
        let sql = if b.cancel_shift_id.is_some() {
            "UPDATE ops.duty_shifts SET cancelled_at=now() WHERE org_id=$1 AND shift_id=$2 AND group_id=$3 AND user_id=$4 AND tier=$5 AND starts_at=$6 AND ends_at=$7 AND cancelled_at IS NULL"
        } else {
            "INSERT INTO ops.duty_shifts(org_id,shift_id,group_id,user_id,tier,starts_at,ends_at)
             SELECT $1,$2,$3,$4,$5,$6,$7 WHERE NOT EXISTS(SELECT 1 FROM ops.duty_shifts
             WHERE org_id=$1 AND group_id=$3 AND (tier=$5 OR user_id=$4) AND starts_at<$7 AND ends_at>$6 AND cancelled_at IS NULL)"
        };
        let saved = sqlx::query(sql)
            .bind(&u.org)
            .bind(&key)
            .bind(&b.group_id)
            .bind(&b.user_id)
            .bind(b.tier)
            .bind(b.starts_at)
            .bind(b.ends_at)
            .execute(&mut *tx)
            .await?;
        if saved.rows_affected() != 1 {
            return Err(Problem(409, "shift_conflict"));
        }
        audit(
            &mut tx,
            &u,
            None,
            if b.cancel_shift_id.is_some() {
                "cancel_shift"
            } else {
                "schedule"
            },
            json!({"approval_id":approval,"shift_id":key}),
        )
        .await?;
    }
    let row = sqlx::query_scalar(&format!("{SHIFTS} AND shift_id=$2"))
        .bind(&u.org)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(response(fresh, row))
}

pub(super) async fn logs(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    if !u.roles.iter().any(|r| r == "auditor") {
        return Err(Problem(403, "forbidden"));
    }
    let p = q.page(&u, "audit")?;
    let (from, to) = q.range(31)?;
    let rows=sqlx::query_scalar("SELECT jsonb_strip_nulls(jsonb_build_object('audit_ref',l.audit_ref,'at',ops.utc_stamp(l.at),
        'actor_id',l.actor_id,'trace_id',l.trace_id,'action',l.action,'outcome',l.outcome,'device_id',l.device_id,
        'summary',left(concat_ws(' · ',l.action,l.details->>'approval_id',l.details->>'rollout_id',l.details->>'rule_id',
        l.details->>'shift_id',l.details->>'config_id',l.details->>'package_version'),512)))
        FROM ops.audit_log l LEFT JOIN ops.devices d USING(org_id,device_id)
        WHERE l.org_id=$1 AND ops.allowed(l.org_id,$2,'auditor',d.group_id,l.device_id)
        AND l.at>=$3 AND l.at<$4 AND ($5::text IS NULL OR l.device_id=$5)
        AND ($6::text IS NULL OR l.actor_id=$6) AND ($7::text IS NULL OR l.action=$7) AND ($8::text IS NULL OR l.trace_id=$8)
        ORDER BY l.at DESC,l.audit_ref LIMIT $9 OFFSET $10")
        .bind(&u.org).bind(&u.user).bind(from).bind(to).bind(q.device_id).bind(q.actor_id).bind(q.action).bind(q.trace_id)
        .bind(p.limit+1).bind(p.offset).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
