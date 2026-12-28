//! Alert ownership, independently approved field work, and evidence-based closure.
use super::{
    manage::{self, begin, check, device, same, version, Tx},
    register::{audit, label, reserve},
    *,
};
use axum::extract::{Path, Query};
use serde::Serialize;
use sqlx::Row;

const SELECT:&str="SELECT jsonb_build_object('id',i.incident_id,'device_id',d.device_id,'owner',i.owner_id,
 'alert_id',i.alert_id,'rule',e.rule_id,'dimension',e.dimension,'severity',e.severity,
 'state',i.state,'version',i.version,'opened',i.opened_at,'updated',i.updated_at,'recovered',e.recovered_at,
 'approval_id',i.approval_id,'review',case when exists(select from ops.approval_items it where it.org_id=i.org_id and it.approval_id=i.approval_id and it.consumed_at is not null) then 'consumed' when a.state in ('pending','approved') and a.redeem_by<=now() then 'expired' else a.state end,
 'execute_by',a.redeem_by,'until',a.authorized_until,'plan',a.scope->'parameters'->>'plan',
 'automatic',a.scope->'parameters'->'automatic',
 'job',(SELECT to_jsonb(j)-'org_id'-'operation_id' FROM ops.remediation_jobs j WHERE j.org_id=i.org_id AND j.approval_id=i.approval_id),
 'events',(select jsonb_agg(jsonb_build_object('actor',actor_id,'at',at,'kind',kind,'note',note,'details',details) order by version)
       from ops.incident_events x where x.org_id=i.org_id and x.incident_id=i.incident_id))
 from ops.incidents i join ops.alert_instances e using(org_id,alert_id) join ops.devices d using(org_id,device_id)
 left join ops.approvals a using(org_id,approval_id)
 where i.org_id=$1 and (ops.allowed(d.org_id,$2,'operator',d.group_id,d.device_id)
 or ops.allowed(d.org_id,$2,'monitoring_admin',d.group_id,d.device_id) or ops.allowed(d.org_id,$2,'approver',null,null) or ops.allowed(d.org_id,$2,'auditor',d.group_id,d.device_id))";
pub(super) async fn list(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "incidents")?;
    let rows = sqlx::query_scalar(&format!(
        "{SELECT} order by (i.state='closed'),i.updated_at desc,i.incident_id limit $3 offset $4"
    ))
    .bind(&u.org)
    .bind(&u.user)
    .bind(p.limit + 1)
    .bind(p.offset)
    .fetch_all(&a.db)
    .await?;
    Ok(p.result(rows))
}
async fn event(
    tx: &mut Tx,
    u: &User,
    key: &str,
    kind: &str,
    note: &str,
    details: Value,
) -> Api<()> {
    sqlx::query("INSERT INTO ops.incident_events(org_id,incident_id,version,actor_id,kind,note,details)
 SELECT org_id,incident_id,version,$3,$4,$5,$6 FROM ops.incidents WHERE org_id=$1 AND incident_id=$2")
 .bind(&u.org).bind(key).bind(&u.user).bind(kind).bind(note).bind(details).execute(&mut **tx).await?;
    Ok(())
}
pub(super) async fn open(tx: &mut Tx, u: &User, dev: &str, alert: &str, note: &str) -> Api<()> {
    let key = id();
    sqlx::query(
        "INSERT INTO ops.incidents(org_id,incident_id,alert_id,owner_id) values($1,$2,$3,$4)",
    )
    .bind(&u.org)
    .bind(&key)
    .bind(alert)
    .bind(&u.user)
    .execute(&mut **tx)
    .await?;
    event(tx, u, &key, "open", note, json!({})).await?;
    audit(
        tx,
        u,
        Some(dev),
        "incident_open",
        json!({"id":key,"alert_id":alert}),
    )
    .await
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    incident_id: String,
    version: i64,
    plan: String,
    automatic: Option<repair::Snapshot>,
}
pub(super) async fn attach(tx: &mut Tx, u: &User, dev: &str, key: &str, v: &Value) -> Api<()> {
    let b: Plan = serde_json::from_value(v.clone()).map_err(|_| Problem(422, "invalid_plan"))?;
    check(valid_id(&b.incident_id) && label(&b.plan, 512))?;
    let result=sqlx::query("UPDATE ops.incidents i SET approval_id=$4,version=version+1,updated_at=now()
 WHERE i.org_id=$1 AND i.incident_id=$2 AND i.owner_id=$3 AND i.version=$5 AND i.state='assigned'
 AND EXISTS(SELECT FROM ops.alert_instances e WHERE e.org_id=i.org_id AND e.alert_id=i.alert_id AND e.device_id=$6)
 AND NOT EXISTS(SELECT FROM ops.approvals a WHERE a.org_id=i.org_id AND a.approval_id=i.approval_id AND a.state IN ('approved','pending') AND a.redeem_by>now()
 AND EXISTS(SELECT FROM ops.approval_items it WHERE it.org_id=a.org_id AND it.approval_id=a.approval_id AND it.consumed_at IS NULL))")
 .bind(&u.org).bind(&b.incident_id).bind(&u.user).bind(key).bind(b.version).bind(dev).execute(&mut **tx).await?;
    if result.rows_affected() != 1 {
        return Err(Problem(409, "incident_changed"));
    }
    event(
        tx,
        u,
        &b.incident_id,
        "request",
        &b.plan,
        json!({"approval_id":key}),
    )
    .await
}
pub(super) async fn reviewed(
    tx: &mut Tx,
    u: &User,
    approval: &str,
    kind: &str,
    note: &str,
) -> Api<()> {
    let id:Option<String>=sqlx::query_scalar("UPDATE ops.incidents SET version=version+1,updated_at=now() WHERE org_id=$1 AND approval_id=$2 AND state='assigned' RETURNING incident_id::text")
 .bind(&u.org).bind(approval).fetch_optional(&mut **tx).await?;
    if let Some(key) = id {
        event(tx, u, &key, kind, note, json!({"approval_id":approval})).await?;
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Update {
    action: String,
    note: String,
    recipient: Option<String>,
    approval_id: Option<String>,
}

pub(super) async fn change(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(b): Json<Update>,
) -> Api<Json<Value>> {
    check(valid_id(&key) && label(&b.note, 512))?;
    let mut tx = begin(&a, &u).await?;
    let dev:String=sqlx::query_scalar("SELECT e.device_id::text FROM ops.incidents i JOIN ops.alert_instances e USING(org_id,alert_id) WHERE i.org_id=$1 AND i.incident_id=$2")
  .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
    let transfer = b.action == "transfer";
    let supervise=transfer && sqlx::query_scalar::<_,bool>("SELECT ops.allowed(org_id,$2,'monitoring_admin',group_id,device_id) FROM ops.devices WHERE device_id=$1 AND org_id=$3").bind(&dev).bind(&u.user).bind(&u.org).fetch_one(&mut *tx).await?;
    let (ver, state, group) = device(
        &mut tx,
        &u,
        &dev,
        if supervise {
            "monitoring_admin"
        } else {
            "operator"
        },
    )
    .await?;
    let expected = version(&h, true)?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/incidents/{key}"),
        (&b, expected),
        &key,
    )
    .await?
    .is_none()
    {
        let r=sqlx::query("SELECT i.version::bigint,i.state,i.owner_id::text,i.approval_id::text,e.rule_id::text,e.dimension,e.recovered_at,
 (e.recovered_at IS NOT NULL AND NOT EXISTS(SELECT FROM ops.alert_instances active WHERE active.org_id=e.org_id AND active.device_id=e.device_id AND active.rule_id=e.rule_id AND active.dimension=e.dimension AND active.recovered_at IS NULL)) AS clear,
 (a.state IN ('pending','approved') AND a.redeem_by>now() AND EXISTS(SELECT FROM ops.approval_items p WHERE p.org_id=i.org_id AND p.approval_id=i.approval_id AND p.consumed_at IS NULL)) IS TRUE AS busy,
 (a.authorized_until>now()) IS TRUE AS authorized, greatest(i.finished_at,e.recovered_at) as since
 FROM ops.incidents i JOIN ops.alert_instances e USING(org_id,alert_id) LEFT JOIN ops.approvals a USING(org_id,approval_id)
 WHERE i.org_id=$1 AND i.incident_id=$2 FOR UPDATE OF i,e")
 .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
        same(r.try_get("version")?, expected)?;
        let phase: String = r.try_get("state")?;
        let mut owner: String = r.try_get("owner_id")?;
        let approval: Option<String> = r.try_get("approval_id")?;
        if owner != u.user {
            if !transfer {
                return Err(Problem(403, "not_assignee"));
            }
            manage::require(&mut tx, &u, "monitoring_admin", Some(&group), Some(&dev)).await?;
        }
        let mut details = json!({});
        let busy: bool = r.try_get("busy")?;
        if let Some(id) = approval.as_deref() {
            repair::guard_manual(&mut tx, &u, id, &b.action).await?;
        }
        let next = match (phase.as_str(), b.action.as_str()) {
            ("closed", _) => return Err(Problem(409, "incident_changed")),
            (s, "note") => s,
            ("assigned" | "verifying", "transfer") if !busy => {
                let person = b
                    .recipient
                    .as_deref()
                    .ok_or(Problem(422, "invalid_scope"))?;
                check(
                    person != owner
                        && valid_id(person)
                        && sqlx::query_scalar("SELECT ops.allowed($1,$2,'operator',$3,$4)")
                            .bind(&u.org)
                            .bind(person)
                            .bind(&group)
                            .bind(&dev)
                            .fetch_one(&mut *tx)
                            .await?,
                )?;
                details = json!({"from":owner,"to":person});
                owner = person.into();
                phase.as_str()
            }
            ("assigned", "start") if busy && state == "enabled" => {
                let conflict:bool=sqlx::query_scalar("select exists(select from ops.device_operations where org_id=$1 and device_id=$2 and released_at is null)
                   or exists(select from ops.incidents i join ops.alert_instances e using(org_id,alert_id) where i.org_id=$1 and e.device_id=$2 and i.state='executing')")
                   .bind(&u.org).bind(&dev).fetch_one(&mut *tx).await?;
                if conflict {
                    return Err(Problem(409, "device_busy"));
                }
                let id = approval
                    .as_deref()
                    .ok_or(Problem(409, "approval_unavailable"))?;
                check(b.approval_id.as_deref() == Some(id))?;
                let a = approvals::get(&mut tx, &u, id).await?;
                approvals::consume(
                    &mut tx,
                    &u,
                    id,
                    "remediation",
                    Some((&dev, ver)),
                    a["parameters"].clone(),
                    &key,
                )
                .await?;
                details = json!({"approval_id":id,"plan":a["parameters"]["plan"]});
                "executing"
            }
            ("executing", "finish") if r.try_get("authorized")? => "verifying",
            ("executing" | "verifying", "failed") => "assigned",
            ("verifying", "close") | ("assigned", "resolve") if !busy => {
                if !r.try_get::<bool, _>("clear")? || state != "enabled" {
                    return Err(Problem(409, "recovery_pending"));
                }
                let d = read::locked_device(&mut tx, &u, &dev).await?;
                let heartbeat: chrono::DateTime<chrono::Utc> =
                    serde_json::from_value(d["heartbeat_at"].clone())
                        .map_err(|_| Problem(409, "recovery_pending"))?;
                let rule: String = r.try_get("rule_id")?;
                let dim: String = r.try_get("dimension")?;
                if heartbeat <= r.try_get::<chrono::DateTime<chrono::Utc>, _>("since")?
                    || d["link"] != "online"
                    || d["freshness"] != "fresh"
                    || d["degraded"] != false
                    || d["health"] == "unhealthy"
                    || (rule == "service_down"
                        && !d["services"].as_array().is_some_and(|v| {
                            v.iter()
                                .any(|s| s["target"] == dim && s["health"] == "healthy")
                        }))
                {
                    return Err(Problem(409, "recovery_pending"));
                }
                details = json!({"heartbeat_at":heartbeat,"deployment_id":d["deployment_id"],"health":d["health"],"snapshot":d["snapshot_version"],"recovered_at":r.try_get::<chrono::DateTime<chrono::Utc>,_>("recovered_at")?});
                "closed"
            }
            _ => return Err(Problem(409, "incident_changed")),
        };
        sqlx::query(
            "UPDATE ops.incidents SET version=version+1,updated_at=now(),owner_id=$3,state=$4,
 started_at=case when $5='start' then now() else started_at end,
 finished_at=case when $5='finish' then now() when $5='start' then null else finished_at end,
 closed_at=case when $4='closed' then now() else null end WHERE org_id=$1 AND incident_id=$2",
        )
        .bind(&u.org)
        .bind(&key)
        .bind(&owner)
        .bind(next)
        .bind(&b.action)
        .execute(&mut *tx)
        .await?;
        event(&mut tx, &u, &key, &b.action, &b.note, details).await?;
        audit(
            &mut tx,
            &u,
            Some(&dev),
            "incident_change",
            json!({"incident_id":key,"action":b.action,"state":next}),
        )
        .await?;
    }
    let item = sqlx::query_scalar(&format!("{SELECT} and i.incident_id=$3"))
        .bind(&u.org)
        .bind(&u.user)
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(item))
}
