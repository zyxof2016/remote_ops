//! A session is a revocable approval. Diagnostic snapshots come exclusively from
//! telemetry already held by the server. No device command is sent by this API.
use super::{
    manage::{begin, check, device, same, Tx},
    register::{audit, reserve},
    *,
};
use axum::extract::Path;
use serde::Serialize;

#[derive(Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
enum Scope {
    Diagnose {},
    Workbench(Box<workbench::Plan>),
    FieldStop { probe: String, service: String },
}
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Overview,
    Metrics,
    Services,
    ConfirmStop,
    Export,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    kind: Kind,
}

fn scope(p: &Value) -> Api<Scope> {
    serde_json::from_value(p.clone()).map_err(|_| Problem(422, "invalid_scope"))
}
pub(super) fn device_id(t: &Value) -> Api<&str> {
    t["device_id"].as_str().ok_or(Problem(422, "invalid_scope"))
}
pub(super) async fn live(
    tx: &mut Tx,
    u: &User,
    t: &Value,
    plan: Option<&workbench::Plan>,
) -> Api<Value> {
    let dev = device_id(t)?;
    let role = if let Some(p) = plan.filter(|p| p.native()) {
        p.check_candidate(tx, u, t).await?;
        "read"
    } else {
        "operator"
    };
    let (version, state, _) = device(tx, u, dev, role).await?;
    same(
        version,
        t["device_version"]
            .as_i64()
            .ok_or(Problem(422, "invalid_scope"))?,
    )?;
    let d = read::locked_device(tx, u, dev).await?;
    if state != "enabled"
        || !t["deployment_id"].is_string()
        || t["deployment_id"] != d["deployment_id"]
        || d["link"] != "online"
        || d["freshness"] != "fresh"
        || d["degraded"] != false
    {
        return Err(Problem(409, "remote_not_ready"));
    }
    Ok(d)
}

// A field stop is a manual handoff. A working recovery plan and independent
// probe are prerequisites. No self-restart endpoint or arbitrary unit name.
async fn binding(
    tx: &mut Tx,
    u: &User,
    d: &Value,
    probe: &str,
    service: &str,
    stopped: bool,
) -> Api<Value> {
    let bad = || Problem(409, "remote_not_ready");
    let observed = repair::service(d, probe).ok_or_else(bad)?;
    let (state, health) = if stopped {
        ("stopped", "unhealthy")
    } else {
        ("running", "healthy")
    };
    if observed["health"] != health {
        return Err(bad());
    }
    let unit:Option<Value>=sqlx::query_scalar("SELECT c.native->$4::text FROM ops.remediation_clients c
      JOIN ops.remediation_plans p USING(org_id,device_id)
      WHERE c.org_id=$1 AND c.device_id=$2 AND c.deployment_id=$3 AND p.enabled AND p.probe=$4
      AND (p.action='service_start' OR (p.action='service_recover' AND c.native->$4::text->>'restart'='true')) AND p.service=$5
      AND c.last_seen>clock_timestamp()-interval '45 seconds' AND c.native ? $4
      AND NOT EXISTS(SELECT FROM ops.device_operations WHERE org_id=$1 AND device_id=$2 AND released_at IS NULL)
      AND NOT EXISTS(SELECT FROM ops.rollout_targets WHERE org_id=$1 AND device_id=$2 AND state IN ('waiting','ready','verifying','running'))")
      .bind(&u.org).bind(device_id(d)?).bind(d["deployment_id"].as_str()).bind(probe).bind(service)
      .fetch_optional(&mut **tx).await?;
    let unit = unit.ok_or_else(bad)?;
    if unit["state"] != state
        || unit["start"] != true
        || unit["has_probe"] != true
        || !unit["blocked"].is_null()
        || unit["service"] != service
    {
        return Err(bad());
    }
    Ok(json!({"probe":observed,"unit":unit}))
}
pub(super) async fn validate(
    tx: &mut Tx,
    u: &User,
    t: &Value,
    p: &Value,
    creating: bool,
) -> Api<()> {
    let s = scope(p)?;
    let d = live(
        tx,
        u,
        t,
        match &s {
            Scope::Workbench(p) => Some(p),
            _ => None,
        },
    )
    .await?;
    if let Scope::Workbench(plan) = &s {
        plan.check_target(&d)?;
    }
    if let Scope::FieldStop { probe, service } = s {
        binding(tx, u, &d, &probe, &service, false).await?;
    }
    if creating {
        let busy:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.approvals a JOIN ops.approval_items i USING(org_id,approval_id)
        WHERE a.org_id=$1 AND i.device_id=$2 AND a.action='remote_session' AND a.state IN ('pending','approved')
        AND a.redeem_by>clock_timestamp()
        AND NOT EXISTS (SELECT FROM ops.work_rooms w WHERE w.org_id=a.org_id AND w.approval_id=a.approval_id AND w.deadline<=now())
        AND (a.applicant=$3 OR ($4::text IS NOT NULL AND a.scope->'parameters'->>'service'=$4)))")
        .bind(&u.org).bind(device_id(t)?).bind(&u.user).bind(p["service"].as_str()).fetch_one(&mut **tx).await?;
        if busy {
            return Err(Problem(409, "remote_busy"));
        }
    }
    Ok(())
}

pub(super) async fn access(tx: &mut Tx, u: &User, key: &str) -> Api<Value> {
    let a = approvals::get(tx, u, key).await?;
    check(a["action"] == "remote_session")?;
    let dev = device_id(&a["targets"][0])?;
    let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.devices WHERE org_id=$1 AND device_id=$2 AND
    (($4 AND ops.allowed(org_id,$3,CASE WHEN $5 THEN 'read' ELSE 'operator' END,group_id,device_id)) OR ops.allowed(org_id,$3,'auditor',group_id,device_id)
    OR ops.allowed(org_id,$3,'approver',NULL,NULL)))").bind(&u.org).bind(dev).bind(&u.user).bind(a["applicant"]==u.user).bind(a["parameters"]["inspection_level"].is_string())
    .fetch_one(&mut **tx).await?;
    if !ok {
        return Err(Problem(403, "forbidden"));
    }
    Ok(a)
}

// Correlate only server-observed alert IDs. Repeat inspections must not
// duplicate an incident's timeline. Preserve legacy field stop sessions.
pub(super) async fn events(tx: &mut Tx, u: &User, a: Value) -> Api<Json<Value>> {
    let rows:Vec<Value>=sqlx::query_scalar("WITH log AS (
      SELECT at,actor_id,action,details,audit_ref,coalesce((details->>'event_no')::bigint,0) AS ordinal FROM ops.audit_log
      WHERE org_id=$1 AND device_id=$2 AND details->>'approval_id'=$3
      AND action IN ('request_approval','review','revoke_approval','remote_event','remote_export','work_event')
    ), linked AS (
      SELECT details->'result'->>'alert_id' AS alert_id FROM log
      WHERE action='remote_event' AND details->>'kind'='confirm_stop'
      UNION
      SELECT jsonb_array_elements_text(details#>'{result,tracked_alerts}') FROM log
      WHERE action='work_event' AND details->>'kind' IN ('inspect','accept')
    ), timeline AS (
      SELECT at,actor_id,action,details,audit_ref::text AS ref,0::bigint AS seq,ordinal,
        max(at) OVER(ORDER BY ordinal,at ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS sort_at FROM log
      UNION ALL
      SELECT e.at,e.actor_id,e.kind,e.details||jsonb_build_object('incident_id',i.incident_id),i.incident_id::text,e.version::bigint,0::bigint,e.at
      FROM linked l JOIN ops.incidents i ON i.org_id=$1 AND i.alert_id=l.alert_id
      JOIN ops.incident_events e USING(org_id,incident_id)
    ) SELECT jsonb_build_object('at',at,'actor',actor_id,'action',action,'details',details)
      FROM timeline ORDER BY sort_at,seq,ordinal,ref")
    .bind(&u.org).bind(device_id(&a["targets"][0])?).bind(a["approval_id"].as_str()).fetch_all(&mut **tx).await?;
    Ok(Json(json!({"session":a,"events":rows})))
}
pub(super) async fn history(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
) -> Api<Json<Value>> {
    let mut tx = begin(&app, &u).await?;
    let a = access(&mut tx, &u, &key).await?;
    let data = events(&mut tx, &u, a).await?;
    tx.commit().await?;
    Ok(data)
}

async fn capture(tx: &mut Tx, u: &User, a: &Value, kind: &Kind) -> Api<Value> {
    if a["applicant"] != u.user {
        return Err(Problem(403, "forbidden"));
    }
    let scope = scope(&a["parameters"])?;
    let d = live(
        tx,
        u,
        &a["targets"][0],
        match &scope {
            Scope::Workbench(p) => Some(p),
            _ => None,
        },
    )
    .await?;
    let dev = device_id(&d)?;
    let key = a["approval_id"].as_str();
    let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.approvals WHERE org_id=$1 AND approval_id=$2
     AND state='approved' AND redeem_by>clock_timestamp() AND ops.allowed(org_id,reviewer,'approver',NULL,NULL))")
     .bind(&u.org).bind(key).fetch_one(&mut **tx).await?;
    if !valid {
        return Err(Problem(409, "approval_unavailable"));
    }
    if let Scope::Workbench(plan) = &scope {
        plan.require(json!(kind).as_str().ok_or(Problem(422, "invalid_scope"))?)?;
        workbench::lease(tx, u, a).await?;
    }
    match kind {
        Kind::Overview => Ok(
            json!({"asset":d["asset_code"],"platform":d["target"],"agent":d["agent_version"],
        "heartbeat":d["heartbeat_at"],"link":d["link"],"health":d["health"],"freshness":d["freshness"],"snapshot":d["snapshot_version"]}),
        ),
        Kind::Services => Ok(json!({"services":d["services"]})),
        Kind::Metrics => {
            let points:Vec<Value>=sqlx::query_scalar("SELECT DISTINCT ON(metric) jsonb_build_object('metric',metric,'start',window_start,
             'seconds',window_s,'count',sample->'count','mean',sample->'stats'->'mean','last',sample->'stats'->'last')
             FROM ops.metric_points WHERE org_id=$1 AND device_id=$2 AND trusted AND NOT historical
             AND metric IN ('cpu_pct','memory_pct') AND window_start>now()-interval '3 minutes'
             AND config_version=$3 AND (sample->>'count')::int>0 ORDER BY metric,window_start DESC")
             .bind(&u.org).bind(dev).bind(d["config_version"].as_i64()).fetch_all(&mut **tx).await?;
            Ok(json!({"metrics":points}))
        }
        Kind::ConfirmStop => {
            let Scope::FieldStop { probe, service } = scope else {
                return Err(Problem(403, "forbidden"));
            };
            let mut result = binding(tx, u, &d, &probe, &service, true).await?;
            let alert:Option<String>=sqlx::query_scalar("SELECT e.alert_id::text FROM ops.alert_instances e
              WHERE e.org_id=$1 AND e.device_id=$2 AND e.rule_id='service_down' AND e.dimension=$3 AND e.recovered_at IS NULL
              AND EXISTS(SELECT FROM ops.audit_log WHERE org_id=$1 AND device_id=$2 AND action='review'
               AND details->>'approval_id'=$4 AND at<=e.fired_at)
              AND NOT EXISTS(SELECT FROM ops.audit_log WHERE org_id=$1 AND device_id=$2 AND action='remote_event'
               AND details->>'approval_id'=$4 AND details->>'kind'='confirm_stop')")
              .bind(&u.org).bind(dev).bind(probe).bind(key).fetch_optional(&mut **tx).await?;
            result["alert_id"] = json!(alert.ok_or(Problem(409, "stop_unconfirmed"))?);
            Ok(result)
        }
        Kind::Export => Err(Problem(422, "invalid_scope")),
    }
}
pub(super) async fn record(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(b): Json<Event>,
) -> Api<Json<Value>> {
    let mut tx = begin(&app, &u).await?;
    let a = access(&mut tx, &u, &key).await?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/remote-sessions/{key}/events"),
        &b,
        &key,
    )
    .await?
    .is_none()
    {
        if a["parameters"]["inspection_level"].is_string() && b.kind == Kind::Export {
            return Err(Problem(403, "not_in_plan"));
        }
        let (action, result) = if b.kind == Kind::Export {
            ("remote_export", Value::Null)
        } else {
            {
                workbench::verify(&app, &u.org, &a)?;
                ("remote_event", capture(&mut tx, &u, &a, &b.kind).await?)
            }
        };
        audit(
            &mut tx,
            &u,
            Some(device_id(&a["targets"][0])?),
            action,
            json!({"approval_id":key,"kind":b.kind,"result":result}),
        )
        .await?;
    }
    let data = events(&mut tx, &u, a).await?;
    tx.commit().await?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_inputs_only() {
        for v in [
            json!({"purpose":"diagnose","cmd":"x"}),
            json!({"purpose":"field_stop","probe":"a"}),
            json!({"purpose":"shell"}),
        ] {
            assert!(scope(&v).is_err());
        }
        for v in [
            json!({"kind":"metrics","path":"x"}),
            json!({"kind":"confirm_stop","result":true}),
            json!({"kind":"run"}),
        ] {
            assert!(serde_json::from_value::<Event>(v).is_err());
        }
    }
}
