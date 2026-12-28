//! The incident is the workflow record. Only the authenticated device may claim its
//! single-use permit. Recovery is evaluated separately using live MQTT snapshots.
use super::{
    manage::{begin, check, device, Tx},
    register::{audit, label, reserve},
    *,
};
use axum::extract::Query;
use chrono::{DateTime, Utc};
use ops_protocol::repair::*;
use serde::Serialize;
use sqlx::Row;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    plan_id: String,
    version: i64,
    name: String,
    probe: String,
    action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Edit {
    device_id: String,
    plan_id: Option<String>,
    version: i64,
    probe: String,
    name: String,
    action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    enabled: bool,
}

pub(super) async fn list(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "remediation")?;
    let rows=sqlx::query_scalar("SELECT jsonb_build_object('device_id',d.device_id,'version',p.agent_version,'last_seen',c.last_seen,
 'ready',coalesce(c.last_seen>now()-interval '45 seconds' AND d.state='enabled',false),
 'native',coalesce(c.native,'{}'::jsonb),'probes',coalesce(c.probes,'{}'::jsonb),'plans',coalesce((SELECT jsonb_agg(to_jsonb(x)-'org_id' ORDER BY x.name,x.plan_id)
 FROM ops.remediation_plans x WHERE x.org_id=d.org_id AND x.device_id=d.device_id),'[]'::jsonb))
 FROM ops.devices d JOIN ops.deployments p USING(org_id,device_id)
 LEFT JOIN ops.remediation_clients c USING(org_id,device_id,deployment_id)
 WHERE d.org_id=$1 AND p.ended_at IS NULL AND ops.allowed(d.org_id,$2,'read',d.group_id,d.device_id)
 AND (ops.allowed(d.org_id,$2,'operator',d.group_id,d.device_id) OR ops.allowed(d.org_id,$2,'monitoring_admin',d.group_id,d.device_id)
 OR ops.allowed(d.org_id,$2,'auditor',d.group_id,d.device_id) OR ops.allowed(d.org_id,$2,'approver',NULL,NULL))
 ORDER BY d.device_id LIMIT $3 OFFSET $4")
 .bind(&u.org).bind(&u.user).bind(p.limit+1).bind(p.offset).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}

async fn binding(
    tx: &mut Tx,
    org: &str,
    dev: &str,
    probe: &str,
    name: Option<&str>,
    action: Action,
    execute: bool,
) -> Api<()> {
    check(action.native() == name.is_some())?;
    let Some(name) = name else { return Ok(()) };
    let status:Option<Value>=sqlx::query_scalar("SELECT c.native->$3::text FROM ops.remediation_clients c JOIN ops.deployments d USING(org_id,device_id,deployment_id)
 WHERE c.org_id=$1 AND c.device_id=$2 AND c.last_seen>now()-interval '45 seconds' AND d.ended_at IS NULL")
 .bind(org).bind(dev).bind(probe).fetch_optional(&mut **tx).await?.flatten();
    let valid = status
        .and_then(|v| serde_json::from_value::<NativeStatus>(v).ok())
        .is_some_and(|v| {
            v.service == name
                && if execute {
                    v.eligible(action)
                } else {
                    v.allows(action)
                }
        });
    if !valid {
        return Err(Problem(409, "repair_not_ready"));
    }
    Ok(())
}

pub(super) async fn save(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<Edit>,
) -> Api<Json<Value>> {
    check(valid_id(&b.device_id) && valid_id(&b.probe) && label(&b.name, 80))?;
    let mut tx = begin(&a, &u).await?;
    device(&mut tx, &u, &b.device_id, "monitoring_admin").await?;
    let mut key = b.plan_id.clone().unwrap_or_else(id);
    let action = json!(b.action);
    if let Some(prior) = reserve(&mut tx, &u, &h, "/remediation", &b, &key).await? {
        key = prior;
    } else {
        check(b.action.native() == b.service.is_some())?;
        if b.enabled && b.action.native() {
            binding(
                &mut tx,
                &u.org,
                &b.device_id,
                &b.probe,
                b.service.as_deref(),
                b.action,
                false,
            )
            .await?;
        } else if b.enabled {
            let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.remediation_clients c JOIN ops.deployments p USING(org_id,device_id,deployment_id)
 WHERE c.org_id=$1 AND c.device_id=$2 AND p.ended_at IS NULL AND c.last_seen>now()-interval '45 seconds'
 AND c.probes ? $3 AND (NOT $4 OR c.probes->>$3='true'))")
 .bind(&u.org).bind(&b.device_id).bind(&b.probe).bind(b.action==Action::Restart).fetch_one(&mut *tx).await?;
            if !ok {
                return Err(Problem(409, "repair_not_ready"));
            }
        }
        if b.plan_id.is_none() {
            check(b.version == 0 && b.enabled)?;
            sqlx::query("INSERT INTO ops.remediation_plans(org_id,plan_id,device_id,name,probe,action,enabled,service) VALUES($1,$2,$3,$4,$5,$6,true,$7)")
 .bind(&u.org).bind(&key).bind(&b.device_id).bind(&b.name).bind(&b.probe).bind(action.as_str()).bind(&b.service).execute(&mut *tx).await?;
        } else {
            let n=sqlx::query("UPDATE ops.remediation_plans SET name=$4,enabled=$5,version=version+1,updated_at=now()
 WHERE org_id=$1 AND plan_id=$2 AND device_id=$3 AND version=$6 AND probe=$7 AND action=$8 AND service IS NOT DISTINCT FROM $9")
 .bind(&u.org).bind(&key).bind(&b.device_id).bind(&b.name).bind(b.enabled).bind(b.version).bind(&b.probe).bind(action.as_str()).bind(&b.service).execute(&mut *tx).await?;
            if n.rows_affected() != 1 {
                return Err(Problem(412, "version_conflict"));
            }
        }
        audit(
            &mut tx,
            &u,
            Some(&b.device_id),
            "repair_plan",
            json!({"id":key,"plan":b}),
        )
        .await?;
    }
    let result=sqlx::query_scalar("SELECT to_jsonb(p)-'org_id' FROM ops.remediation_plans p WHERE org_id=$1 AND device_id=$2 AND plan_id=$3")
 .bind(&u.org).bind(&b.device_id).bind(&key).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(result))
}
pub(super) fn service<'a>(d: &'a Value, probe: &str) -> Option<&'a Value> {
    if d["link"] != "online" || d["freshness"] != "fresh" || d["degraded"] != false {
        return None;
    }
    d["services"]
        .as_array()?
        .iter()
        .find(|s| s["target"] == probe)
}
pub(super) async fn validate(tx: &mut Tx, u: &User, dev: &str, p: &Value) -> Api<()> {
    let s: Snapshot =
        serde_json::from_value(p["automatic"].clone()).map_err(|_| Problem(422, "invalid_plan"))?;
    binding(
        tx,
        &u.org,
        dev,
        &s.probe,
        s.service.as_deref(),
        s.action,
        true,
    )
    .await?;
    let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.remediation_plans p JOIN ops.remediation_clients c USING(org_id,device_id)
 JOIN ops.deployments d USING(org_id,device_id,deployment_id) JOIN ops.alert_instances e USING(org_id,device_id) JOIN ops.incidents i USING(org_id,alert_id)
 WHERE p.org_id=$1 AND p.device_id=$2 AND p.plan_id=$3 AND p.version=$4 AND p.enabled AND p.probe=$5 AND p.action=$6 AND p.name=$7
 AND p.service IS NOT DISTINCT FROM $10::text AND (p.service IS NOT NULL OR (c.probes ? p.probe::text AND (p.action<>'restart' OR c.probes->>p.probe::text='true')))
 AND NOT EXISTS(SELECT FROM ops.remediation_jobs j JOIN ops.remediation_plans x USING(org_id,device_id,plan_id)
 WHERE j.org_id=p.org_id AND j.device_id=p.device_id AND lower(x.service)=lower(p.service) AND j.issued_at>now()-interval '300 seconds')
 AND c.last_seen>now()-interval '45 seconds'
 AND d.ended_at IS NULL AND e.rule_id='service_down' AND e.dimension=p.probe AND e.recovered_at IS NULL
 AND i.incident_id=$8 AND i.owner_id=$9 AND i.state='assigned')
 AND NOT EXISTS(SELECT FROM ops.device_operations WHERE org_id=$1 AND device_id=$2 AND released_at IS NULL)
 AND NOT EXISTS(SELECT FROM ops.incidents i JOIN ops.alert_instances e USING(org_id,alert_id) WHERE i.org_id=$1 AND e.device_id=$2 AND i.state='executing')
 AND NOT EXISTS(SELECT FROM ops.rollout_targets WHERE org_id=$1 AND device_id=$2 AND state IN ('waiting','ready','verifying','running'))
 AND NOT EXISTS(SELECT FROM ops.device_renewals WHERE device_id=$2 AND committed_at IS NULL AND abandoned_at IS NULL AND staged_at>now()-interval '24 hours')")
 .bind(&u.org).bind(dev).bind(&s.plan_id).bind(s.version).bind(&s.probe).bind(json!(s.action).as_str()).bind(&s.name).bind(p["incident_id"].as_str()).bind(&u.user).bind(&s.service).fetch_one(&mut **tx).await?;
    if !ok {
        return Err(Problem(409, "repair_not_ready"));
    }
    let d = read::locked_device(tx, u, dev).await?;
    if !service(&d, &s.probe).is_some_and(|x| x["health"] == "unhealthy") {
        return Err(Problem(409, "repair_not_ready"));
    }
    Ok(())
}

pub(super) async fn enqueue(tx: &mut Tx, reviewer: &User, key: &str, current: &Value) -> Api<()> {
    let mut u = reviewer.clone();
    u.user = current["applicant"]
        .as_str()
        .ok_or(Problem(422, "invalid_scope"))?
        .into();
    let dev = current["targets"][0]["device_id"]
        .as_str()
        .ok_or(Problem(422, "invalid_scope"))?;
    let (v, state, _) = device(tx, &u, dev, "operator").await?;
    check(state == "enabled")?;
    let p = &current["parameters"];
    validate(tx, &u, dev, p).await?;
    let incident = p["incident_id"]
        .as_str()
        .ok_or(Problem(422, "invalid_plan"))?;
    approvals::consume(
        tx,
        &u,
        key,
        "remediation",
        Some((dev, v)),
        p.clone(),
        incident,
    )
    .await?;
    sqlx::query("INSERT INTO ops.device_operations(org_id,operation_id,device_id,kind,approval_id,item_id,phase)
 SELECT org_id,consumed_by,device_id,'remediation',approval_id,item_id,'reserved' FROM ops.approval_items WHERE org_id=$1 AND approval_id=$2")
 .bind(&u.org).bind(key).execute(&mut **tx).await?;
    let n=sqlx::query("INSERT INTO ops.remediation_jobs(org_id,approval_id,operation_id,device_id,incident_id,plan_id,deployment_id,state,deadline)
 SELECT a.org_id,a.approval_id,i.consumed_by,i.device_id,$3,$4,i.deployment_id,'queued',least(a.redeem_by,now()+interval '90 seconds')
 FROM ops.approval_items i JOIN ops.approvals a USING(org_id,approval_id) WHERE i.org_id=$1 AND i.approval_id=$2
 AND a.authorized_until>now()+interval '4 minutes' AND a.redeem_by>now()+interval '15 seconds'")
 .bind(&u.org).bind(key).bind(incident).bind(p["automatic"]["plan_id"].as_str()).execute(&mut **tx).await?;
    if n.rows_affected() != 1 {
        return Err(Problem(409, "approval_unavailable"));
    }
    transition(tx, &u.org, key, "queued", "审批通过，等待设备领取").await
}

pub(super) async fn guard_manual(tx: &mut Tx, u: &User, key: &str, action: &str) -> Api<()> {
    if action == "note" {
        return Ok(());
    }
    let state:Option<String>=sqlx::query_scalar("SELECT state FROM ops.remediation_jobs WHERE org_id=$1 AND approval_id=$2 AND ended_at IS NULL FOR UPDATE")
 .bind(&u.org).bind(key).fetch_optional(&mut **tx).await?;
    if let Some(s) = state {
        if s == "unconfirmed" && action == "failed" {
            transition(tx, &u.org, key, "failed", "操作员已核实未确认的执行结果").await?;
        } else {
            return Err(Problem(409, "device_busy"));
        }
    }
    Ok(())
}

async fn transition(tx: &mut Tx, org: &str, key: &str, state: &str, note: &str) -> Api<()> {
    let (phase, incident) = match state {
        "queued" => ("reserved", "executing"),
        "issued" => ("running", "executing"),
        "observing" => ("verifying", "executing"),
        "unconfirmed" => ("unconfirmed", "executing"),
        "passed" => ("closed", "verifying"),
        "skipped" | "failed" => ("closed", "assigned"),
        _ => return Err(Problem(409, "invalid_state")),
    };
    let row = sqlx::query(
        "UPDATE ops.remediation_jobs SET state=$3,reason=$4,ended_at=CASE WHEN $5 THEN now() END
 WHERE org_id=$1 AND approval_id=$2 AND ended_at IS NULL
 RETURNING incident_id::text,device_id::text,operation_id::text,report,evidence",
    )
    .bind(org)
    .bind(key)
    .bind(state)
    .bind(note)
    .bind(phase == "closed")
    .fetch_one(&mut **tx)
    .await?;
    let case: &str = row.try_get("incident_id")?;
    let data = json!({"source":"agent","approval_id":key,"state":state,"report":row.try_get::<Option<Value>,_>("report")?,"evidence":row.try_get::<Option<Value>,_>("evidence")?});
    sqlx::query("UPDATE ops.device_operations SET version=version+1,phase=$3,released_at=CASE WHEN $3='closed' THEN now() END WHERE org_id=$1 AND operation_id=$2")
 .bind(org).bind(row.try_get::<&str,_>("operation_id")?).bind(phase).execute(&mut **tx).await?;
    sqlx::query("WITH changed AS (UPDATE ops.incidents SET version=version+1,state=$3,updated_at=now(),
 started_at=CASE WHEN $4='queued' THEN now() ELSE started_at END,
 finished_at=CASE WHEN $4='passed' THEN now() WHEN $4='queued' THEN NULL ELSE finished_at END
 WHERE org_id=$1 AND incident_id=$2 AND approval_id=$7 RETURNING org_id,incident_id,version,owner_id)
 INSERT INTO ops.incident_events(org_id,incident_id,version,actor_id,kind,note,details)
 SELECT org_id,incident_id,version,owner_id,'agent_'||$4,$5,$6 FROM changed")
 .bind(org).bind(case).bind(incident).bind(state).bind(note).bind(&data).bind(key).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
 VALUES($1,gen_random_uuid()::text,'repair_service',$2,'automatic_remediation','ok',$3,$4)")
 .bind(org).bind(row.try_get::<&str,_>("device_id")?).bind(key).bind(data).execute(&mut **tx).await?;
    Ok(())
}

fn valid_receipt(action: Action, r: &Report) -> bool {
    if !action.native() {
        return r.native.is_none() && (r.outcome != Outcome::Accepted || action == Action::Restart);
    }
    if r.http.is_some() {
        return false;
    }
    let Some(e) = &r.native else {
        return r.outcome == Outcome::Unknown;
    };
    match r.outcome {
        Outcome::Accepted => {
            e.after == UnitState::Running
                && e.pid.is_some_and(|pid| pid > 0)
                && match e.result {
                    NativeResult::Started => {
                        action != Action::ServiceRestart
                            && matches!(e.before, UnitState::Stopped | UnitState::Failed)
                    }
                    NativeResult::Restarted => {
                        action != Action::ServiceStart
                            && e.before == UnitState::Running
                            && e.prior_pid != e.pid
                    }
                    _ => false,
                }
        }
        Outcome::Healthy => {
            e.result == NativeResult::AlreadyHealthy && e.before == UnitState::Running
        }
        Outcome::Unhealthy => false,
        Outcome::Unknown | Outcome::Refused => true,
    }
}

pub(crate) async fn exchange(
    db: &PgPool,
    key: &(String, String),
    q: Poll,
) -> anyhow::Result<Reply> {
    process(db, key, q)
        .await
        .map_err(|p| anyhow::anyhow!("repair exchange {}", p.1))
}
async fn process(db: &PgPool, key: &(String, String), q: Poll) -> Api<Reply> {
    let (dev, serial) = key;
    check(
        valid_id(&q.nonce)
            && valid_id(&q.deployment)
            && q.native.len() <= 16
            && (q.native.is_empty()
                || crate::release::version(&q.version).is_ok_and(|v| v >= [0, 2, 7]))
            && q.native.iter().all(|(alias, v)| {
                valid_id(alias)
                    && v.has_probe == q.probes.contains_key(alias)
                    && !q.probes.get(alias).copied().unwrap_or(false)
                    && !v.service.is_empty()
                    && v.service.len() <= 128
                    && v.service
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            && q.probes.len() <= 32
            && q.probes.keys().all(|p| valid_id(p)),
    )?;
    let mut tx = db.begin().await?;
    let org:String=sqlx::query_scalar("SELECT d.org_id::text FROM ops.devices d JOIN ops.device_credentials c USING(org_id,device_id)
 JOIN ops.organizations g USING(org_id) JOIN ops.deployments p USING(org_id,device_id)
 WHERE d.device_id=$1 AND c.issuer_serial=$2 AND d.state='enabled' AND c.identity_epoch=1
 AND c.state='active' AND c.expires_at>clock_timestamp() AND c.broker_confirmed_at IS NOT NULL
 AND p.deployment_id=$3 AND p.ended_at IS NULL AND p.agent_version=$4 AND NOT (SELECT frozen FROM ops.ingest_lease)
 FOR UPDATE OF g,d,c").bind(dev).bind(serial).bind(&q.deployment).bind(&q.version).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.remediation_clients(org_id,device_id,deployment_id,agent_version,probes,native) VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT(org_id,device_id) DO UPDATE SET last_seen=now(),deployment_id=excluded.deployment_id,agent_version=excluded.agent_version,probes=excluded.probes,native=excluded.native")
 .bind(&org).bind(dev).bind(&q.deployment).bind(&q.version).bind(json!(q.probes)).bind(json!(q.native)).execute(&mut *tx).await?;
    let mut reply = Reply {
        nonce: q.nonce,
        protocol: "ops-repair/1".into(),
        device: dev.clone(),
        deployment: q.deployment,
        issued: Utc::now().timestamp(),
        ack: None,
        job: None,
    };
    if let Some(r) = q.report {
        check(
            valid_id(&r.id)
                && r.elapsed_ms <= 60000
                && r.http.is_none_or(|s| (100..=599).contains(&s)),
        )?;
        let row=sqlx::query("SELECT j.state,j.deadline>now() AS live,a.scope->'parameters'->'automatic'->>'action' AS action
 FROM ops.remediation_jobs j JOIN ops.approvals a USING(org_id,approval_id)
 WHERE j.org_id=$1 AND j.device_id=$2 AND j.approval_id=$3 AND j.issued_at IS NOT NULL AND j.deployment_id=$4 FOR UPDATE OF j")
 .bind(&org).bind(dev).bind(&r.id).bind(&reply.deployment).fetch_one(&mut *tx).await?;
        if row.try_get::<&str, _>("state")? == "issued" {
            let action: Action = serde_json::from_value(json!(row.try_get::<&str, _>("action")?))
                .map_err(|_| Problem(422, "invalid_plan"))?;
            let restart = action == Action::Restart;
            check(valid_receipt(action, &r))?;
            sqlx::query("UPDATE ops.remediation_jobs SET received_at=now(),report=$3,deadline=now()+interval '180 seconds' WHERE org_id=$1 AND approval_id=$2")
 .bind(&org).bind(&r.id).bind(json!(&r)).execute(&mut *tx).await?;
            let (state, note) = if !row.try_get::<bool, _>("live")? {
                ("unconfirmed", "回执逾期，需人工核实")
            } else {
                match r.outcome {
                    Outcome::Unknown => ("unconfirmed", "设备无法确认结果，禁止重试，请人工核实"),
                    Outcome::Refused => ("failed", "本地服务拒绝或无法接受请求"),
                    Outcome::Unhealthy => ("failed", "复查仍异常，已记录诊断结果"),
                    Outcome::Accepted if action.native() => {
                        ("observing", "服务管理器已确认运行，等待独立验收")
                    }
                    Outcome::Healthy if action.native() => {
                        ("observing", "执行前已恢复，未更改服务，等待独立验收")
                    }
                    Outcome::Healthy if restart => {
                        ("observing", "执行前已恢复，跳过重启，等待独立验收")
                    }
                    Outcome::Healthy => ("observing", "复查正常，等待独立验收"),
                    Outcome::Accepted => ("observing", "本机服务接受重启请求，等待独立验收"),
                }
            };
            transition(&mut tx, &org, &r.id, state, note).await?;
        }
        reply.ack = Some(r.id);
    } else {
        let row=sqlx::query("SELECT j.approval_id::text,a.scope->'parameters'->'automatic' AS snapshot,
 least(j.deadline,now()+interval '25 seconds') AS until_at,
 (p.enabled AND p.version=(a.scope->'parameters'->'automatic'->>'version')::bigint
 AND j.deployment_id=$3 AND j.deadline>now()+interval '5 seconds' AND a.state='approved' AND a.authorized_until>now()+interval '185 seconds'
 AND i.state='executing' AND i.approval_id=j.approval_id AND i.owner_id=a.applicant AND e.recovered_at IS NULL
 AND d.version=(a.scope->'targets'->0->>'device_version')::bigint
 AND ops.allowed(d.org_id,a.applicant,'operator',d.group_id,d.device_id)
 AND ops.allowed(d.org_id,a.reviewer,'approver',NULL,NULL)
 AND NOT EXISTS(SELECT FROM ops.device_renewals WHERE device_id=$2 AND committed_at IS NULL AND abandoned_at IS NULL AND staged_at>now()-interval '24 hours')) IS TRUE AS authorized
 FROM ops.remediation_jobs j JOIN ops.approvals a USING(org_id,approval_id)
 JOIN ops.remediation_plans p USING(org_id,plan_id,device_id)
 JOIN ops.devices d USING(org_id,device_id) JOIN ops.incidents i USING(org_id,incident_id)
 JOIN ops.alert_instances e ON (i.org_id,i.alert_id)=(e.org_id,e.alert_id)
 WHERE j.org_id=$1 AND j.device_id=$2 AND j.state='queued' FOR UPDATE OF j")
 .bind(&org).bind(dev).bind(&reply.deployment).fetch_optional(&mut *tx).await?;
        if let Some(row) = row {
            let key: &str = row.try_get("approval_id")?;
            let s: Snapshot = serde_json::from_value(row.try_get("snapshot")?)
                .map_err(|_| Problem(422, "invalid_plan"))?;
            let d = read::locked_snapshot(&mut tx, &org, dev).await?;
            if row.try_get::<bool, _>("authorized")?
                && (if s.action.native() {
                    q.native.get(&s.probe).is_some_and(|v| {
                        v.eligible(s.action) && Some(&v.service) == s.service.as_ref()
                    })
                } else {
                    s.service.is_none()
                        && q.probes
                            .get(&s.probe)
                            .is_some_and(|allow| s.action != Action::Restart || *allow)
                })
                && service(&d, &s.probe).is_some_and(|x| x["health"] == "unhealthy")
            {
                reply.job = Some(Job {
                    id: key.into(),
                    action: s.action,
                    service: s.service,
                    probe: s.probe,
                    until: row.try_get::<DateTime<Utc>, _>("until_at")?.timestamp(),
                });
                sqlx::query("UPDATE ops.remediation_jobs SET issued_at=now(),deadline=now()+interval '65 seconds' WHERE org_id=$1 AND approval_id=$2")
 .bind(&org).bind(key).execute(&mut *tx).await?;
                transition(
                    &mut tx,
                    &org,
                    key,
                    "issued",
                    "已签发一次性许可，等待设备回执",
                )
                .await?;
            } else {
                transition(
                    &mut tx,
                    &org,
                    key,
                    "skipped",
                    "故障已恢复或授权条件已变化，未执行",
                )
                .await?;
            }
        }
    }
    tx.commit().await?;
    Ok(reply)
}

pub(crate) async fn watch(db: PgPool) {
    loop {
        let rows=sqlx::query_as::<_,(String,String)>("SELECT org_id::text,approval_id::text FROM ops.remediation_jobs WHERE ended_at IS NULL AND (state='observing' OR (state IN ('queued','issued') AND deadline<=now())) ORDER BY deadline LIMIT 100").fetch_all(&db).await;
        match rows {
            Ok(rows) => {
                for (org, key) in rows {
                    if let Err(p) = observe(&db, &org, &key).await {
                        eprintln!("remediation observation failed: {}", p.1);
                    }
                }
            }
            Err(_) => eprintln!("remediation watcher unavailable"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}
async fn observe(db: &PgPool, org: &str, key: &str) -> Api<()> {
    let mut tx = db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(org)
        .execute(&mut *tx)
        .await?;
    let Some(row)=sqlx::query("SELECT j.state,j.device_id::text,j.deployment_id::text,j.deadline<=now() AS expired,j.received_at,
 j.checks,j.last_check,e.dimension,e.recovered_at,
 (p.service IS NULL OR EXISTS(SELECT FROM ops.remediation_clients c WHERE c.org_id=j.org_id AND c.device_id=j.device_id AND c.deployment_id=j.deployment_id
 AND c.last_seen>j.received_at AND c.last_seen>now()-interval '45 seconds' AND c.native->p.probe::text->>'service'=p.service
 AND c.native->p.probe::text->>'state'='running')) AS native_ok,
 NOT EXISTS(SELECT FROM ops.alert_instances x WHERE x.org_id=e.org_id AND x.device_id=e.device_id AND x.rule_id=e.rule_id AND x.dimension=e.dimension AND x.recovered_at IS NULL) AS clear
 FROM ops.remediation_jobs j JOIN ops.remediation_plans p USING(org_id,device_id,plan_id) JOIN ops.incidents i USING(org_id,incident_id)
 JOIN ops.alert_instances e ON (e.org_id,e.alert_id)=(i.org_id,i.alert_id)
 WHERE j.org_id=$1 AND j.approval_id=$2 AND j.ended_at IS NULL FOR UPDATE OF j")
 .bind(org).bind(key).fetch_optional(&mut *tx).await? else{return Ok(());};
    let state: &str = row.try_get("state")?;
    if row.try_get::<bool, _>("expired")? {
        let next = match state {
            "queued" => Some(("skipped", "设备未按时领取，许可过期")),
            "issued" => Some(("unconfirmed", "未收到设备回执，禁止重发，请人工核实")),
            "observing" => Some(("failed", "恢复验收超时，请检查服务和监控")),
            _ => None,
        };
        if let Some((s, n)) = next {
            transition(&mut tx, org, key, s, n).await?;
        }
    } else if state == "observing" {
        let d = read::locked_snapshot(&mut tx, org, row.try_get("device_id")?).await?;
        let probe: &str = row.try_get("dimension")?;
        let s = service(&d, probe);
        let checked = s
            .and_then(|s| s["checked_at"].as_str())
            .and_then(|v| v.parse::<DateTime<Utc>>().ok());
        let received: DateTime<Utc> = row.try_get("received_at")?;
        let last: Option<DateTime<Utc>> = row.try_get("last_check")?;
        let mut count: i32 = row.try_get("checks")?;
        let healthy = row.try_get::<bool, _>("native_ok")?
            && d["deployment_id"] == row.try_get::<&str, _>("deployment_id")?
            && s.is_some_and(|v| v["health"] == "healthy");
        if !healthy {
            count = 0;
        } else if let Some(t) =
            checked.filter(|t| *t > received && Some(*t) > last && *t <= Utc::now())
        {
            if last.is_some_and(|prev| (t - prev).num_seconds() > 45) {
                count = 0;
            }
            count += 1;
        }
        let recovered: Option<DateTime<Utc>> = row.try_get("recovered_at")?;
        let heartbeat = d["heartbeat_at"]
            .as_str()
            .and_then(|v| v.parse::<DateTime<Utc>>().ok());
        let evidence = json!({"deployment":d["deployment_id"],"heartbeat":heartbeat,"probe":probe,"checked":checked,"checks":count,"recovered":recovered,"health":d["health"]});
        sqlx::query("UPDATE ops.remediation_jobs SET checks=$3,last_check=greatest(last_check,$4),evidence=$5 WHERE org_id=$1 AND approval_id=$2")
 .bind(org).bind(key).bind(count).bind(checked).bind(evidence).execute(&mut *tx).await?;
        if count >= 3
            && recovered.is_some()
            && row.try_get::<bool, _>("clear")?
            && heartbeat > recovered
            && heartbeat > Some(received)
            && d["health"] == "healthy"
        {
            transition(
                &mut tx,
                org,
                key,
                "passed",
                "三次独立健康采样、告警恢复及新心跳已核实，待负责人结单",
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_success_must_match_the_approved_operation() {
        let mut r = Report {
            id: "p".into(),
            outcome: Outcome::Accepted,
            http: None,
            elapsed_ms: 15,
            native: Some(NativeEvidence {
                result: NativeResult::Started,
                before: UnitState::Stopped,
                after: UnitState::Running,
                prior_pid: None,
                pid: Some(123),
            }),
        };
        assert!(valid_receipt(Action::ServiceStart, &r));
        assert!(!valid_receipt(Action::ServiceRestart, &r));
        assert!(!valid_receipt(Action::Restart, &r));
        r.native.as_mut().unwrap().pid = None;
        assert!(!valid_receipt(Action::ServiceStart, &r));
        r.native = None;
        assert!(!valid_receipt(Action::ServiceStart, &r));
        assert!(valid_receipt(Action::Restart, &r));
        r.outcome = Outcome::Unknown;
        assert!(valid_receipt(Action::ServiceStart, &r));
    }
}
