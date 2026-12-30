use super::manage::{
    begin, check, device, require, response, same, version, Binding, Reason, Tx, Window,
};
use super::register::{audit, label, reserve};
use super::*;
use axum::extract::{Path, Query};
use chrono::{DateTime, Duration, Utc};
use serde::{de::DeserializeOwned, Serialize};

fn parse<T: DeserializeOwned>(v: Value) -> Api<T> {
    serde_json::from_value(v).map_err(|_| Problem(422, "invalid_scope"))
}
pub(super) fn approved<T: DeserializeOwned>(mut body: Value) -> Api<(String, T)> {
    let approval = body
        .as_object_mut()
        .and_then(|o| o.remove("approval_id"))
        .ok_or(Problem(422, "invalid_scope"))?;
    let key: String = parse(approval)?;
    check(valid_id(&key))?;
    Ok((key, parse(body)?))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub device_id: String,
    pub device_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestBody {
    action: String,
    targets: Vec<Target>,
    parameters: Value,
    ticket: String,
    reason: String,
    redeem_by: DateTime<Utc>,
    authorized_until: DateTime<Utc>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Decision {
    #[serde(default)]
    identity_verified: bool,
    decision: String,
    reason: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Move {
    group_id: String,
    reason: String,
}

const SELECT:&str="SELECT a.scope || jsonb_strip_nulls(jsonb_build_object('approval_id',approval_id,'action',action,'applicant',applicant,
    'first_review',CASE WHEN a.action IN ('remote_session','mfa_recovery') AND a.scope->'parameters'->>'dual_review'='true'
       THEN (SELECT details->'result' FROM ops.audit_log e WHERE e.org_id=a.org_id
         AND e.device_id IS NOT DISTINCT FROM (a.scope#>>'{targets,0,device_id}') AND e.action='work_event'
         AND e.details->>'approval_id'=a.approval_id AND e.details->>'kind'='first_review') END,
    'reviewer',reviewer,'review_note',review_note,'revocation_note',revocation_note,'result_id',result_id,
    'redeem_by',ops.utc_stamp(redeem_by),'authorized_until',ops.utc_stamp(authorized_until),'version',version,
    'reason',reason,'ticket',ticket,'consumed',EXISTS(SELECT 1 FROM ops.approval_items i WHERE i.org_id=a.org_id AND i.approval_id=a.approval_id AND i.consumed_at IS NOT NULL),
    'state',CASE WHEN state IN ('pending','approved') AND (redeem_by<=now() OR
     (action='remote_session' AND EXISTS(SELECT FROM ops.work_rooms w WHERE w.org_id=a.org_id AND w.approval_id=a.approval_id AND w.deadline<=now())))
     THEN 'expired' ELSE state END))
    FROM ops.approvals a WHERE org_id=$1 AND (applicant=$2 OR ops.allowed(org_id,$2,'approver',NULL,NULL)
      OR (a.action='remote_session' AND EXISTS (SELECT FROM ops.devices d WHERE d.org_id=a.org_id
       AND d.device_id=a.scope->'targets'->0->>'device_id' AND ops.allowed(d.org_id,$2,'auditor',d.group_id,d.device_id))))
    AND (action IN ('bind_role','schedule','rule_change') OR NOT EXISTS(
     SELECT 1 FROM jsonb_array_elements(scope->'targets') t WHERE NOT ops.visible_device(org_id,$2,t->>'device_id')))";
pub(super) async fn get(tx: &mut Tx, u: &User, key: &str) -> Api<Value> {
    Ok(
        sqlx::query_scalar(&format!("{SELECT} AND approval_id=$3 FOR UPDATE"))
            .bind(&u.org)
            .bind(&u.user)
            .bind(key)
            .fetch_one(&mut **tx)
            .await?,
    )
}
pub(super) async fn list(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "approvals")?;
    let rows = sqlx::query_scalar(&format!(
        "{SELECT} ORDER BY redeem_by DESC,approval_id LIMIT $3 OFFSET $4"
    ))
    .bind(&u.org)
    .bind(&u.user)
    .bind(p.limit + 1)
    .bind(p.offset)
    .fetch_all(&a.db)
    .await?;
    Ok(p.result(rows))
}
pub(super) async fn detail(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
) -> Api<Json<Value>> {
    let v = sqlx::query_scalar(&format!("{SELECT} AND approval_id=$3"))
        .bind(&u.org)
        .bind(&u.user)
        .bind(key)
        .fetch_one(&a.db)
        .await?;
    Ok(Json(v))
}
pub(super) async fn create(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(mut b): Json<RequestBody>,
) -> Api<Response> {
    let mut tx = begin(&a, &u).await?;
    let mut key = id();
    let old = reserve(&mut tx, &u, &h, "/approvals", &b, &key).await?;
    let fresh = old.is_none();
    if let Some(old) = old {
        key = old
    } else {
        check(
            label(&b.ticket, 64)
                && label(&b.reason, 512)
                && b.redeem_by > Utc::now()
                && b.redeem_by <= Utc::now() + Duration::days(1)
                && b.authorized_until >= b.redeem_by
                && b.authorized_until <= Utc::now() + Duration::days(8),
        )?;
        let target = b.targets.first();
        if matches!(b.action.as_str(), "rule_change" | "schedule") {
            check(target.is_none())?;
            b.parameters = policy::validate(&mut tx, &u, &b.action, b.parameters).await?;
        } else if b.action == "rollout" {
            b.parameters = release::validate(&mut tx, &u, b.parameters, &b.targets).await?;
        } else if b.action == "inspect_grant" {
            check(
                a.totp.is_some()
                    && u.session.is_some()
                    && b.targets.len() == 1
                    && b.parameters.as_object().is_some_and(|p| p.len() == 1),
            )?;
            let user = b.parameters["user_id"]
                .as_str()
                .ok_or(Problem(422, "invalid_scope"))?;
            let target = &b.targets[0];
            let parameters =
                access::scope(&mut tx, &u, &json!(target), user, b.authorized_until).await?;
            // begin() holds the organization policy lock. An idempotent retry
            // skipped this branch, but a second tab may use a different key.
            let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM ops.approvals WHERE org_id=$1 AND action='inspect_grant'
                 AND state='pending' AND redeem_by>clock_timestamp()
                 AND scope#>>'{parameters,user_id}'=$2 AND scope#>>'{targets,0,device_id}'=$3
                 AND scope#>>'{targets,0,deployment_id}'=$4)",
            )
            .bind(&u.org)
            .bind(user)
            .bind(&target.device_id)
            .bind(&target.deployment_id)
            .fetch_one(&mut *tx)
            .await?;
            if pending {
                return Err(Problem(409, "inspection_pending_grant"));
            }
            b.parameters = parameters;
        } else if b.action == "bind_role" {
            require(&mut tx, &u, "security_admin", None, None).await?;
            check(target.is_none())?;
            let binding: Binding = parse(b.parameters)?;
            binding.validate(&u)?;
            check(sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.members WHERE org_id=$1 AND user_id=$2 AND active)").bind(&u.org).bind(&binding.user_id).fetch_one(&mut *tx).await?)?;
            b.parameters = json!(binding);
        } else {
            check(b.targets.len() == 1)?;
            let t = target.unwrap();
            let dev = &t.device_id;
            let role = if b.action == "remote_session"
                && b.parameters["purpose"] == "workbench"
                && b.parameters["inspection_level"].is_string()
            {
                "read" // Narrower access is checked in prepare and again before every use.
            } else if matches!(b.action.as_str(), "remediation" | "remote_session") {
                "operator"
            } else if b.action == "maintenance_window" {
                "monitoring_admin"
            } else {
                "device_admin"
            };
            let (v, state, group) = device(&mut tx, &u, dev, role).await?;
            same(v, t.device_version)?;
            if let Some(dep) = &t.deployment_id {
                sqlx::query("SELECT 1 FROM ops.deployments WHERE org_id=$1 AND device_id=$2 AND deployment_id=$3 AND ended_at IS NULL")
                    .bind(&u.org).bind(dev).bind(dep).fetch_one(&mut *tx).await?;
            }
            match b.action.as_str() {
                "remote_session" => {
                    check(b.redeem_by == b.authorized_until)?;
                    if b.parameters["purpose"] == "workbench" {
                        b.parameters =
                            workbench::prepare(&mut tx, &a, &u, t, b.parameters, b.redeem_by)
                                .await?;
                    } else {
                        check(b.redeem_by <= Utc::now() + Duration::minutes(20))?;
                    }
                    remote::validate(&mut tx, &u, &json!(t), &b.parameters, true).await?;
                }
                "remediation" => {
                    check(state == "enabled" && t.deployment_id.is_some())?;
                    if !b.parameters["automatic"].is_null() {
                        repair::validate(&mut tx, &u, dev, &b.parameters).await?;
                    }
                }
                "maintenance_window" => {
                    let w: Window = parse(b.parameters)?;
                    w.validate()?;
                    w.rules(&mut tx, &u).await?;
                    check(
                        w.device_id == *dev
                            && w.ends_at <= b.authorized_until
                            && state == "enabled",
                    )?;
                    b.parameters = json!(w);
                }
                "move_group" => {
                    let m: Move = parse(b.parameters)?;
                    check(label(&m.reason, 512) && m.group_id != group && valid_id(&m.group_id))?;
                    require(&mut tx, &u, "device_admin", Some(&m.group_id), None).await?;
                    sqlx::query("SELECT 1 FROM ops.device_groups WHERE org_id=$1 AND group_id=$2")
                        .bind(&u.org)
                        .bind(&m.group_id)
                        .fetch_one(&mut *tx)
                        .await?;
                    b.parameters = json!(m);
                }
                "rotate" => {
                    let r: Reason = parse(b.parameters)?;
                    check(label(&r.reason, 512) && state == "enabled")?;
                    sqlx::query("SELECT 1 FROM ops.device_credentials WHERE org_id=$1 AND device_id=$2 AND state='staged' AND expires_at>now()")
                        .bind(&u.org).bind(dev).fetch_optional(&mut *tx).await?.ok_or(Problem(409,"provisioning_required"))?;
                    b.parameters = json!(r);
                }
                _ => return Err(Problem(422, "invalid_scope")),
            }
        }
        let dev = target.map(|t| t.device_id.as_str());
        sqlx::query("INSERT INTO ops.approvals(org_id,approval_id,applicant,action,scope,ticket,reason,state,redeem_by,authorized_until)
            VALUES($1,$2,$3,$4,$5,$6,$7,'pending',$8,$9)").bind(&u.org).bind(&key).bind(&u.user).bind(&b.action)
            .bind(json!({"targets":b.targets,"parameters":b.parameters})).bind(&b.ticket).bind(&b.reason).bind(b.redeem_by).bind(b.authorized_until).execute(&mut *tx).await?;
        if b.action == "remediation" {
            incidents::attach(&mut tx, &u, dev.unwrap(), &key, &b.parameters).await?;
        }
        for item in b
            .targets
            .iter()
            .map(Some)
            .chain(b.targets.is_empty().then_some(None))
        {
            sqlx::query("INSERT INTO ops.approval_items(org_id,approval_id,item_id,device_id,deployment_id) VALUES($1,$2,$3,$4,$5)")
            .bind(&u.org).bind(&key).bind(id()).bind(item.map(|t|&t.device_id)).bind(item.and_then(|t|t.deployment_id.as_ref())).execute(&mut *tx).await?;
        }
        audit(
            &mut tx,
            &u,
            dev,
            "request_approval",
            json!({"approval_id":key,"action":b.action}),
        )
        .await?;
    }
    let v = get(&mut tx, &u, &key).await?;
    tx.commit().await?;
    Ok(response(fresh, v))
}

pub(super) async fn decide(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(d): Json<Decision>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "approver", None, None).await?;
    let current = get(&mut tx, &u, &key).await?;
    if current["applicant"] == u.user
        || ((current["action"] == "bind_role" || current["action"] == "inspect_grant")
            && current["parameters"]["user_id"] == u.user)
    {
        return Err(Problem(403, "self_approval"));
    }
    let expected = version(&h, true)?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/approvals/{key}/decision"),
        (&d, expected),
        &key,
    )
    .await?
    .is_none()
    {
        same(current["version"].as_i64().unwrap(), expected)?;
        check(label(&d.reason, 512) && matches!(d.decision.as_str(), "approve" | "deny"))?;
        if current["state"] != "pending" {
            return Err(Problem(409, "invalid_state"));
        }
        if current["action"] == "remote_session" || current["action"] == "mfa_recovery" {
            let dual = current["parameters"]["dual_review"] == true;
            if dual && current["first_review"]["reviewer"] == u.user {
                return Err(Problem(403, "repeat_review"));
            }
            if d.decision == "approve" {
                if current["action"] == "mfa_recovery" {
                    check(a.totp.is_some() && d.identity_verified && u.session.is_some())?;
                } else {
                    let mut applicant = u.clone();
                    applicant.user = current["applicant"]
                        .as_str()
                        .ok_or(Problem(422, "invalid_scope"))?
                        .to_owned();
                    remote::validate(
                        &mut tx,
                        &applicant,
                        &current["targets"][0],
                        &current["parameters"],
                        false,
                    )
                    .await?;
                    teleport::verify(&a, &u.org, &current)?;
                    workbench::verify(&a, &u.org, &current)?;
                }
                if dual && current["first_review"].is_null() {
                    // Remain pending. The frozen scope and final reviewer are untouched.
                    sqlx::query("UPDATE ops.approvals SET version=version+1 WHERE org_id=$1 AND approval_id=$2")
                        .bind(&u.org).bind(&key).execute(&mut *tx).await?;
                    let evidence = json!({"reviewer":u.user,"reason":d.reason,"at":Utc::now()});
                    audit(
                        &mut tx,
                        &u,
                        current["targets"][0]["device_id"].as_str(),
                        "work_event",
                        json!({"approval_id":key,"kind":"first_review","result":evidence}),
                    )
                    .await?;
                    let v = get(&mut tx, &u, &key).await?;
                    tx.commit().await?;
                    return Ok(Json(v));
                }
                workbench::check_first(&mut tx, &u.org, &current).await?;
            }
        }
        sqlx::query("UPDATE ops.approvals SET reviewer=$3,state=$4,review_note=$5,version=version+1 WHERE org_id=$1 AND approval_id=$2")
            .bind(&u.org).bind(&key).bind(&u.user).bind(if d.decision=="approve"{"approved"}else{"denied"}).bind(&d.reason).execute(&mut *tx).await?;
        if d.decision == "approve" {
            if current["action"] == "mfa_recovery" || current["action"] == "inspect_grant" {
                check(a.totp.is_some() && u.session.is_some())?;
                access::apply(&mut tx, &u, &current, &key).await?;
            }
            super::release::on_approval(&mut tx, &u, &current, &key).await?;
        }
        if current["action"] == "mfa_recovery" {
            access::discard(&mut tx, &u.org, &key).await?;
        }
        if current["action"] == "remediation" {
            incidents::reviewed(&mut tx, &u, &key, &d.decision, &d.reason).await?;
            if d.decision == "approve" && !current["parameters"]["automatic"].is_null() {
                repair::enqueue(&mut tx, &u, &key, &current).await?;
            }
        }
        audit(
            &mut tx,
            &u,
            current["targets"][0]["device_id"].as_str(),
            "review",
            json!({"approval_id":key,"decision":d}),
        )
        .await?;
    }
    let v = get(&mut tx, &u, &key).await?;
    tx.commit().await?;
    Ok(Json(v))
}

pub(super) async fn revoke(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(r): Json<Reason>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    let current = get(&mut tx, &u, &key).await?;
    // Scoped auditors can inspect a remote session but cannot revoke one.
    if current["applicant"] != u.user {
        require(&mut tx, &u, "approver", None, None).await?;
    }
    check(label(&r.reason, 512))?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/approvals/{key}/revoke"),
        &r,
        &key,
    )
    .await?
    .is_none()
    {
        if current["consumed"] != false
            || !(current["state"] == "pending" || current["state"] == "approved")
        {
            return Err(Problem(409, "invalid_state"));
        }
        sqlx::query("UPDATE ops.approvals SET state='revoked',revocation_note=$3,version=version+1 WHERE org_id=$1 AND approval_id=$2")
            .bind(&u.org).bind(&key).bind(&r.reason).execute(&mut *tx).await?;
        if current["action"] == "remote_session"
            && current["parameters"]["inspection_level"].is_string()
        {
            let active=sqlx::query("UPDATE ops.work_rooms SET seen_at=NULL WHERE org_id=$1 AND approval_id=$2 AND seen_at IS NOT NULL")
                .bind(&u.org).bind(&key).execute(&mut *tx).await?;
            audit(&mut tx,&u,current["targets"][0]["device_id"].as_str(),"work_event",json!({"approval_id":key,"kind":"inspection_closed","result":{"revoked":true,"room_cleared":active.rows_affected()==1}})).await?;
        }
        if current["action"] == "mfa_recovery" {
            access::discard(&mut tx, &u.org, &key).await?;
        }
        if current["action"] == "remediation" {
            incidents::reviewed(&mut tx, &u, &key, "revoke", &r.reason).await?;
        }
        audit(
            &mut tx,
            &u,
            current["targets"][0]["device_id"].as_str(),
            "revoke_approval",
            json!({"approval_id":key,"reason":r.reason}),
        )
        .await?;
    }
    let v = get(&mut tx, &u, &key).await?;
    tx.commit().await?;
    Ok(Json(v))
}

// Caller holds the target lock and has rechecked the applicant's action and scope.
pub(super) async fn consume(
    tx: &mut Tx,
    u: &User,
    key: &str,
    action: &str,
    target: Option<(&str, i64)>,
    params: Value,
    result_id: &str,
) -> Api<()> {
    let current = get(tx, u, key).await?;
    if current["applicant"] != u.user
        || current["action"] != action
        || current["parameters"] != params
        || target.is_some_and(|(id, v)| {
            current["targets"][0]["device_id"] != id || current["targets"][0]["device_version"] != v
        })
    {
        return Err(Problem(403, "approval_mismatch"));
    }
    let result=sqlx::query("UPDATE ops.approval_items i SET consumed_at=now(),consumed_by=gen_random_uuid()::text
        FROM ops.approvals a WHERE a.org_id=$1 AND a.approval_id=$2 AND i.org_id=a.org_id AND i.approval_id=a.approval_id
        AND i.consumed_at IS NULL AND a.state='approved' AND a.redeem_by>clock_timestamp()
        AND ops.allowed(a.org_id,a.reviewer,'approver',NULL,NULL)
        AND (i.deployment_id IS NULL OR EXISTS(SELECT 1 FROM ops.deployments d WHERE d.org_id=i.org_id
            AND d.device_id=i.device_id AND d.deployment_id=i.deployment_id AND d.ended_at IS NULL))")
        .bind(&u.org).bind(key).execute(&mut **tx).await?;
    if result.rows_affected() != current["targets"].as_array().map_or(1, |a| a.len().max(1)) as u64
    {
        return Err(Problem(409, "approval_unavailable"));
    }
    // Persist the exact resource in the transaction that consumes this approval.
    sqlx::query("UPDATE ops.approvals SET result_id=$3 WHERE org_id=$1 AND approval_id=$2")
        .bind(&u.org)
        .bind(key)
        .bind(result_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
