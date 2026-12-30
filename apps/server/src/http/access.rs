//! Deployment-bound inspection eligibility and self-service authenticator replacement.
//! Every authority change serializes with the org policy and session transactions.
use super::{
    manage::{begin, check, require, Tx},
    register::{audit, label, reserve},
    *,
};
use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Removal {
    user_id: String,
    device_id: String,
    deployment_id: String,
    valid_until: DateTime<Utc>,
    reason: String,
}

fn unavailable() -> Problem {
    Problem(409, "access_changed")
}

pub(super) async fn list(
    State(app): State<App>,
    Extension(u): Extension<User>,
) -> Api<Json<Value>> {
    let mut tx = begin(&app, &u).await?;
    require(&mut tx, &u, "security_admin", None, None).await?;
    if app.totp.is_none() {
        return Err(Problem(403, "mfa_unavailable"));
    }
    let items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('user_id',c.user_id,'device_id',c.device_id,
        'deployment_id',c.deployment_id,'valid_until',c.valid_until,'current',d.ended_at IS NULL,
        'bound',f.enabled_at IS NOT NULL,'eligible',c.valid_until>now() AND d.ended_at IS NULL AND ops.visible_device(c.org_id,c.user_id,c.device_id))
        FROM ops.console_inspectors c JOIN ops.deployments d USING(org_id,device_id,deployment_id)
        LEFT JOIN ops.console_totp f ON (f.org_id,f.user_id)=(ops.console_home(c.org_id,c.user_id),c.user_id)
        WHERE c.org_id=$1 AND ops.visible_device(c.org_id,$2,c.device_id) ORDER BY c.valid_until DESC")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let backups:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('kind',k,'completed_at',completed_at,'status',
         CASE WHEN completed_at IS NULL THEN 'missing'
          WHEN completed_at>now()+interval '5 minutes' OR completed_at<now()-CASE WHEN k='drill' THEN interval '30 days' ELSE interval '36 hours' END THEN 'stale'
          ELSE 'ok' END)
         FROM unnest(ARRAY['database','sealed','drill']) k LEFT JOIN ops.console_backup_status b ON b.kind=k")
        .fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"items":items,"backups":backups})))
}

// Called both on submission and under the final review lock. Never silently
// change a pending renewal into a new grant after an explicit revocation.
pub(super) async fn scope(
    tx: &mut Tx,
    u: &User,
    target: &Value,
    user: &str,
    until: DateTime<Utc>,
) -> Api<Value> {
    require(tx, u, "security_admin", None, None).await?;
    let dev = remote::device_id(target)?;
    let dep = target["deployment_id"].as_str().ok_or_else(unavailable)?;
    check(valid_id(user))?;
    let ok:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ops.deployments r JOIN ops.devices d USING(org_id,device_id)
        WHERE d.org_id=$1 AND r.device_id=$2 AND r.deployment_id=$3 AND d.version=$4 AND d.state='enabled'
        AND r.ended_at IS NULL AND ops.visible_device($1,$5,$2) AND ops.visible_device($1,$6,$2)
        AND EXISTS(SELECT FROM ops.members m JOIN ops.console_credentials p USING(org_id,user_id)
            WHERE m.org_id=$1 AND m.user_id=$6 AND m.active))")
        .bind(&u.org).bind(dev).bind(dep).bind(target["device_version"].as_i64()).bind(&u.user).bind(user).fetch_one(&mut **tx).await?;
    if !ok {
        return Err(unavailable());
    }
    let prev: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT valid_until FROM ops.console_inspectors
        WHERE org_id=$1 AND device_id=$2 AND deployment_id=$3 AND user_id=$4",
    )
    .bind(&u.org)
    .bind(dev)
    .bind(dep)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    check(until > Utc::now() && prev.is_none_or(|v| until > v))?;
    Ok(json!({"user_id":user,"previous":prev}))
}

pub(super) async fn apply(tx: &mut Tx, u: &User, a: &Value, key: &str) -> Api<()> {
    let p = &a["parameters"];
    let user = p["user_id"].as_str().ok_or_else(unavailable)?;
    if a["action"] == "inspect_grant" {
        let t = &a["targets"][0];
        let applicant = User {
            user: a["applicant"].as_str().ok_or_else(unavailable)?.to_owned(),
            ..u.clone()
        };
        let until =
            serde_json::from_value(a["authorized_until"].clone()).map_err(|_| unavailable())?;
        if scope(tx, &applicant, t, user, until).await? != *p {
            return Err(unavailable());
        }
        sqlx::query(
            "INSERT INTO ops.console_inspectors(org_id,user_id,device_id,deployment_id,valid_until)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT(org_id,user_id,device_id,deployment_id)
            DO UPDATE SET valid_until=excluded.valid_until",
        )
        .bind(&u.org)
        .bind(user)
        .bind(t["device_id"].as_str())
        .bind(t["deployment_id"].as_str())
        .bind(until)
        .execute(&mut **tx)
        .await?;
        audit(
            tx,
            u,
            t["device_id"].as_str(),
            "inspection_granted",
            json!({"user_id":user,"approval_id":key,"until":until}),
        )
        .await?;
    } else {
        let credential = credential(tx, &u.org, user).await?;
        let n=sqlx::query("UPDATE ops.console_totp f SET sealed=r.sealed,last_step=r.confirmed_step,enabled_at=clock_timestamp()
            FROM ops.console_rebind r WHERE f.org_id=$1 AND f.user_id=$2 AND r.org_id=f.org_id AND r.user_id=f.user_id
            AND r.previous_factor=f.enabled_at AND r.request_id=$3 AND r.confirmed_step IS NOT NULL
            AND r.credential_tag=$4 AND r.expires_at>clock_timestamp()")
            .bind(&u.org).bind(user).bind(key).bind(auth::digest(&credential)).execute(&mut **tx).await?;
        if n.rows_affected() != 1 {
            return Err(unavailable());
        }
        sqlx::query("DELETE FROM ops.web_sessions WHERE org_id=$1 AND user_id=$2")
            .bind(&u.org)
            .bind(user)
            .execute(&mut **tx)
            .await?;
        close(tx, u, user, None, "个人验证器已更换").await?;
        audit(
            tx,
            u,
            None,
            "mfa_replaced",
            json!({"user_id":user,"approval_id":key}),
        )
        .await?;
    }
    let n=sqlx::query("UPDATE ops.approval_items i SET consumed_at=clock_timestamp(),consumed_by=gen_random_uuid()::text
       FROM ops.approvals a WHERE a.org_id=$1 AND a.approval_id=$2 AND a.org_id=i.org_id AND a.approval_id=i.approval_id
       AND i.consumed_at IS NULL AND a.state='approved' AND a.redeem_by>clock_timestamp()")
       .bind(&u.org).bind(key).execute(&mut **tx).await?;
    if n.rows_affected() != 1 {
        return Err(unavailable());
    }
    Ok(())
}

pub(super) async fn close(
    tx: &mut Tx,
    u: &User,
    user: &str,
    target: Option<(&str, &str)>,
    reason: &str,
) -> Api<()> {
    let sessions:Vec<(String,String)>=sqlx::query_as("UPDATE ops.approvals SET state='revoked',revocation_note=$3,version=version+1
        WHERE org_id=$1 AND applicant=$2 AND action='remote_session' AND scope->'parameters' ? 'inspection_level'
        AND state IN ('pending','approved') AND redeem_by>now()
        AND ($4::text IS NULL OR (scope#>>'{targets,0,device_id}'=$4 AND scope#>>'{targets,0,deployment_id}'=$5))
        RETURNING approval_id::text,scope#>>'{targets,0,device_id}'")
        .bind(&u.org).bind(user).bind(reason).bind(target.map(|x|x.0)).bind(target.map(|x|x.1)).fetch_all(&mut **tx).await?;
    for (key, dev) in sessions {
        let active=sqlx::query("UPDATE ops.work_rooms SET seen_at=NULL WHERE org_id=$1 AND approval_id=$2 AND seen_at IS NOT NULL")
            .bind(&u.org).bind(&key).execute(&mut **tx).await?;
        audit(tx,u,Some(&dev),"work_event",json!({"approval_id":key,"kind":"inspection_closed","result":{"room_cleared":active.rows_affected()==1,"revoked":true}})).await?;
        audit(
            tx,
            u,
            Some(&dev),
            "revoke_approval",
            json!({"approval_id":key,"reason":reason}),
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn remove(
    State(app): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<Removal>,
) -> Api<Json<Value>> {
    let mut tx = begin(&app, &u).await?;
    require(&mut tx, &u, "security_admin", None, None).await?;
    manage::device(&mut tx, &u, &b.device_id, "read").await?;
    check(label(&b.reason, 512) && app.totp.is_some())?;
    if reserve(&mut tx, &u, &h, "/inspection-access", &b, &b.device_id)
        .await?
        .is_none()
    {
        let n=sqlx::query("DELETE FROM ops.console_inspectors WHERE org_id=$1 AND user_id=$2 AND device_id=$3 AND deployment_id=$4 AND valid_until=$5")
            .bind(&u.org).bind(&b.user_id).bind(&b.device_id).bind(&b.deployment_id).bind(b.valid_until).execute(&mut *tx).await?;
        if n.rows_affected() != 1 {
            return Err(unavailable());
        }
        close(
            &mut tx,
            &u,
            &b.user_id,
            Some((&b.device_id, &b.deployment_id)),
            &b.reason,
        )
        .await?;
        let cancelled:Vec<String>=sqlx::query_scalar("UPDATE ops.approvals SET state='revoked',revocation_note=$5,version=version+1
           WHERE org_id=$1 AND action='inspect_grant' AND state='pending' AND scope#>>'{parameters,user_id}'=$2
           AND scope#>>'{targets,0,device_id}'=$3 AND scope#>>'{targets,0,deployment_id}'=$4 RETURNING approval_id::text")
           .bind(&u.org).bind(&b.user_id).bind(&b.device_id).bind(&b.deployment_id).bind(&b.reason).fetch_all(&mut *tx).await?;
        audit(&mut tx,&u,Some(&b.device_id),"inspection_removed",json!({"user_id":b.user_id,"deployment_id":b.deployment_id,"reason":b.reason,"cancelled":cancelled})).await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"removed":true})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recovery {
    org_id: String,
    user_id: String,
    password: String,
    // Kept in the initiating page only. Never store this proof in an approval.
    proof: String,
    code: Option<String>,
}

async fn credential(tx: &mut Tx, org: &str, user: &str) -> Api<String> {
    sqlx::query_scalar("SELECT p.phc FROM ops.passwords p JOIN ops.members m USING(org_id,user_id)
       WHERE p.org_id=$1 AND p.user_id=$2 AND m.active AND EXISTS(SELECT 1 FROM ops.current_bindings b WHERE b.org_id=p.org_id AND b.user_id=p.user_id) FOR SHARE OF p,m")
       .bind(org).bind(user).fetch_optional(&mut **tx).await?.ok_or_else(unavailable)
}

// The claim does not create a login. Neither a password nor control of the
// proposed authenticator alone can retire the current one.
pub(super) async fn recovery(
    State(app): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    h: HeaderMap,
    Json(b): Json<Recovery>,
) -> Api<Json<Value>> {
    auth::check_origin(&app, &h)?;
    let k = app.totp.as_ref().ok_or(Problem(403, "mfa_unavailable"))?;
    let org = &b.org_id;
    let user = &b.user_id;
    let invalid = || Problem(403, "recovery_invalid");
    check(
        valid_id(org)
            && valid_id(user)
            && b.proof.len() == 64
            && b.proof.bytes().all(|c| c.is_ascii_hexdigit())
            && b.password.len() <= 1024,
    )?;
    auth::password_limit(&app, org, user).await?;
    let phc:Option<String>=sqlx::query_scalar("SELECT phc FROM ops.passwords JOIN ops.members USING(org_id,user_id)
        JOIN ops.console_totp f USING(org_id,user_id) WHERE org_id=$1 AND user_id=$2 AND active AND f.enabled_at IS NOT NULL AND EXISTS (SELECT FROM ops.console_org_state WHERE org_id=$1 AND enabled)")
        .bind(org).bind(user).fetch_optional(&app.db).await?;
    if !auth::password_ok(&app, phc.clone(), b.password).await? {
        return Err(invalid());
    }
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(org)
        .fetch_one(&mut *tx)
        .await?;
    let password = credential(&mut tx, org, user).await?;
    if Some(&password) != phc.as_ref() {
        return Err(invalid());
    }
    let u = User {
        org: org.clone(),
        user: user.clone(),
        trace,
        roles: vec![],
        grants: Value::Null,
        session: None,
        policy: 0,
    };
    let tag = auth::digest(&password);
    let key = auth::digest(&format!("rebind:{org}:{user}:{}", b.proof));
    let result = if let Some(code) = b.code {
        let mut sealed:Vec<u8>=sqlx::query_scalar("SELECT r.sealed FROM ops.console_rebind r JOIN ops.console_totp f USING(org_id,user_id)
            WHERE r.org_id=$1 AND r.user_id=$2 AND r.request_id=$3 AND r.expires_at>clock_timestamp() AND r.credential_tag=$4
            AND r.previous_factor=f.enabled_at AND r.confirmed_step IS NULL FOR UPDATE OF r")
            .bind(org).bind(user).bind(&key).bind(&tag).fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
        let secret = k.open(&format!("{org}:{user}"), &mut sealed)?;
        let step = mfa::accepted_step(secret, &code, Utc::now().timestamp(), None)?;
        let end:DateTime<Utc>=sqlx::query_scalar("UPDATE ops.console_rebind SET confirmed_step=$2,expires_at=clock_timestamp()+interval '1 hour'
           WHERE request_id=$1 RETURNING expires_at").bind(&key).bind(step).fetch_one(&mut *tx).await?;
        let ticket = format!("MFA-{}", &key[..12]);
        sqlx::query("INSERT INTO ops.approvals(org_id,approval_id,applicant,action,scope,ticket,reason,state,redeem_by,authorized_until)
           VALUES($1,$2,$3,'mfa_recovery',$4,$5,'本人申请更换丢失的验证器，须线下核对本人和申请编号','pending',$6,$6)")
           .bind(org).bind(&key).bind(user).bind(json!({"targets":[],"parameters":{"user_id":user,"dual_review":true}}))
           .bind(&ticket).bind(end).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO ops.approval_items(org_id,approval_id,item_id) VALUES($1,$2,$3)")
            .bind(org)
            .bind(&key)
            .bind(id())
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            &u,
            None,
            "request_approval",
            json!({"approval_id":key,"action":"mfa_recovery"}),
        )
        .await?;
        json!({"approval_id":key,"ticket":ticket,"redeem_by":end})
    } else {
        let (sealed, display) = mfa::draft(&app, org, user)?;
        let n=sqlx::query("INSERT INTO ops.console_rebind AS r(org_id,user_id,request_id,sealed,previous_factor,credential_tag,expires_at)
           SELECT org_id,user_id,$3,$4,enabled_at,$5,clock_timestamp()+interval '5 minutes'
           FROM ops.console_totp WHERE org_id=$1 AND user_id=$2 AND enabled_at IS NOT NULL
           ON CONFLICT(org_id,user_id) DO UPDATE SET request_id=$3,sealed=$4,previous_factor=excluded.previous_factor,
           credential_tag=$5,expires_at=excluded.expires_at,confirmed_step=NULL
           WHERE r.expires_at<=clock_timestamp() OR r.confirmed_step IS NULL")
           .bind(org).bind(user).bind(&key).bind(sealed).bind(tag).execute(&mut *tx).await?;
        if n.rows_affected() != 1 {
            return Err(Problem(409, "recovery_pending"));
        }
        audit(&mut tx, &u, None, "mfa_replacement_started", json!({})).await?;
        display
    };
    tx.commit().await?;
    Ok(Json(result))
}

pub(super) async fn discard(tx: &mut Tx, org: &str, key: &str) -> Api<()> {
    sqlx::query("DELETE FROM ops.console_rebind WHERE org_id=$1 AND request_id=$2")
        .bind(org)
        .bind(key)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
