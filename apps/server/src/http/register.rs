use super::*;

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Register {
    asset_code: String,
    name: String,
    group_id: String,
    owner_id: String,
    target: String,
    site: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}
pub(super) fn label(s: &str, len: usize) -> bool {
    !s.trim().is_empty() && !s.contains('\0') && s.chars().count() <= len
}
pub(super) async fn reserve(
    tx: &mut Transaction<'_, Postgres>,
    u: &User,
    headers: &HeaderMap,
    path: &str,
    body: impl Serialize,
    target: &str,
) -> Api<Option<String>> {
    let key = header(headers, "idempotency-key")?;
    let method = if path.starts_with("/devices/") && path.matches('/').count() == 2 {
        "PATCH"
    } else {
        "POST"
    };
    let fp = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&body).map_err(|_| Problem(400, "invalid_request"))?)
    );
    let inserted=sqlx::query("INSERT INTO ops.idempotency_keys VALUES ($1,$2,$7,$3,$4,$5,$6,now()+interval '1 day') ON CONFLICT DO NOTHING")
        .bind(&u.org).bind(&u.user).bind(path).bind(key).bind(&fp).bind(target).bind(method).execute(&mut **tx).await?;
    if inserted.rows_affected() > 0 {
        return Ok(None);
    }
    let (prior, resource): (String, String) = sqlx::query_as(
        "SELECT request_fingerprint,resource_path FROM ops.idempotency_keys
        WHERE org_id=$1 AND actor_id=$2 AND method=$5 AND path=$3 AND idem_key=$4",
    )
    .bind(&u.org)
    .bind(&u.user)
    .bind(path)
    .bind(key)
    .bind(method)
    .fetch_one(&mut **tx)
    .await?;
    if prior != fp {
        return Err(Problem(409, "idempotency_conflict"));
    }
    Ok(Some(resource.rsplit('/').next().unwrap().to_owned()))
}
pub(super) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    u: &User,
    device: Option<&str>,
    action: &str,
    mut details: Value,
) -> Api<()> {
    // Assignment shares the approval lock and transaction with the actual
    // operation. Timestamps can tie or move backwards during clock correction.
    if let (Some(dev), Some(key)) = (device, details["approval_id"].as_str()) {
        if matches!(
            action,
            "request_approval"
                | "review"
                | "revoke_approval"
                | "work_event"
                | "remote_event"
                | "remote_export"
        ) {
            let remote=sqlx::query("SELECT 1 FROM ops.approvals WHERE org_id=$1 AND approval_id=$2 AND action='remote_session' FOR UPDATE")
                .bind(&u.org).bind(key).fetch_optional(&mut **tx).await?;
            if remote.is_some() {
                let ordinal:i64=sqlx::query_scalar("SELECT coalesce(max((details->>'event_no')::bigint),0)+1 FROM ops.audit_log
                 WHERE org_id=$1 AND device_id=$2 AND details->>'approval_id'=$3 AND action IN ('request_approval','review','revoke_approval','work_event','remote_event','remote_export')")
                 .bind(&u.org).bind(dev).bind(key).fetch_one(&mut **tx).await?;
                details["event_no"] = json!(ordinal);
            }
        }
    }
    let outcome = if action == "work_event" && details["kind"] == "mfa_denied" {
        "denied"
    } else {
        "ok"
    };
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,$2,$3,$4,$7,$5,$6)")
        .bind(&u.org).bind(&u.user).bind(device).bind(action).bind(&u.trace).bind(details).bind(outcome).execute(&mut **tx).await?;
    Ok(())
}
pub(super) async fn create(
    State(app): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Register>,
) -> Api<Response> {
    if !label(&body.asset_code, 64)
        || !label(&body.name, 128)
        || !valid_id(&body.group_id)
        || !valid_id(&body.owner_id)
        || !matches!(
            body.target.as_str(),
            "linux_x86_64" | "linux_arm64" | "windows_x86_64"
        )
        || body.site.as_ref().is_some_and(|s| !label(s, 64))
        || body.tags.len() > 32
        || body.tags.iter().any(|t| !label(t, 64))
    {
        return Err(Problem(422, "invalid_device"));
    }
    let dev = format!("dev_{}", id());
    let mut tx = manage::begin(&app, &u).await?;
    manage::require(&mut tx, &u, "device_admin", Some(&body.group_id), None).await?;
    if let Some(old) = reserve(
        &mut tx,
        &u,
        &h,
        "/devices",
        &body,
        &format!("/devices/{dev}"),
    )
    .await?
    {
        tx.commit().await?;
        return Ok(Json(read::get_device(&app, &u, &old).await?).into_response());
    }
    sqlx::query("INSERT INTO ops.devices(device_id,org_id,group_id,owner_id,asset_code,name,site,tags,target)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(&dev).bind(&u.org).bind(body.group_id).bind(body.owner_id).bind(body.asset_code.trim())
        .bind(body.name).bind(body.site).bind(body.tags).bind(body.target).execute(&mut *tx).await?;
    audit(&mut tx, &u, Some(&dev), "register", json!({})).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(read::get_device(&app, &u, &dev).await?),
    )
        .into_response())
}
