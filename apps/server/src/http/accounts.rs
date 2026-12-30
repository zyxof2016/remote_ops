//! Organization-scoped accounts. A password is chosen by the recipient only.
use super::{
    manage::{begin, check, require, Tx},
    register::{audit, label, reserve},
    *,
};
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::Path;
use serde::Serialize;

async fn admin(a: &App, u: &User) -> Api<Tx> {
    let mut tx = begin(a, u).await?;
    require(&mut tx, u, "security_admin", None, None).await?;
    Ok(tx)
}
async fn initialized(tx: &mut Tx, org: &str) -> Api<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.role_bindings WHERE org_id=$1 AND role='approver' AND scope='org')")
       .bind(org).fetch_one(&mut **tx).await?)
}
pub(super) async fn list(State(a): State<App>, Extension(u): Extension<User>) -> Api<Json<Value>> {
    let mut tx = admin(&a, &u).await?;
    let items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('user_id',m.user_id,'display_name',display_name,
        'revision',revision,'active',active,'activated',p.user_id IS NOT NULL,'linked',coalesce(p.home_org<>m.org_id,false),'invited_until',i.expires_at,
        'roles',ARRAY(SELECT DISTINCT role FROM ops.current_bindings b WHERE b.org_id=m.org_id AND b.user_id=m.user_id ORDER BY role),
        'approver_until',(SELECT max(valid_until) FROM ops.current_bindings b WHERE b.org_id=m.org_id AND b.user_id=m.user_id AND role='approver' AND scope='org'),
        'sessions',(SELECT count(*) FROM ops.web_sessions s WHERE s.org_id=m.org_id AND s.user_id=m.user_id AND idle_until>now() AND expires_at>now()))
        FROM ops.members m LEFT JOIN ops.console_credentials p USING(org_id,user_id) LEFT JOIN ops.user_invitations i USING(org_id,user_id)
        WHERE m.org_id=$1 ORDER BY m.user_id").bind(&u.org).fetch_all(&mut *tx).await?;
    let initialized = initialized(&mut tx, &u.org).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"items":items,"initialized":initialized,"enterprise":a.provider.is_some()}),
    ))
}
async fn invite(tx: &mut Tx, org: &str, user: &str) -> Api<Value> {
    let code = format!("{}{}", id(), id());
    let expires:chrono::DateTime<chrono::Utc>=sqlx::query_scalar("INSERT INTO ops.user_invitations VALUES($1,$2,$3,now()+interval '24 hours')
        ON CONFLICT(org_id,user_id) DO UPDATE SET digest=EXCLUDED.digest,expires_at=EXCLUDED.expires_at RETURNING expires_at")
        .bind(org).bind(user).bind(auth::digest(&code)).fetch_one(&mut **tx).await?;
    Ok(json!({"org_id":org,"user_id":user,"invitation":code,"expires_at":expires}))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewUser {
    user_id: String,
    display_name: String,
    first_approver: bool,
    reason: String,
}
pub(super) async fn create(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<NewUser>,
) -> Api<Json<Value>> {
    let mut tx = admin(&a, &u).await?;
    check(
        valid_id(&b.user_id)
            && b.user_id != u.user
            && label(&b.display_name, 80)
            && label(&b.reason, 512),
    )?;
    if reserve(&mut tx, &u, &h, "/users", &b, &b.user_id)
        .await?
        .is_some()
    {
        return Err(Problem(409, "invitation_processed"));
    }
    if b.first_approver && initialized(&mut tx, &u.org).await? {
        return Err(Problem(409, "already_initialized"));
    }
    sqlx::query("INSERT INTO ops.members(org_id,user_id,display_name) VALUES ($1,$2,$3)")
        .bind(&u.org)
        .bind(&b.user_id)
        .bind(&b.display_name)
        .execute(&mut *tx)
        .await?;
    if b.first_approver {
        sqlx::query("INSERT INTO ops.role_bindings(org_id,binding_id,user_id,role,scope,granted_by,valid_from,valid_until)
            VALUES($1,$2,$3,'approver','org',$4,now(),now()+interval '365 days')").bind(&u.org).bind(id()).bind(&b.user_id).bind(&u.user).execute(&mut *tx).await?;
    }
    let result = if a.provider.is_none() {
        invite(&mut tx, &u.org, &b.user_id).await?
    } else {
        json!({"user_id":b.user_id})
    };
    audit(
        &mut tx,
        &u,
        None,
        if b.first_approver {
            "initialize_approver"
        } else {
            "create_user"
        },
        json!(b),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(result))
}

// Count independent, currently usable replacements, including the selected binding's scope.
pub(super) async fn protect(
    tx: &mut Tx,
    u: &User,
    user: Option<&str>,
    binding: Option<&str>,
) -> Api<()> {
    let unsafe_change:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.current_bindings b WHERE b.org_id=$1 AND b.scope='org'
        AND b.role IN ('security_admin','approver') AND (b.user_id=$2 OR b.binding_id=$3)
        AND NOT EXISTS (SELECT FROM ops.current_bindings c WHERE c.org_id=b.org_id AND c.scope='org' AND c.role=b.role
        AND c.user_id IS DISTINCT FROM $2 AND c.binding_id IS DISTINCT FROM $3
        AND NOT EXISTS(SELECT FROM ops.user_invitations i WHERE i.org_id=c.org_id AND i.user_id=c.user_id)))")
        .bind(&u.org).bind(user).bind(binding).fetch_one(&mut **tx).await?;
    if unsafe_change {
        return Err(Problem(409, "last_authority"));
    }
    Ok(())
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    action: String,
    reason: String,
    display_name: Option<String>,
}
pub(super) async fn update(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(user): Path<String>,
    h: HeaderMap,
    Json(b): Json<Change>,
) -> Api<Json<Value>> {
    let mut tx = admin(&a, &u).await?;
    check(valid_id(&user) && label(&b.reason, 512) && (user != u.user || b.action == "rename"))?;
    let expected = manage::version(&h, true)?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/users/{user}"),
        (&b, expected),
        &user,
    )
    .await?
    .is_some()
    {
        return Err(Problem(409, "invitation_processed"));
    }
    let (rev, active): (i64, bool) = sqlx::query_as(
        "SELECT revision,active FROM ops.members WHERE org_id=$1 AND user_id=$2 FOR UPDATE",
    )
    .bind(&u.org)
    .bind(&user)
    .fetch_one(&mut *tx)
    .await?;
    manage::same(rev, expected)?;
    let mut result = json!({"user_id":user});
    let mut enabled = active;
    match b.action.as_str() {
        "rename" => check(b.display_name.as_ref().is_some_and(|n| label(n, 80)))?,
        "disable" if active => {
            protect(&mut tx, &u, Some(&user), None).await?;
            enabled = false;
            sqlx::query("DELETE FROM ops.user_invitations WHERE org_id=$1 AND user_id=$2")
                .bind(&u.org)
                .bind(&user)
                .execute(&mut *tx)
                .await?;
        }
        "enable" if !active => enabled = true,
        "logout" => {
            sqlx::query("DELETE FROM ops.web_sessions WHERE org_id=$1 AND user_id=$2")
                .bind(&u.org)
                .bind(&user)
                .execute(&mut *tx)
                .await?;
        }
        "invite" if active && a.provider.is_none() => {
            if organizations::shared(&mut tx, &u.org, &user).await? {
                return Err(Problem(403, "shared_account"));
            }
            let sensitive:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.role_bindings b JOIN ops.passwords p USING(org_id,user_id)
                WHERE b.org_id=$1 AND b.user_id=$2 AND b.revoked_at IS NULL AND b.valid_until>now() AND b.role IN ('security_admin','approver'))")
                .bind(&u.org).bind(&user).fetch_one(&mut *tx).await?;
            if sensitive {
                return Err(Problem(403, "protected_password"));
            }
            sqlx::query("DELETE FROM ops.passwords WHERE org_id=$1 AND user_id=$2")
                .bind(&u.org)
                .bind(&user)
                .execute(&mut *tx)
                .await?;
            result = invite(&mut tx, &u.org, &user).await?;
        }
        _ => return Err(Problem(422, "invalid_state")),
    }
    sqlx::query("UPDATE ops.members SET revision=revision+1,active=$3,display_name=coalesce($4,display_name) WHERE org_id=$1 AND user_id=$2")
        .bind(&u.org).bind(&user).bind(enabled).bind(if b.action=="rename"{b.display_name.as_ref()}else{None}).execute(&mut *tx).await?;
    audit(
        &mut tx,
        &u,
        None,
        "manage_user",
        json!({"user_id":user,"change":b}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Activation {
    org_id: Option<String>,
    user_id: String,
    invitation: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Password {
    current: String,
    password: String,
}
const INVALID: Problem = Problem(422, "invalid_invitation");
async fn hash(a: &App, value: String, prior: Option<(String, String)>) -> Api<String> {
    check(
        value.chars().count() >= 14 && value.len() <= 1024 && !value.chars().any(char::is_control),
    )?;
    let slot = a
        .passwords
        .clone()
        .try_acquire_owned()
        .map_err(|_| Problem(429, "too_many_attempts"))?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let argon = Argon2::default();
        if let Some((current, stored)) = prior {
            if current == value
                || !PasswordHash::new(&stored)
                    .is_ok_and(|old| argon.verify_password(current.as_bytes(), &old).is_ok())
            {
                return Err(Problem(422, "invalid_current_password"));
            }
        }
        let failed = Problem(503, "dependency_unavailable");
        let salt = SaltString::encode_b64(id().as_bytes()).map_err(|_| failed)?;
        Ok(argon
            .hash_password(value.as_bytes(), &salt)
            .map_err(|_| Problem(503, "dependency_unavailable"))?
            .to_string())
    })
    .await
    .map_err(|_| Problem(503, "dependency_unavailable"))?
}
pub(super) async fn activate(
    State(a): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    h: HeaderMap,
    Json(b): Json<Activation>,
) -> Api<Json<Value>> {
    auth::check_origin(&a, &h)?;
    if a.provider.is_some() || b.invitation.len() != 64 || !valid_id(&b.user_id) {
        return Err(INVALID);
    }
    let digest = auth::digest(&b.invitation);
    let org: String = sqlx::query_scalar(
        "SELECT org_id::text FROM ops.user_invitations
        WHERE digest=$1 AND user_id=$2 AND expires_at>now()",
    )
    .bind(&digest)
    .bind(&b.user_id)
    .fetch_optional(&a.db)
    .await?
    .ok_or(INVALID)?;
    if b.org_id.as_ref().is_some_and(|expected| expected != &org) {
        return Err(INVALID);
    }
    let phc = hash(&a, b.password, None).await?;
    let mut tx = a.db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(&org)
        .execute(&mut *tx)
        .await?;
    let n=sqlx::query("UPDATE ops.members m SET revision=revision+1 FROM ops.user_invitations i WHERE m.org_id=$1 AND m.user_id=$2 AND m.active
        AND m.org_id=i.org_id AND m.user_id=i.user_id AND i.digest=$3 AND i.expires_at>clock_timestamp()")
        .bind(&org).bind(&b.user_id).bind(&digest).execute(&mut *tx).await?;
    if n.rows_affected() != 1 {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO ops.passwords VALUES ($1,$2,$3)")
        .bind(&org)
        .bind(&b.user_id)
        .bind(phc)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details) VALUES ($1,gen_random_uuid()::text,$2,'activate_user','ok',$3,'{}')")
        .bind(&org).bind(&b.user_id).bind(trace).execute(&mut *tx).await?;
    let granted: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM ops.current_bindings WHERE org_id=$1 AND user_id=$2)",
    )
    .bind(&org)
    .bind(&b.user_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"granted":granted})))
}
pub(super) async fn password(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Json(b): Json<Password>,
) -> Api<Json<Value>> {
    check(a.provider.is_none() && u.session.is_some() && b.current.len() <= 1024)?;
    if organizations::linked(&a, &u).await? {
        return Err(Problem(403, "home_required"));
    }
    let old: String =
        sqlx::query_scalar("SELECT phc FROM ops.passwords WHERE org_id=$1 AND user_id=$2")
            .bind(&u.org)
            .bind(&u.user)
            .fetch_one(&a.db)
            .await?;
    let phc = hash(&a, b.password, Some((b.current, old.clone()))).await?;
    let mut tx = begin(&a, &u).await?;
    let result =
        sqlx::query("UPDATE ops.passwords SET phc=$3 WHERE org_id=$1 AND user_id=$2 AND phc=$4")
            .bind(&u.org)
            .bind(&u.user)
            .bind(phc)
            .bind(old)
            .execute(&mut *tx)
            .await?;
    check(result.rows_affected() == 1)?;
    audit(&mut tx, &u, None, "change_password", json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({"changed":true})))
}
