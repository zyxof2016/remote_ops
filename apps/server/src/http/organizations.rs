//! Control-plane authority does not imply a membership or an asset grant.
//! The only common credential is the existing account in its home organization.
use super::{
    manage::{begin, check, require, same, Tx},
    register::{audit, label, reserve},
    *,
};
use serde::Serialize;

const DENIED: Problem = Problem(403, "forbidden");
pub(super) async fn home(tx: &mut Tx, org: &str, user: &str) -> Api<String> {
    Ok(sqlx::query_scalar("SELECT ops.console_home($1,$2)")
        .bind(org)
        .bind(user)
        .fetch_one(&mut **tx)
        .await?)
}
pub(super) async fn linked(app: &App, u: &User) -> Api<bool> {
    Ok(sqlx::query_scalar("SELECT ops.console_home($1,$2)<>$1")
        .bind(&u.org)
        .bind(&u.user)
        .fetch_one(&app.db)
        .await?)
}
pub(super) async fn shared(tx: &mut Tx, org: &str, user: &str) -> Api<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.console_links WHERE user_id=$2 AND (org_id=$1 OR home_org=$1))
        OR EXISTS(SELECT FROM ops.console_accounts a JOIN ops.console_platform_admins p USING(account_id)
        WHERE home_org=$1 AND user_id=$2 AND p.revoked_at IS NULL AND p.valid_until>now())")
        .bind(org).bind(user).fetch_one(&mut **tx).await?)
}
pub(super) async fn factor_locked(tx: &mut Tx, u: &User) -> Api<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.console_identities i
        JOIN ops.console_org_state s USING(org_id) JOIN ops.console_login_policy p USING(org_id)
        WHERE i.home_org=ops.console_home($1,$2) AND i.user_id=$2 AND s.enabled AND p.required
        AND (i.org_id=$1 OR EXISTS(SELECT FROM ops.current_bindings b WHERE b.org_id=i.org_id AND b.user_id=$2)))
        OR EXISTS(SELECT FROM ops.console_accounts a JOIN ops.console_platform_admins p USING(account_id)
        WHERE a.home_org=ops.console_home($1,$2) AND a.user_id=$2 AND p.revoked_at IS NULL AND p.valid_until>now())")
        .bind(&u.org).bind(&u.user).fetch_one(&mut **tx).await?)
}
fn local(a: &App, u: &User) -> Api<()> {
    if a.provider.is_some() || u.session.is_none() {
        return Err(DENIED);
    }
    Ok(())
}
async fn platform(tx: &mut Tx, u: &User) -> Api<Option<chrono::DateTime<chrono::Utc>>> {
    Ok(sqlx::query_scalar("SELECT least(p.valid_until,b.valid_until) FROM ops.console_accounts a JOIN ops.console_platform_admins p USING(account_id)
        JOIN ops.current_bindings b ON b.org_id=a.home_org AND b.user_id=a.user_id AND b.role='security_admin' AND b.scope='org'
        WHERE a.home_org=$1 AND a.user_id=$2 AND p.revoked_at IS NULL AND p.valid_until>clock_timestamp()
        ORDER BY b.valid_until DESC LIMIT 1")
        .bind(&u.org).bind(&u.user).fetch_optional(&mut **tx).await?)
}
pub(super) async fn list(
    State(app): State<App>,
    Extension(u): Extension<User>,
) -> Api<Json<Value>> {
    local(&app, &u)?;
    let mut tx = begin(&app, &u).await?;
    let (account,root):(String,String)=sqlx::query_as("SELECT account_id,home_org::text FROM ops.console_credentials WHERE org_id=$1 AND user_id=$2")
        .bind(&u.org).bind(&u.user).fetch_one(&mut *tx).await?;
    let until = if app.totp.is_some() && mfa::enabled(&mut tx, &u.org, &u.user).await? {
        platform(&mut tx, &u).await?
    } else {
        None
    };
    let items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('org_id',o.org_id,'name',o.name,
        'enabled',s.enabled,'revision',s.revision,'required',coalesce(p.required,false),
        'member',EXISTS(SELECT FROM ops.console_credentials c JOIN ops.current_bindings b USING(org_id,user_id)
             WHERE c.org_id=o.org_id AND c.account_id=$1))
        FROM ops.organizations o JOIN ops.console_org_state s USING(org_id)
        LEFT JOIN ops.console_login_policy p USING(org_id)
        WHERE $2 OR EXISTS(SELECT FROM ops.console_credentials c JOIN ops.current_bindings b USING(org_id,user_id)
             WHERE c.org_id=o.org_id AND c.account_id=$1)
        ORDER BY (o.org_id=$3) DESC,o.org_id")
        .bind(&account).bind(until.is_some()).bind(&u.org).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"account_id":account,"home_org":root,"platform_until":until,"items":items}),
    ))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    action: String,
    org_id: String,
    name: Option<String>,
    revision: Option<i64>,
    account_id: Option<String>,
    user_id: Option<String>,
    reason: String,
    #[serde(skip_serializing)]
    code: String,
}

async fn step(tx: &mut Tx, app: &App, u: &User, code: &str) -> Api<()> {
    mfa::consume(tx, app, &u.org, &u.user, code, None).await
}

async fn attach(tx: &mut Tx, org: &str, user: &str, account: &str, admin: bool) -> Api<()> {
    check(valid_id(user) && account.len() == 32)?;
    let (root,name):(String,String)=sqlx::query_as("SELECT c.home_org::text,m.display_name
        FROM ops.console_credentials c JOIN ops.members m USING(org_id,user_id)
        WHERE c.account_id=$1 AND c.user_id=$2 AND c.home_org=c.org_id AND m.active
        AND EXISTS(SELECT FROM ops.current_bindings b WHERE b.org_id=c.org_id AND b.user_id=c.user_id)
        FOR SHARE OF m").bind(account).bind(user).fetch_optional(&mut **tx).await?.ok_or(Problem(404,"account_unavailable"))?;
    if admin && !mfa::enabled(tx, &root, user).await? {
        return Err(Problem(409, "owner_mfa"));
    }
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT FROM ops.members WHERE org_id=$1 AND user_id=$2)",
    )
    .bind(org)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?
    {
        return Err(Problem(409, "member_collision"));
    }
    sqlx::query("INSERT INTO ops.members(org_id,user_id,display_name) VALUES($1,$2,$3)")
        .bind(org)
        .bind(user)
        .bind(name)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO ops.console_links(org_id,user_id,home_org) VALUES($1,$2,$3)")
        .bind(org)
        .bind(user)
        .bind(root)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
async fn grant_first(tx: &mut Tx, org: &str, user: &str, role: &str, issuer: &str) -> Api<()> {
    sqlx::query("INSERT INTO ops.role_bindings(org_id,binding_id,user_id,role,scope,granted_by,valid_from,valid_until)
        VALUES($1,$2,$3,$4,'org',$5,now(),now()+interval '1 year')")
        .bind(org).bind(id()).bind(user).bind(role).bind(issuer).execute(&mut **tx).await?;
    Ok(())
}

pub(super) async fn change(
    State(app): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<Change>,
) -> Api<Json<Value>> {
    local(&app, &u)?;
    mfa::limit(&app, &u).await?;
    check(valid_id(&b.org_id) && label(&b.reason, 512))?;
    let mut tx = begin(&app, &u).await?;
    platform(&mut tx, &u).await?.ok_or(DENIED)?;
    if reserve(&mut tx, &u, &h, "/organizations", &b, &b.org_id)
        .await?
        .is_some()
    {
        return Ok(Json(json!({"org_id":b.org_id,"replayed":true})));
    }
    let name = b.name.as_deref().unwrap_or("").trim();
    let target = &b.org_id;
    step(&mut tx, &app, &u, &b.code).await?;
    let mut ended = 0;
    if b.action == "create" {
        let owner = b
            .user_id
            .as_deref()
            .ok_or(Problem(400, "invalid_request"))?;
        check(label(name, 80) && b.revision.is_none())?;
        sqlx::query("INSERT INTO ops.organizations(org_id,name) VALUES($1,$2)")
            .bind(target)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        attach(
            &mut tx,
            target,
            owner,
            b.account_id.as_deref().unwrap_or(""),
            true,
        )
        .await?;
        // Only the new, empty organization can bootstrap this first role.
        grant_first(&mut tx, target, owner, "security_admin", owner).await?;
        sqlx::query(
            "INSERT INTO ops.device_groups(org_id,group_id,name) VALUES($1,'default','默认分组')",
        )
        .bind(target)
        .execute(&mut *tx)
        .await?;
        sqlx::query(r#"INSERT INTO ops.alert_rules VALUES ($1,'cpu_high',1,'active','{"metric":"cpu_pct","min":90,"recover_max":75}'),
            ($1,'service_down',1,'active','{"health":"unhealthy"}')"#).bind(target).execute(&mut *tx).await?;
        sqlx::query(
            "INSERT INTO ops.console_login_policy(org_id,required,version) VALUES($1,true,1)",
        )
        .bind(target)
        .execute(&mut *tx)
        .await?;
    } else {
        check(b.account_id.is_none() && b.user_id.is_none())?;
        auth::lock_org(&mut tx, target).await?;
        let (revision, enabled): (i64, bool) = sqlx::query_as(
            "SELECT revision,enabled FROM ops.console_org_state WHERE org_id=$1 FOR UPDATE",
        )
        .bind(target)
        .fetch_one(&mut *tx)
        .await?;
        same(revision, b.revision.ok_or(Problem(400, "invalid_request"))?)?;
        match b.action.as_str() {
            "rename" => {
                check(label(name, 80))?;
                sqlx::query("UPDATE ops.organizations SET name=$2 WHERE org_id=$1")
                    .bind(target)
                    .bind(name)
                    .execute(&mut *tx)
                    .await?;
            }
            "disable" if enabled => {
                if *target==u.org || sqlx::query_scalar::<_,bool>("SELECT
                   EXISTS(SELECT FROM ops.devices WHERE org_id=$1 AND state<>'retired')
                   OR EXISTS(SELECT FROM ops.approvals WHERE org_id=$1 AND state IN ('pending','approved') AND redeem_by>now())
                   OR EXISTS(SELECT FROM ops.console_accounts a JOIN ops.console_platform_admins p USING(account_id)
                       WHERE a.home_org=$1 AND p.revoked_at IS NULL AND p.valid_until>now())
                   OR EXISTS(SELECT FROM ops.console_links l JOIN ops.console_org_state s USING(org_id)
                       WHERE l.home_org=$1 AND s.enabled)")
                    .bind(target).fetch_one(&mut *tx).await? {return Err(Problem(409,"organization_in_use"))}
                ended = sqlx::query("DELETE FROM ops.web_sessions WHERE org_id=$1")
                    .bind(target)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            }
            "enable" if !enabled => {}
            _ => return Err(Problem(409, "invalid_state")),
        }
        sqlx::query(
            "UPDATE ops.console_org_state SET revision=revision+1,enabled=$2 WHERE org_id=$1",
        )
        .bind(target)
        .bind(match b.action.as_str() {
            "disable" => false,
            "enable" => true,
            _ => enabled,
        })
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE ops.organizations SET policy_version=policy_version+1 WHERE org_id=$1")
            .bind(target)
            .execute(&mut *tx)
            .await?;
    }
    let details = json!({"org_id":target,"action":b.action,"operator_org":u.org,"operator":u.user,"name":b.name,"first_admin":b.user_id,"reason":b.reason,"ended_sessions":ended});
    audit(&mut tx, &u, None, "organization_change", details.clone()).await?;
    if *target != u.org {
        sqlx::query(
            "INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,'platform','organization_change','ok',$2,$3)",
        )
        .bind(target)
        .bind(&u.trace)
        .bind(details)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"org_id":target,"ended_sessions":ended})))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Link {
    account_id: String,
    user_id: String,
    reason: String,
    first_approver: bool,
    #[serde(skip_serializing)]
    code: String,
}

pub(super) async fn link(
    State(app): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<Link>,
) -> Api<Json<Value>> {
    local(&app, &u)?;
    mfa::limit(&app, &u).await?;
    check(label(&b.reason, 512) && b.user_id != u.user)?;
    let mut tx = begin(&app, &u).await?;
    require(&mut tx, &u, "security_admin", None, None).await?;
    if reserve(&mut tx, &u, &h, "/organizations/members", &b, &b.user_id)
        .await?
        .is_some()
    {
        return Ok(Json(json!({"user_id":b.user_id,"replayed":true})));
    }
    step(&mut tx, &app, &u, &b.code).await?;
    attach(&mut tx, &u.org, &b.user_id, &b.account_id, false).await?;
    if b.first_approver {
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM ops.role_bindings WHERE org_id=$1 AND role='approver' AND scope='org')")
            .bind(&u.org).fetch_one(&mut *tx).await? {return Err(Problem(409,"already_initialized"))}
        grant_first(&mut tx, &u.org, &b.user_id, "approver", &u.user).await?;
    }
    audit(
        &mut tx,
        &u,
        None,
        "link_member",
        json!({"user_id":b.user_id,"first_approver":b.first_approver,"reason":b.reason}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"user_id":b.user_id})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Switch {
    org_id: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    password: String,
}

pub(super) async fn switch(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Json(b): Json<Switch>,
) -> Api<Response> {
    local(&app, &u)?;
    check(valid_id(&b.org_id) && b.org_id != u.org && b.password.len() <= 1024)?;
    let target = &b.org_id;
    let (root, phc): (String, String) = sqlx::query_as(
        "SELECT home_org::text,phc FROM ops.console_credentials WHERE org_id=$1 AND user_id=$2",
    )
    .bind(&u.org)
    .bind(&u.user)
    .fetch_one(&app.db)
    .await?;
    if b.code.is_empty() {
        auth::password_limit(&app, &root, &u.user).await?;
        if !auth::password_ok(&app, Some(phc.clone()), b.password).await? {
            return Err(Problem(403, "invalid_current_password"));
        }
    } else {
        mfa::limit(&app, &u).await?;
    }
    let mut tx = begin(&app, &u).await?;
    auth::lock_org(&mut tx, target).await?;
    let allowed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.console_credentials c JOIN ops.current_bindings b USING(org_id,user_id)
        WHERE c.org_id=$1 AND c.user_id=$2 AND c.home_org=$3 AND c.phc=$4)")
        .bind(target).bind(&u.user).bind(&root).bind(&phc).fetch_one(&mut *tx).await?;
    if !allowed {
        return Err(DENIED);
    }
    if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM ops.work_rooms w JOIN ops.approvals a USING(org_id,approval_id)
        WHERE w.org_id=$1 AND a.applicant=$2 AND w.deadline>now() AND w.seen_at IS NOT NULL AND a.state='approved')")
        .bind(&u.org).bind(&u.user).fetch_one(&mut *tx).await? {return Err(Problem(409,"finish_work"))}
    let bound = app.totp.is_some() && mfa::enabled(&mut tx, target, &u.user).await?;
    if bound {
        step(&mut tx, &app, &u, &b.code).await?;
    } else if !b.code.is_empty() || mfa::policy_state(&mut tx, target).await?.0 {
        return Err(Problem(403, "mfa_enrollment_required"));
    }
    audit(
        &mut tx,
        &u,
        None,
        "switch_organization",
        json!({"target":target,"verified":bound}),
    )
    .await?;
    auth::issue(
        tx,
        &app,
        target,
        &u.user,
        &u.trace,
        auth::Proof {
            phc: &phc,
            verified: bound,
            previous: u.session.as_deref(),
        },
    )
    .await
}
