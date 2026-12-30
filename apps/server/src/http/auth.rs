use super::*;
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use sha2::{Digest, Sha256};
use std::io::{IsTerminal, Read};

pub(super) fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value))
}
fn csrf(token: &str) -> String {
    digest(&format!("ops:csrf:{token}"))
}

pub(crate) async fn passwd(db: &PgPool, org: String, user: String) -> anyhow::Result<()> {
    ensure!(
        !std::io::stdin().is_terminal(),
        "pipe the password through stdin from a secret source"
    );
    let mut raw = String::new();
    std::io::stdin().take(1027).read_to_string(&mut raw)?;
    let password = raw.trim_end_matches(['\r', '\n']);
    ensure!(
        (14..=1024).contains(&password.chars().count())
            && password.len() <= 1024
            && !password.chars().any(char::is_control),
        "password requires at least 14 characters, up to 1024 UTF-8 bytes"
    );
    let salt =
        SaltString::encode_b64(id().as_bytes()).map_err(|_| anyhow::anyhow!("salt error"))?;
    let phc = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| anyhow::anyhow!("password hashing failed"))?
        .to_string();
    let mut tx = db.begin().await?;
    sqlx::query("INSERT INTO ops.members(org_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(&org)
        .bind(&user)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.passwords VALUES($1,$2,$3) ON CONFLICT(org_id,user_id) DO UPDATE SET phc=EXCLUDED.phc")
        .bind(&org).bind(&user).bind(phc).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,'provisioner','set_password','ok',gen_random_uuid()::text,jsonb_build_object('user_id',$2::text))")
        .bind(&org).bind(user).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(super) fn origin() -> anyhow::Result<String> {
    let s = std::env::var("OPS_CONSOLE_ORIGIN").unwrap_or_else(|_| {
        format!(
            "https://{}",
            std::env::var("OPS_LISTEN").unwrap_or_default()
        )
    });
    let url = reqwest::Url::parse(&s)?;
    ensure!(
        url.origin().ascii_serialization() == s
            && (url.scheme() == "https"
                || (url.scheme() == "http"
                    && s == format!("http://{}", std::env::var("OPS_LISTEN")?))),
        "set OPS_CONSOLE_ORIGIN to an HTTPS origin or the exact local test listener"
    );
    Ok(s)
}
pub(super) fn check_origin(app: &App, h: &HeaderMap) -> Api<()> {
    if h.contains_key("origin") && header(h, "origin")? != app.origin {
        return Err(Problem(403, "forbidden"));
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    org_id: String,
    user_id: String,
    password: String,
    #[serde(default)]
    code: String,
}

pub(super) async fn password_ok(app: &App, saved: Option<String>, password: String) -> Api<bool> {
    let limited = Problem(429, "too_many_attempts");
    let permit = app
        .passwords
        .clone()
        .try_acquire_owned()
        .map_err(|_| limited)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // Use the same work factor even for an unknown account.
        let argon = Argon2::default();
        if let Some(hash) = saved {
            return PasswordHash::new(&hash)
                .is_ok_and(|p| argon.verify_password(password.as_bytes(), &p).is_ok());
        }
        let _ = argon.hash_password_into(password.as_bytes(), b"missing-account", &mut [0u8; 32]);
        false
    })
    .await
    .map_err(|_| Problem(503, "dependency_unavailable"))
}

pub(super) async fn password_limit(app: &App, org: &str, user: &str) -> Api<String> {
    let subject = digest(&format!("{}:{}", org, user));
    sqlx::query("DELETE FROM ops.login_limits WHERE reset_at<=now()")
        .execute(&app.db)
        .await?;
    let n: i32 = sqlx::query_scalar(
        "INSERT INTO ops.login_limits VALUES($1,1,now()+interval '1 minute')
        ON CONFLICT(subject) DO UPDATE SET attempts=ops.login_limits.attempts+1 RETURNING attempts",
    )
    .bind(&subject)
    .fetch_one(&app.db)
    .await?;
    if n > 6 {
        return Err(Problem(429, "too_many_attempts"));
    }
    Ok(subject)
}
// Share the code budget between legacy and staged login. Failed attempts are
// committed alongside the denial. A new proof cannot reset this counter.
pub(super) async fn check_login_code_limit(tx: &mut manage::Tx, org: &str, user: &str) -> Api<()> {
    let org = organizations::home(tx, org, user).await?;
    let attempts:i32=sqlx::query_scalar("INSERT INTO ops.login_limits AS l VALUES($1,1,clock_timestamp()+interval '1 minute')
            ON CONFLICT(subject) DO UPDATE SET attempts=CASE WHEN l.reset_at<=clock_timestamp() THEN 1 ELSE l.attempts+1 END,
            reset_at=CASE WHEN l.reset_at<=clock_timestamp() THEN clock_timestamp()+interval '1 minute' ELSE l.reset_at END RETURNING attempts")
            .bind(digest(&format!("signin-otp:{}:{}",org,user))).fetch_one(&mut **tx).await?;
    if attempts > 6 {
        return Err(Problem(429, "too_many_attempts"));
    }
    Ok(())
}

pub(super) async fn login(
    State(app): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    h: HeaderMap,
    Json(c): Json<Credentials>,
) -> Api<Response> {
    if app.provider.is_some() {
        return Err(Problem(403, "enterprise_required"));
    }
    check_origin(&app, &h)?;
    if !valid_id(&c.org_id) || !valid_id(&c.user_id) || c.password.len() > 1024 {
        return Err(Problem(401, "invalid_login"));
    }
    password_limit(&app, &c.org_id, &c.user_id).await?;
    let phc: Option<String> = sqlx::query_scalar(
        "SELECT phc FROM ops.console_credentials JOIN ops.members USING(org_id,user_id)
        WHERE org_id=$1 AND user_id=$2 AND active AND EXISTS
        (SELECT FROM ops.current_bindings WHERE org_id=$1 AND user_id=$2)",
    )
    .bind(&c.org_id)
    .bind(&c.user_id)
    .fetch_optional(&app.db)
    .await?;
    let valid = password_ok(&app, phc.clone(), c.password).await?;
    let mut tx = app.db.begin().await?;
    if !valid {
        if phc.is_some() {
            login_audit(&mut tx, &c.org_id, &c.user_id, &trace, false).await?;
            tx.commit().await?;
        }
        return Err(Problem(401, "invalid_login"));
    }
    lock_org(&mut tx, &c.org_id).await?;
    let bound = app.totp.is_some() && mfa::enabled(&mut tx, &c.org_id, &c.user_id).await?;
    if bound {
        if c.code.is_empty() {
            return Err(Problem(401, "mfa_required"));
        }
        check_login_code_limit(&mut tx, &c.org_id, &c.user_id).await?;
        if let Err(e) = mfa::consume(&mut tx, &app, &c.org_id, &c.user_id, &c.code, None).await {
            login_audit(&mut tx, &c.org_id, &c.user_id, &trace, false).await?;
            tx.commit().await?;
            return Err(e);
        }
    } else if mfa::policy_state(&mut tx, &c.org_id).await?.0 {
        return Err(Problem(401, "mfa_enrollment_required"));
    }
    issue(
        tx,
        &app,
        &c.org_id,
        &c.user_id,
        &trace,
        Proof {
            phc: &phc.ok_or(Problem(401, "invalid_login"))?,
            verified: bound,
            previous: None,
        },
    )
    .await
}

pub(super) async fn lock_org(tx: &mut manage::Tx, org: &str) -> Api<()> {
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(org)
        .fetch_one(&mut **tx)
        .await?;
    Ok(())
}
pub(super) async fn login_audit(
    tx: &mut manage::Tx,
    org: &str,
    user: &str,
    trace: &str,
    ok: bool,
) -> Api<()> {
    sqlx::query(
        "INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
          VALUES($1,gen_random_uuid()::text,$2,'login',$3,$4,'{}')",
    )
    .bind(org)
    .bind(user)
    .bind(if ok { "ok" } else { "denied" })
    .bind(trace)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) struct Proof<'a> {
    pub phc: &'a str,
    pub verified: bool,
    pub previous: Option<&'a str>,
}
pub(super) async fn issue(
    mut tx: manage::Tx,
    app: &App,
    org: &str,
    user: &str,
    trace: &str,
    proof: Proof<'_>,
) -> Api<Response> {
    // Rotate the cookie in the same transaction without extending the login lifetime.
    let expires: Option<chrono::DateTime<chrono::Utc>> = if let Some(old) = proof.previous {
        Some(
            sqlx::query_scalar(
                "DELETE FROM ops.web_sessions WHERE digest=$1 AND idle_until>clock_timestamp()
          AND expires_at>clock_timestamp() RETURNING expires_at",
            )
            .bind(old)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Problem(401, "login_required"))?,
        )
    } else {
        None
    };
    let token = format!("{}{}", id(), id());
    if proof.verified {
        sqlx::query("SELECT set_config('remote_ops.verified_login',$1,true)")
            .bind(digest(&token))
            .execute(&mut *tx)
            .await?;
    }
    login_audit(&mut tx, org, user, trace, true).await?;
    sqlx::query("DELETE FROM ops.web_sessions WHERE idle_until<=now() OR expires_at<=now()")
        .execute(&mut *tx)
        .await?;
    let ok = sqlx::query(
        "INSERT INTO ops.web_sessions(digest,org_id,user_id,expires_at,idle_until)
       SELECT $3,c.org_id,c.user_id,coalesce($5,now()+interval '8 hours'),least($5,now()+interval '30 minutes')
       FROM ops.console_credentials c JOIN ops.members m USING(org_id,user_id)
       JOIN ops.passwords p ON p.org_id=c.home_org AND p.user_id=c.user_id
       WHERE c.org_id=$1 AND c.user_id=$2 AND p.phc=$4 AND m.active AND EXISTS
       (SELECT 1 FROM ops.current_bindings b WHERE b.org_id=c.org_id AND b.user_id=c.user_id)
       FOR SHARE OF p,m",
    )
    .bind(org)
    .bind(user)
    .bind(digest(&token))
    .bind(proof.phc).bind(expires)
    .execute(&mut *tx)
    .await?;
    if ok.rows_affected() != 1 {
        return Err(Problem(401, "invalid_login"));
    }
    let home = organizations::home(&mut tx, org, user).await?;
    sqlx::query("DELETE FROM ops.login_limits WHERE subject IN ($1,$2,$3)")
        .bind(digest(&format!(":{user}")))
        .bind(digest(&format!("{org}:{user}")))
        .bind(digest(&format!("signin-otp:{home}:{user}")))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let cookie = session_cookie(app, &token);
    Ok(([("set-cookie", cookie)], Json(json!({"csrf":csrf(&token)}))).into_response())
}

pub(super) fn session_cookie(app: &App, token: &str) -> String {
    let secure = if app.origin.starts_with("https:") {
        "; Secure"
    } else {
        ""
    };
    format!("ops_session={token}; HttpOnly; SameSite=Strict; Path=/api/v1; Max-Age=28800{secure}")
}
pub(super) async fn authorize(app: &App, method: Method, h: &HeaderMap, trace: &str) -> Api<User> {
    check_origin(app, h)?;
    let bearer = h.contains_key("authorization");
    let token = if bearer {
        header(h, "authorization")?.strip_prefix("Bearer ")
    } else {
        cookie(h)
    }
    .ok_or(Problem(401, "login_required"))?;
    let (org, user, secret, session) = if let Some(l) =
        app.logins.iter().find(|l| matches_secret(token, &l.token))
    {
        let required: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM ops.console_login_policy WHERE org_id=$1 AND required)",
        )
        .bind(&l.org_id)
        .fetch_one(&app.db)
        .await?;
        let bound=app.totp.is_some() && sqlx::query_scalar::<_,bool>(
            "SELECT EXISTS(SELECT FROM ops.console_totp WHERE org_id=ops.console_home($1,$2) AND user_id=$2 AND enabled_at IS NOT NULL)"
        ).bind(&l.org_id).bind(&l.user_id).fetch_one(&app.db).await?;
        if required || bound {
            return Err(Problem(403, "mfa_required"));
        }
        (l.org_id.clone(), l.user_id.clone(), l.csrf.clone(), None)
    } else {
        if bearer || token.len() != 64 {
            return Err(Problem(401, "login_required"));
        }
        let key = digest(token);
        let (org,user):(String,String)=sqlx::query_as("UPDATE ops.web_sessions SET idle_until=least(expires_at,now()+interval '30 minutes')
         WHERE digest=$1 AND provider_tag IS NOT DISTINCT FROM $2::text AND idle_until>now() AND expires_at>now() RETURNING org_id::text,user_id::text")
         .bind(&key).bind(app.provider.as_ref().map(|p|&p.tag)).fetch_optional(&app.db).await?.ok_or(Problem(401,"login_required"))?;
        (org, user, csrf(token), Some(key))
    };
    if h.get("x-console-session")
        .is_some_and(|value| !matches_secret(value.to_str().unwrap_or_default(), &secret))
    {
        return Err(Problem(401, "session_changed"));
    }
    let info:Option<(Vec<String>,i64,Value)>=sqlx::query_as("SELECT array_agg(DISTINCT r.role ORDER BY r.role),o.policy_version::bigint,
        jsonb_agg(jsonb_strip_nulls(jsonb_build_object('role',r.role,'scope',r.scope,'group_id',r.group_id,'device_id',r.device_id)) ORDER BY binding_id)
        FROM ops.current_bindings r JOIN ops.organizations o USING(org_id) JOIN ops.console_org_state os USING(org_id)
        WHERE os.enabled AND r.org_id=$1 AND r.user_id=$2 GROUP BY o.policy_version")
        .bind(&org).bind(&user).fetch_optional(&app.db).await?;
    let (roles, policy, grants) = info.ok_or(Problem(403, "forbidden"))?;
    if bearer && (roles != ["viewer"] || method != Method::GET) {
        return Err(Problem(403, "forbidden"));
    }
    if method != Method::GET && method != Method::HEAD {
        if !matches_secret(header(h, "x-csrf-token").unwrap_or(""), &secret) {
            return Err(Problem(403, "forbidden"));
        }
        let key = header(h, "idempotency-key")?;
        if !(8..=128).contains(&key.len())
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Problem(400, "invalid_request"));
        }
    }
    Ok(User {
        org,
        user,
        trace: trace.to_owned(),
        roles,
        policy,
        grants,
        session,
    })
}

pub(super) async fn session(Extension(u): Extension<User>, h: HeaderMap) -> Api<Json<Value>> {
    u.session.ok_or(Problem(401, "login_required"))?;
    Ok(Json(
        json!({"csrf":csrf(cookie(&h).ok_or(Problem(401,"login_required"))?)}),
    ))
}
pub(super) async fn logout(State(a): State<App>, Extension(u): Extension<User>) -> Api<Response> {
    let key = u.session.ok_or(Problem(403, "forbidden"))?;
    sqlx::query("DELETE FROM ops.web_sessions WHERE digest=$1")
        .bind(key)
        .execute(&a.db)
        .await?;
    Ok((
        [(
            "set-cookie",
            "ops_session=; Max-Age=0; SameSite=Strict; HttpOnly; Path=/api/v1",
        )],
        Json(json!({"logged_out":true})),
    )
        .into_response())
}
