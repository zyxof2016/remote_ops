//! Local sign-in. Only a verified password can discover organizations. An
//! intermediate proof is not a web session and never authorizes an API call.
use super::{
    auth::{self, digest},
    manage::Tx,
    *,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    user_id: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Continue {
    challenge: String,
    org_id: String,
    #[serde(default)]
    code: String,
}

fn expired() -> Problem {
    Problem(401, "login_expired")
}

fn local(app: &App, headers: &HeaderMap) -> Api<()> {
    if app.provider.is_some() {
        return Err(Problem(403, "enterprise_required"));
    }
    auth::check_origin(app, headers)
}

struct Choice {
    org: String,
    name: String,
    phc: String,
    mode: &'static str,
    tag: String,
}

// Re-read the membership and credential under the organization lock before
// issuing a session. Policy changes, rebinding and password resets invalidate
// proofs, including when two instances serve different steps.
async fn choice(tx: &mut Tx, app: &App, user: &str, org: String) -> Api<Choice> {
    let (name, phc, revision,state): (String, String, i64,i64) = sqlx::query_as(
        "SELECT o.name,p.phc,m.revision::bigint,s.revision FROM ops.console_credentials p
        JOIN ops.members m USING(org_id,user_id) JOIN ops.organizations o USING(org_id) JOIN ops.console_org_state s USING(org_id)
        WHERE p.org_id=$1 AND p.user_id=$2 AND m.active AND EXISTS
        (SELECT FROM ops.current_bindings b WHERE b.org_id=p.org_id AND b.user_id=p.user_id)",
    )
    .bind(&org)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(expired)?;
    let (required, version) = mfa::policy_state(tx, &org).await?;
    let bound: Option<chrono::DateTime<chrono::Utc>> = if app.totp.is_some() {
        sqlx::query_scalar("SELECT enabled_at FROM ops.console_totp WHERE org_id=ops.console_home($1,$2) AND user_id=$2 AND enabled_at IS NOT NULL")
            .bind(&org).bind(user).fetch_optional(&mut **tx).await?
    } else {
        None
    };
    let mode = if bound.is_some() {
        "verify"
    } else if required {
        "enroll"
    } else {
        "none"
    };
    let tag = digest(&format!(
        "{org}:{user}:{phc}:{revision}:{state}:{version}:{bound:?}"
    ));
    Ok(Choice {
        org,
        name,
        phc,
        mode,
        tag,
    })
}

pub(super) async fn start(
    State(app): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    headers: HeaderMap,
    Json(c): Json<Start>,
) -> Api<Json<Value>> {
    local(&app, &headers)?;
    if !valid_id(&c.user_id) || c.password.len() > 1024 {
        return Err(Problem(401, "invalid_login"));
    }
    auth::password_limit(&app, "", &c.user_id).await?;
    let rows:Vec<(String,String,String)>=sqlx::query_as("SELECT p.org_id::text,p.phc,p.home_org::text FROM ops.console_credentials p JOIN ops.members m USING(org_id,user_id)
        WHERE p.user_id=$1 AND m.active AND EXISTS (SELECT FROM ops.current_bindings b WHERE b.org_id=p.org_id AND b.user_id=p.user_id) ORDER BY p.org_id")
        .bind(&c.user_id).fetch_all(&app.db).await?;
    if rows.is_empty() {
        auth::password_ok(&app, None, c.password).await?;
        return Err(Problem(401, "invalid_login"));
    }
    // Do not fan out Argon2 jobs or assume that equal usernames are one identity.
    let mut matched = vec![];
    let mut checked = std::collections::HashMap::new();
    for (org, phc, root) in &rows {
        let valid = match checked.get(root) {
            Some(&ok) => ok,
            None => {
                let ok = auth::password_ok(&app, Some(phc.clone()), c.password.clone()).await?;
                checked.insert(root, ok);
                ok
            }
        };
        if valid {
            matched.push((org, phc, root));
        }
    }
    let mut tx = app.db.begin().await?;
    if matched.is_empty() {
        for (org, _, _) in rows {
            auth::login_audit(&mut tx, &org, &c.user_id, &trace, false).await?;
        }
        tx.commit().await?;
        return Err(Problem(401, "invalid_login"));
    }
    let mut organizations = vec![];
    let mut tags = json!({});
    for (org, phc, root) in matched {
        let item = choice(&mut tx, &app, &c.user_id, org.clone()).await?;
        if &item.phc != phc {
            return Err(expired());
        }
        tags[org] = json!(item.tag);
        organizations.push(json!({"org_id":org,"name":item.name,"mfa":item.mode,"home_org":root}));
    }
    let proof = format!("{}{}", id(), id());
    sqlx::query("DELETE FROM ops.console_signins WHERE expires_at<=now()")
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.console_signins(digest,user_id,choices,expires_at) VALUES ($1,$2,$3,clock_timestamp()+interval '3 minutes')")
        .bind(digest(&proof)).bind(&c.user_id).bind(tags).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"challenge":proof,"organizations":organizations,"expires_in":180}),
    ))
}

async fn resume(app: &App, h: &HeaderMap, c: &Continue) -> Api<(Tx, String, Choice)> {
    local(app, h)?;
    if !valid_id(&c.org_id)
        || c.challenge.len() != 64
        || !c.challenge.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(expired());
    }
    let mut tx = app.db.begin().await?;
    let (user,tag):(String,Option<String>)=sqlx::query_as(
        "SELECT user_id::text,choices->>$2::text FROM ops.console_signins WHERE digest=$1 AND expires_at>clock_timestamp() FOR UPDATE")
        .bind(digest(&c.challenge)).bind(&c.org_id).fetch_optional(&mut *tx).await?.ok_or_else(expired)?;
    let tag = tag.ok_or_else(expired)?;
    auth::lock_org(&mut tx, &c.org_id).await?;
    let selected = choice(&mut tx, app, &user, c.org_id.clone()).await?;
    if selected.tag != tag {
        return Err(expired());
    }
    Ok((tx, user, selected))
}

pub(super) async fn enroll(
    State(app): State<App>,
    headers: HeaderMap,
    Json(c): Json<Continue>,
) -> Api<Json<Value>> {
    let (mut tx, user, item) = resume(&app, &headers, &c).await?;
    if item.mode != "enroll" {
        return Err(expired());
    }
    let display = mfa::begin_factor(&mut tx, &app, &item.org, &user, &digest(&c.challenge)).await?;
    tx.commit().await?;
    Ok(Json(display))
}

pub(super) async fn complete(
    State(app): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    headers: HeaderMap,
    Json(c): Json<Continue>,
) -> Api<Response> {
    let (mut tx, user, item) = resume(&app, &headers, &c).await?;
    let key = digest(&c.challenge);
    if item.mode != "none" {
        let pending = (item.mode == "enroll").then_some(key.as_str());
        auth::check_login_code_limit(&mut tx, &item.org, &user).await?;
        if let Err(e) = mfa::consume(&mut tx, &app, &item.org, &user, &c.code, pending).await {
            auth::login_audit(&mut tx, &item.org, &user, &trace, false).await?;
            tx.commit().await?;
            return Err(e);
        }
        if pending.is_some() {
            sqlx::query("DELETE FROM ops.web_sessions WHERE ops.console_home(org_id,user_id)=ops.console_home($1,$2) AND user_id=$2")
                .bind(&item.org)
                .bind(&user)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
                VALUES($1,gen_random_uuid()::text,$2,'mfa_enabled','ok',$3,'{\"factor\":\"totp\",\"at_login\":true}')")
                .bind(&item.org).bind(&user).bind(&trace).execute(&mut *tx).await?;
        }
    }
    let used = sqlx::query(
        "DELETE FROM ops.console_signins WHERE digest=$1 AND expires_at>clock_timestamp()",
    )
    .bind(key)
    .execute(&mut *tx)
    .await?;
    if used.rows_affected() != 1 {
        return Err(expired());
    }
    auth::issue(
        tx,
        &app,
        &item.org,
        &user,
        &trace,
        auth::Proof {
            phc: &item.phc,
            verified: item.mode != "none",
            previous: None,
        },
    )
    .await
}
