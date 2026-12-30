mod access;
mod accounts;
mod approvals;
mod auth;
pub(crate) mod enrollment;
mod handoff;
mod health;
mod incidents;
mod manage;
mod messages;
mod mfa;
pub(crate) mod oidc;
mod organizations;
pub(crate) mod patrol;
mod policy;
mod read;
mod register;
mod release;
mod remote;
pub(crate) mod repair;
mod signin;
mod teleport;
mod workbench;
mod workflow;
use anyhow::ensure;
use axum::{
    extract::{DefaultBodyLimit, Extension, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use ops_mqtt::id;
use ops_protocol::valid_id;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
    csrf: String,
    org_id: String,
    user_id: String,
}
#[derive(Clone)]
struct App {
    db: PgPool,
    worker: String,
    scrape_token: Option<String>,
    provider: Option<Arc<oidc::Provider>>,
    logins: Arc<Vec<Login>>,
    origin: String,
    totp: Option<Arc<mfa::Key>>,
    notices: Arc<messages::Settings>,
    passwords: Arc<tokio::sync::Semaphore>,
    enrollment: Option<Arc<enrollment::Settings>>,
    teleport: Option<Arc<teleport::Settings>>,
    providers: Arc<workbench::providers::Registry>,
}
#[derive(Clone)]
struct User {
    org: String,
    user: String,
    trace: String,
    roles: Vec<String>,
    grants: Value,
    session: Option<String>,
    policy: i64,
}
type Api<T> = Result<T, Problem>;
struct Problem(u16, &'static str);
impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        (
            StatusCode::from_u16(self.0).unwrap(),
            Extension(ErrorCode(self.1)),
            "",
        )
            .into_response()
    }
}
impl From<sqlx::Error> for Problem {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => Self(404, "not_found"),
            sqlx::Error::Database(ref e) if e.is_unique_violation() => {
                Self(409, "resource_conflict")
            }
            sqlx::Error::Database(ref e)
                if e.is_foreign_key_violation() || e.is_check_violation() =>
            {
                Self(422, "invalid_scope")
            }
            _ => {
                eprintln!("database request failed: {err}");
                Self(503, "dependency_unavailable")
            }
        }
    }
}
fn header<'a>(headers: &'a HeaderMap, key: &str) -> Api<&'a str> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .ok_or(Problem(400, "invalid_request"))
}
fn matches_secret(candidate: &str, secret: &str) -> bool {
    bool::from(candidate.as_bytes().ct_eq(secret.as_bytes()))
}
fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("cookie")?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|s| s.strip_prefix("ops_session="))
}
async fn guard(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let trace = id();
    let path = req
        .uri()
        .path()
        .strip_prefix("/api/v1")
        .unwrap_or(req.uri().path());
    let result = if (matches!(
        path,
        "/workbench/exchange"
            | "/teleport/audit"
            | "/auth/login"
            | "/auth/login/start"
            | "/auth/login/complete"
            | "/auth/login/enroll"
            | "/auth/recovery"
            | "/auth/activate"
            | "/enrollment/redeem"
            | "/enrollment/recover"
    ) && req.method() == Method::POST)
        || (matches!(path, "/auth/oidc/start" | "/auth/oidc/callback")
            && req.method() == Method::GET)
    {
        req.extensions_mut().insert(Trace(trace.clone()));
        next.run(req).await
    } else {
        match auth::authorize(&app, req.method().clone(), req.headers(), &trace).await {
            Ok(user) => {
                let admin_path = ((path.starts_with("/organizations")
                    || path.starts_with("/patrols"))
                    && req.method() == Method::POST)
                    .then(|| (user.org.clone(), user.user.clone(), path.to_owned()));
                req.extensions_mut().insert(user);
                let response = next.run(req).await;
                if let Some((org, actor, route)) =
                    admin_path.filter(|_| response.status().is_client_error())
                {
                    let result=sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
                        VALUES($1,gen_random_uuid()::text,$2,$5,'denied',$3,$4)")
                        .bind(org).bind(actor).bind(&trace).bind(json!({"path":route,"status":response.status().as_u16()})).bind(if route.starts_with("/patrols"){"patrol_denied"}else{"organization_denied"})
                        .execute(&app.db).await;
                    if result.is_err() {
                        eprintln!("failed to audit organization denial {trace}");
                    }
                }
                response
            }
            Err(problem) => problem.into_response(),
        }
    };
    let mut res = result;
    let status = res.status();
    if status.is_client_error() || status.is_server_error() {
        let code =
            res.extensions()
                .get::<ErrorCode>()
                .map(|e| e.0)
                .unwrap_or(match status.as_u16() {
                    404 => "not_found",
                    413 => "payload_too_large",
                    503 => "dependency_unavailable",
                    _ => "invalid_request",
                });
        res=(status,Json(json!({"type":format!("urn:remote-ops:{code}"),"status":status.as_u16(),"trace_id":trace,
            "code":code,"title":status.canonical_reason().unwrap_or("request failed")}))).into_response();
        res.headers_mut()
            .insert("content-type", "application/problem+json".parse().unwrap());
    }
    res.headers_mut()
        .insert("x-trace-id", trace.parse().unwrap());
    res.headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    res
}
#[derive(Clone)]
struct Trace(String);
#[derive(Clone)]
struct ErrorCode(&'static str);
async fn me(Extension(u): Extension<User>) -> Json<Value> {
    Json(
        json!({"org_id":u.org,"user_id":u.user,"roles":u.roles,"policy_version":u.policy,"grants":u.grants}),
    )
}
async fn ready(State(app): State<App>) -> StatusCode {
    if matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sqlx::query("SELECT 1 FROM ops.active_ingest").fetch_optional(&app.db)
        )
        .await,
        Ok(Ok(Some(_)))
    ) {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
async fn dashboard(State(app): State<App>, query: axum::extract::RawQuery) -> Response {
    if app.provider.is_some() && query.0.is_none() {
        return axum::response::Redirect::to("/console").into_response();
    }
    html(include_str!("monitor.html")).into_response()
}
async fn console(State(app): State<App>) -> impl IntoResponse {
    let page = include_str!("console.html");
    let page = if app.provider.is_some() {
        let (begin, end) = page.split_once("<!-- login-start -->").unwrap();
        let (_, suffix) = end.split_once("<!-- login-end -->").unwrap();
        format!(
            r#"{begin}<p>请通过企业身份提供方完成多因素认证。</p>
          <p id="loginError" class="error" role="alert"></p>
          <a class="primary" href="/api/v1/auth/oidc/start">企业登录</a>{suffix}"#
        )
    } else {
        page.to_owned()
    };
    html(page)
}
fn html(source: impl Into<String>) -> impl IntoResponse {
    ([
        ("content-security-policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ], axum::response::Html(source.into()))
}
async fn javascript() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("monitor.js"),
    )
}
pub async fn router(db: PgPool, worker: String, enterprise: bool) -> anyhow::Result<Router> {
    let logins: Vec<Login> =
        serde_json::from_str(&std::env::var("OPS_SESSIONS").unwrap_or_else(|_| "[]".into()))?;
    let origin = auth::origin()?;
    let provider = oidc::load(&origin)?;
    ensure!(
        provider.is_none() || logins.is_empty(),
        "remove OPS_SESSIONS when enabling OIDC"
    );
    for (i, l) in logins.iter().enumerate() {
        ensure!(
            valid_id(&l.org_id)
                && valid_id(&l.user_id)
                && l.token.len() >= 32
                && l.csrf.len() >= 32
                && l.token != l.csrf
                && !logins[..i].iter().any(|x| x.token == l.token
                    || x.csrf == l.token
                    || x.token == l.csrf
                    || x.csrf == l.csrf),
            "invalid or shared session"
        );
    }
    let scrape_token = std::env::var("OPS_METRICS_TOKEN").ok();
    ensure!(
        scrape_token
            .as_ref()
            .is_none_or(|t| t.len() >= 32 && !logins.iter().any(|l| l.token == *t || l.csrf == *t)),
        "invalid or shared metrics token"
    );
    if enterprise {
        ensure!(provider.as_ref().is_some_and(|p|p.production())
              && std::env::var_os("OPS_SESSIONS").is_none()
              && std::env::var_os("OPS_CONSOLE_ORIGIN").is_some()
              && scrape_token.is_some(), "enterprise mode requires an HTTPS origin, OIDC and a metrics token without OPS_SESSIONS");
    }
    sqlx::query(
        "SELECT t.rules,p.schedule,r.finished,i.checked,f.verified_run,s.due,l.issue_id FROM ops.patrol_shifts s,ops.patrol_links l, ops.patrol_templates t,
        ops.patrol_plans p,ops.patrol_runs r,ops.patrol_items i,ops.patrol_issues f LIMIT 0",
    )
    .execute(&db)
    .await
    .map_err(|_| anyhow::anyhow!("apply console-patrol.sql and console-duty.sql and check runtime grants"))?;
    let enrollment = enrollment::settings(&origin)?;
    let totp = mfa::Key::load()?;
    ensure!(
        totp.is_none() || provider.is_none(),
        "TOTP requires local password authentication"
    );
    if provider.is_none() {
        sqlx::query(
            "SELECT choices,required,account_id FROM ops.console_signins,ops.console_login_policy,ops.console_credentials LIMIT 0",
        )
        .execute(&db)
        .await
        .map_err(|_| anyhow::anyhow!("apply console-login.sql and console-organizations.sql and check runtime grants"))?;
        if totp.is_none() {
            let enforced: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM ops.console_login_policy WHERE required)",
            )
            .fetch_one(&db)
            .await?;
            let factors: bool =
                sqlx::query_scalar("SELECT to_regclass('ops.console_totp') IS NOT NULL")
                    .fetch_one(&db)
                    .await?;
            let enrolled = factors
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT FROM ops.console_totp WHERE enabled_at IS NOT NULL)",
                )
                .fetch_one(&db)
                .await?;
            ensure!(
                !enforced && !enrolled,
                "local MFA is in use, restore OPS_TOTP_KEY_FILE"
            );
        }
    }
    if let Some(k) = &totp {
        k.preflight(&db).await?;
    }
    let notices = messages::start(&db, &origin).await?;
    let app = App {
        notices,
        totp,
        teleport: teleport::settings()?,
        providers: workbench::providers::Registry::load()?,
        enrollment,
        scrape_token,
        provider,
        db,
        worker,
        logins: Arc::new(logins),
        origin,
        passwords: Arc::new(tokio::sync::Semaphore::new(4)),
    };
    let routes = Router::new()
        .route("/auth/oidc/start", get(oidc::start))
        .route("/auth/oidc/callback", get(oidc::callback))
        .route("/auth/recovery", post(access::recovery))
        .route("/inspection-access", get(access::list).post(access::remove))
        .route("/auth/login", post(auth::login))
        .route("/auth/login/start", post(signin::start))
        .route("/auth/login/complete", post(signin::complete))
        .route("/auth/login/enroll", post(signin::enroll))
        .route("/auth/mfa/policy", post(mfa::policy))
        .route("/auth/activate", post(accounts::activate))
        .route("/auth/mfa", get(mfa::status).post(mfa::change))
        .route("/auth/password", post(accounts::password))
        .route(
            "/organizations",
            get(organizations::list).post(organizations::change),
        )
        .route("/organizations/members", post(organizations::link))
        .route("/organizations/switch", post(organizations::switch))
        .route("/users", get(accounts::list).post(accounts::create))
        .route("/users/{user}", post(accounts::update))
        .route("/auth/session", get(auth::session))
        .route("/auth/logout", post(auth::logout))
        .route("/me", get(me))
        .route("/messages", get(messages::list).post(messages::change))
        .route("/duty-board", get(patrol::duty::board))
        .route("/patrols", get(patrol::list).post(patrol::change))
        .route("/patrols/{id}", get(patrol::report))
        .route("/patrols/{id}/export", post(patrol::export))
        .route("/incidents", get(incidents::list))
        .route(
            "/remote-sessions/{id}/events",
            get(remote::history).post(remote::record),
        )
        .route("/remediation", get(repair::list).post(repair::save))
        .route("/incidents/{id}", post(incidents::change))
        .route("/teleport/audit", post(teleport::ingest))
        .route("/workbench", get(workbench::rooms))
        .route("/workbench/exchange", post(workbench::exchange))
        .route("/remote-sessions/{id}/work", post(workbench::work))
        .route("/workflow", get(workflow::settings))
        .route("/workflow/routes/{group}", post(workflow::route))
        .route("/workflow/probes/{device}", post(workflow::probes))
        .route("/workflow/inbox/{alert}/{version}", post(workflow::read))
        .route(
            "/devices/{device}/activation",
            get(enrollment::status).post(enrollment::grant),
        )
        .route("/agent-downloads/{target}", get(enrollment::download))
        .route(
            "/agent-versions/{target}/{version}/archive",
            post(enrollment::catalog::archive),
        )
        .route("/agent-versions", get(enrollment::catalog::list))
        .route(
            "/agent-versions/{target}/{version}/default",
            post(enrollment::catalog::select),
        )
        .route(
            "/agent-versions/{target}/{version}/export",
            get(enrollment::catalog::export),
        )
        .route(
            "/agent-uploads/{key}/chunks/{num}",
            post(enrollment::catalog::chunk),
        )
        .route(
            "/agent-uploads/{key}/commit",
            post(enrollment::catalog::commit),
        )
        .route(
            "/enrollment/redeem",
            post(enrollment::redeem).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/enrollment/recover",
            post(enrollment::recover).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/device-groups",
            get(read::groups).post(manage::create_group),
        )
        .route("/devices", get(read::devices).post(register::create))
        .route("/devices/{device}", get(read::detail).patch(manage::edit))
        .route("/devices/{device}/transitions", post(manage::transition))
        .route("/device-changes/{id}", get(read::change))
        .route("/devices/{device}/metrics/hourly", get(read::hourly))
        .route("/devices/{device}/metrics", get(read::metrics))
        .route("/devices/{device}/events", get(read::events))
        .route("/audit", get(policy::logs))
        .route("/alert-rules", get(policy::rules).post(policy::publish))
        .route("/duty-shifts", get(policy::shifts).post(policy::schedule))
        .route("/packages", get(release::packages))
        .route(
            "/config-revisions",
            get(release::configs).post(release::configure),
        )
        .route("/rollouts", get(release::list).post(release::create))
        .route("/rollouts/{id}", get(release::detail))
        .route(
            "/rollouts/{id}/devices/{dev}/prepare",
            post(handoff::prepare),
        )
        .route(
            "/rollouts/{id}/devices/{dev}/handoff",
            get(handoff::download),
        )
        .route("/rollouts/{id}/{action}", post(release::control))
        .route("/alerts", get(read::alerts))
        .route("/alerts/{id}", get(read::alert))
        .route("/alerts/{id}/timeline", get(read::timeline))
        .route("/alerts/{id}/ack", post(manage::ack))
        .route("/devices/{device}/rotations", post(manage::rotate))
        .route("/devices/{device}/credentials", get(manage::credentials))
        .route(
            "/maintenance-windows",
            get(manage::windows).post(manage::window),
        )
        .route("/maintenance-windows/{id}/cancel", post(manage::cancel))
        .route("/role-bindings", get(manage::bindings).post(manage::bind))
        .route("/role-bindings/{id}/revoke", post(manage::revoke))
        .route("/approvals", get(approvals::list).post(approvals::create))
        .route("/approvals/{id}", get(approvals::detail))
        .route("/approvals/{id}/decision", post(approvals::decide))
        .route("/approvals/{id}/revoke", post(approvals::revoke));
    #[cfg(unix)]
    let routes = routes
        .route(
            "/remote-sessions/{id}/sandbox",
            post(workbench::sandbox::operate),
        )
        .route(
            "/workbench/terminal/{asset}",
            get(workbench::sandbox::asset),
        );
    let routes = routes
        .layer(DefaultBodyLimit::max(196608))
        .layer(middleware::from_fn_with_state(app.clone(), guard));
    Ok(Router::new()
        .route("/", get(dashboard))
        .route("/console", get(console))
        .route(
            "/console.js",
            get(|| async {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    concat!(
                        include_str!("console-views.js"),
                        "\n",
                        include_str!("stage4.js"),
                        "\n",
                        include_str!("admin.js"),
                        "\n",
                        include_str!("workflow.js"),
                        "\n",
                        include_str!("repair.js"),
                        "\n",
                        include_str!("remote.js"),
                        "\n",
                        include_str!("workbench.js"),
                        "\n",
                        include_str!("operations.js"),
                        "\n",
                        include_str!("host-gateway.js"),
                        "\n",
                        include_str!("teleport.js"),
                        "\n",
                        include_str!("terminal.js"),
                        "\n",
                        include_str!("tracking.js"),
                        "\n",
                        include_str!("mfa.js"),
                        "\n",
                        include_str!("access.js"),
                        "\n",
                        include_str!("inspection.js"),
                        "\n",
                        include_str!("signin.js"),
                        "\n",
                        include_str!("organizations.js"),
                        "\n",
                        include_str!("patrol.js"),
                        "\n",
                        include_str!("messages.js"),
                        "\n",
                        include_str!("duty.js"),
                        "\n",
                        include_str!("console.js")
                    ),
                )
            }),
        )
        .route("/monitor.js", get(javascript))
        .nest("/api/v1", routes)
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/metrics", get(health::metrics))
        .route("/readyz", get(ready))
        .with_state(app))
}
pub(crate) use auth::passwd;

pub(crate) async fn verify_restored_factors(db: &PgPool) -> anyhow::Result<()> {
    mfa::Key::load()?
        .ok_or_else(|| anyhow::anyhow!("protected key file required"))?
        .verify_all(db)
        .await
}
