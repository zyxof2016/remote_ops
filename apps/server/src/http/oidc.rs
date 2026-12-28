//! One trusted issuer, explicit subject mapping, pinned signing key and mandatory MFA.
use super::*;
use axum::extract::Query;
use axum::response::Redirect;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::Utc;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use reqwest::{Client, Url};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fs, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    subject: String,
    org_id: String,
    user_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    client_id: String,
    client_secret_file: String,
    public_key_file: String,
    next_public_key_file: Option<String>,
    ca_file: Option<String>,
    accounts: Vec<Account>,
    #[serde(default)]
    test_only_loopback: bool,
}
pub(super) struct Provider {
    settings: Settings,
    client: Client,
    keys: Vec<DecodingKey>,
    secret: String,
    pub tag: String,
    redirect: String,
}
impl Provider {
    pub(super) fn production(&self) -> bool {
        !self.settings.test_only_loopback
    }
}
fn valid_endpoint(value: &str, test: bool) -> bool {
    Url::parse(value).is_ok_and(|url| {
        url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none()
            && url.host_str().is_some()
            && if test {
                matches!(url.scheme(), "http" | "https") && url.host_str() == Some("127.0.0.1")
            } else {
                url.scheme() == "https"
            }
    })
}
pub(super) fn load(origin: &str) -> anyhow::Result<Option<Arc<Provider>>> {
    let Some(path) = std::env::var_os("OPS_OIDC_CONFIG") else {
        return Ok(None);
    };
    let bytes = fs::read(path)?;
    let settings: Settings = serde_json::from_slice(&bytes)?;
    ensure!(
        [
            origin,
            &settings.issuer,
            &settings.authorization_endpoint,
            &settings.token_endpoint
        ]
        .iter()
        .all(|v| valid_endpoint(v, settings.test_only_loopback)),
        "invalid OIDC endpoints or public origin"
    );
    let mut subjects = HashSet::new();
    let mut members = HashSet::new();
    ensure!(
        !settings.accounts.is_empty()
            && settings.accounts.iter().all(|a| valid_id(&a.org_id)
                && valid_id(&a.user_id)
                && !a.subject.is_empty()
                && a.subject.len() <= 255
                && subjects.insert(&a.subject)
                && members.insert((&a.org_id, &a.user_id))),
        "duplicate or invalid OIDC mapping"
    );
    let pem = fs::read(&settings.public_key_file)?;
    let mut keys = vec![DecodingKey::from_rsa_pem(&pem)?];
    let next = settings
        .next_public_key_file
        .as_ref()
        .map(fs::read)
        .transpose()?;
    if let Some(ref key) = next {
        ensure!(key != &pem, "duplicate OIDC signing key");
        keys.push(DecodingKey::from_rsa_pem(key)?);
    }
    let ca = settings.ca_file.as_ref().map(fs::read).transpose()?;
    let secret = fs::read_to_string(&settings.client_secret_file)?
        .trim_end_matches(['\r', '\n'])
        .to_owned();
    ensure!(
        !settings.client_id.is_empty() && !secret.is_empty(),
        "missing OIDC client credentials"
    );
    let tag = format!(
        "{:x}",
        Sha256::new()
            .chain_update(bytes)
            .chain_update(pem)
            .chain_update(next.unwrap_or_default())
            .chain_update(ca.as_deref().unwrap_or_default())
            .chain_update(origin)
            .finalize()
    );
    let mut builder = Client::builder();
    if let Some(ca) = ca {
        builder = builder
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(&ca)?);
    }
    let client = builder
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .build()?;
    Ok(Some(Arc::new(Provider {
        settings,
        keys,
        secret,
        client,
        tag,
        redirect: format!("{origin}/api/v1/auth/oidc/callback"),
    })))
}
// Compare metadata with the local pin set. Never adopt endpoints or keys from discovery.
pub(crate) async fn preflight() -> anyhow::Result<()> {
    let provider =
        load(&auth::origin()?)?.ok_or_else(|| anyhow::anyhow!("missing OPS_OIDC_CONFIG"))?;
    ensure!(
        std::env::var("OPS_SESSIONS").is_err(),
        "remove OPS_SESSIONS"
    );
    let s = &provider.settings;
    let url = format!(
        "{}/.well-known/openid-configuration",
        s.issuer.trim_end_matches('/')
    );
    let mut response = provider.client.get(url).send().await?;
    ensure!(response.status().is_success(), "OIDC discovery failed");
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 262144,
            "OIDC metadata too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    let d: Value = serde_json::from_slice(&bytes)?;
    ensure!(
        d["issuer"] == s.issuer
            && d["authorization_endpoint"] == s.authorization_endpoint
            && d["token_endpoint"] == s.token_endpoint,
        "metadata disagrees with pinned issuer or endpoints"
    );
    for (key, expected) in [
        ("response_types_supported", "code"),
        ("id_token_signing_alg_values_supported", "RS256"),
        ("code_challenge_methods_supported", "S256"),
        (
            "token_endpoint_auth_methods_supported",
            "client_secret_basic",
        ),
    ] {
        ensure!(
            d[key]
                .as_array()
                .is_some_and(|values| values.iter().any(|v| v == expected)),
            "provider does not advertise {expected}"
        );
    }
    println!("OIDC metadata matched, {} mapped accounts, {} pinned keys. Verify MFA with an interactive login.",s.accounts.len(),provider.keys.len());
    Ok(())
}

fn challenge(v: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
}
fn denied() -> Problem {
    Problem(401, "enterprise_login_denied")
}
fn redirect(url: &str, cookies: &[String]) -> Api<Response> {
    let mut response = Redirect::to(url).into_response();
    for cookie in cookies {
        response.headers_mut().append(
            "set-cookie",
            cookie.parse().map_err(|_| Problem(503, "invalid_cookie"))?,
        );
    }
    response
        .headers_mut()
        .insert("referrer-policy", "no-referrer".parse().unwrap());
    Ok(response)
}

pub(super) async fn start(State(a): State<App>) -> Api<Response> {
    let p = a.provider.as_ref().ok_or(Problem(404, "not_found"))?;
    let state = id();
    let nonce = id();
    let verifier = format!("{}{}", id(), id());
    let hash = challenge(&verifier);
    let mut tx = a.db.begin().await?;
    sqlx::query("DELETE FROM ops.oidc_requests WHERE expires_at<=now()")
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query(
        "INSERT INTO ops.oidc_requests SELECT $1,$2,$3,$4,now()+interval '5 minutes'
         WHERE (SELECT count(*) FROM ops.oidc_requests)<4096",
    )
    .bind(auth::digest(&state))
    .bind(&hash)
    .bind(&nonce)
    .bind(&p.tag)
    .execute(&mut *tx)
    .await?;
    if n.rows_affected() != 1 {
        return Err(Problem(429, "too_many_attempts"));
    }
    tx.commit().await?;
    let mut url = Url::parse(&p.settings.authorization_endpoint).map_err(|_| denied())?;
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("scope", "openid"),
        ("redirect_uri", &p.redirect),
        ("client_id", &p.settings.client_id),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &hash),
        ("code_challenge_method", "S256"),
        ("max_age", "300"),
    ]);
    let secure = if a.origin.starts_with("http://") {
        ""
    } else {
        "; Secure"
    };
    redirect(url.as_str(),&[format!("ops_pkce={verifier}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc/callback; Max-Age=300{secure}")])
}
#[derive(Deserialize)]
pub(super) struct Callback {
    code: String,
    state: String,
    iss: Option<String>,
}
#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    azp: Option<String>,
    iat: i64,
    exp: i64,
    auth_time: i64,
    amr: Vec<String>,
    nonce: String,
}
impl Claims {
    fn accepts(&self, issuer: &str, client: &str, nonce: &str, now: i64) -> bool {
        self.iss == issuer
            && self.aud == client
            && self.azp.as_deref().is_none_or(|s| s == client)
            && self.exp > now
            && self.iat < self.exp
            && (now - 300..=now + 30).contains(&self.iat)
            && (now - 300..=now + 30).contains(&self.auth_time)
            && self.auth_time <= self.iat
            && self.amr.iter().any(|method| method == "mfa")
            && matches_secret(&self.nonce, nonce)
    }
}
async fn exchange(p: &Provider, code: &str, verifier: &str, nonce: &str) -> Api<Claims> {
    let upstream = || Problem(503, "identity_unavailable");
    let mut r = p
        .client
        .post(&p.settings.token_endpoint)
        .basic_auth(&p.settings.client_id, Some(&p.secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &p.redirect),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .map_err(|_| upstream())?;
    if !r.status().is_success() {
        return Err(if r.status().is_server_error() {
            upstream()
        } else {
            denied()
        });
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| upstream())? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(denied());
        }
        bytes.extend_from_slice(&chunk);
    }
    let token: Tokens = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.leeway = 0;
    validation.validate_nbf = true;
    validation.set_issuer(&[&p.settings.issuer]);
    validation.set_audience(&[&p.settings.client_id]);
    let c = p
        .keys
        .iter()
        .find_map(|key| decode::<Claims>(&token.id_token, key, &validation).ok())
        .ok_or_else(denied)?
        .claims;
    if !c.accepts(
        &p.settings.issuer,
        &p.settings.client_id,
        nonce,
        Utc::now().timestamp(),
    ) {
        return Err(denied());
    }
    Ok(c)
}
pub(super) async fn callback(
    State(a): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    h: HeaderMap,
    Query(q): Query<Callback>,
) -> Api<Response> {
    let p = a.provider.as_ref().ok_or(Problem(404, "not_found"))?;
    if q.code.is_empty()
        || q.code.len() > 4096
        || q.state.len() != 32
        || q.iss.as_ref().is_some_and(|s| s != &p.settings.issuer)
    {
        return Err(denied());
    }
    let verifier = header(&h, "cookie")?
        .split(';')
        .find_map(|s| s.trim().strip_prefix("ops_pkce="))
        .ok_or_else(denied)?;
    // Atomic consumption before the code exchange, including when requests hit different replicas.
    let nonce:String=sqlx::query_scalar("DELETE FROM ops.oidc_requests WHERE state_hash=$1 AND browser_hash=$2 AND provider_tag=$3 AND expires_at>now() RETURNING nonce")
        .bind(auth::digest(&q.state)).bind(challenge(verifier)).bind(&p.tag).fetch_optional(&a.db).await?.ok_or_else(denied)?;
    let claims = exchange(p, &q.code, verifier, &nonce).await?;
    let who = p
        .settings
        .accounts
        .iter()
        .find(|a| a.subject == claims.sub)
        .ok_or_else(denied)?;
    let token = format!("{}{}", id(), id());
    let mut tx = a.db.begin().await?;
    sqlx::query("DELETE FROM ops.web_sessions WHERE idle_until<=now() OR expires_at<=now()")
        .execute(&mut *tx)
        .await?;
    let ok=sqlx::query("INSERT INTO ops.web_sessions(digest,org_id,user_id,expires_at,idle_until,provider_tag)
      SELECT $3,m.org_id,m.user_id,least(to_timestamp($4),now()+interval '8 hours'),now()+interval '30 minutes',$5 FROM ops.members m
      WHERE m.org_id=$1 AND m.user_id=$2 AND m.active AND to_timestamp($4)>now()
      AND EXISTS(SELECT 1 FROM ops.current_bindings b WHERE b.org_id=m.org_id AND b.user_id=m.user_id) FOR SHARE OF m")
        .bind(&who.org_id).bind(&who.user_id).bind(auth::digest(&token)).bind(claims.exp as f64).bind(&p.tag)
      .execute(&mut *tx).await?;
    if ok.rows_affected() != 1 {
        return Err(denied());
    }
    sqlx::query(
        "INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
      VALUES($1,gen_random_uuid()::text,$2,'oidc_login','ok',$3,'{\"mfa\":true}')",
    )
    .bind(&who.org_id)
    .bind(&who.user_id)
    .bind(trace)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let secure = if a.origin.starts_with("http://") {
        ""
    } else {
        "; Secure"
    };
    redirect("/console",&[auth::session_cookie(&a,&token),format!("ops_pkce=; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc/callback; Max-Age=0{secure}")])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secure_origins_and_test_boundary() {
        assert!(valid_endpoint("https://id.example.org/token", false));
        assert!(!valid_endpoint("https://user@id.example.org/token", false));
        assert!(!valid_endpoint("http://127.0.0.1:80/test", false));
        assert!(valid_endpoint("http://127.0.0.1:8080", true));
        assert!(!valid_endpoint("http://id.example.org", true));
    }
    #[test]
    fn require_exact_claims_and_recent_mfa() {
        let mut c = Claims {
            iss: "i".into(),
            sub: "u".into(),
            aud: "client".into(),
            azp: None,
            nonce: "abc".into(),
            iat: 997,
            exp: 1200,
            auth_time: 995,
            amr: vec!["mfa".into()],
        };
        assert!(c.accepts("i", "client", "abc", 1000));
        assert!(!c.accepts("i", "other", "abc", 1000));
        assert!(!c.accepts("i", "client", "xyz", 1000));
        assert!(!c.accepts("i", "client", "abc", 1200));
        c.auth_time = 100;
        assert!(!c.accepts("i", "client", "abc", 1000));
        c.auth_time = 995;
        c.amr = vec!["pwd".into()];
        assert!(!c.accepts("i", "client", "abc", 1000));
    }
}
