//! Password accounts only. No shared secret, OTP or QR in the approval,
//! idempotency table, browser URL or audit record.
use super::{
    manage::{begin, Tx},
    register::audit,
    *,
};
use chrono::Utc;
use data_encoding::{BASE32_NOPAD, BASE64};
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};

pub(super) struct Key(aead::LessSafeKey);

fn unavailable() -> Problem {
    Problem(503, "mfa_unavailable")
}
fn invalid() -> Problem {
    Problem(403, "mfa_invalid")
}

impl Key {
    pub(super) fn load() -> anyhow::Result<Option<Arc<Self>>> {
        Self::from_file("OPS_TOTP_KEY_FILE")
    }
    pub(super) fn from_file(var: &str) -> anyhow::Result<Option<Arc<Self>>> {
        let Some(path) = std::env::var_os(var) else {
            return Ok(None);
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                std::fs::metadata(&path)?.permissions().mode() & 0o027 == 0,
                "secret key file must not be public or group writable"
            );
        }
        let encoded = std::fs::read_to_string(path)?;
        let bytes = BASE64.decode(encoded.trim().as_bytes())?;
        ensure!(
            bytes.len() == 32 && bytes.iter().any(|v| *v != 0),
            "invalid secret key file"
        );
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &bytes)
            .map_err(|_| anyhow::anyhow!("invalid TOTP key"))?;
        Ok(Some(Arc::new(Self(aead::LessSafeKey::new(key)))))
    }
    pub(super) async fn preflight(&self, db: &PgPool) -> anyhow::Result<()> {
        sqlx::query("SELECT valid_until,confirmed_step,completed_at FROM ops.console_inspectors,ops.console_rebind,ops.console_backup_status LIMIT 0")
            .execute(db)
            .await?;
        let row:Option<(String,String,Vec<u8>)>=sqlx::query_as("SELECT org_id::text,user_id::text,sealed FROM ops.console_totp WHERE enabled_at IS NOT NULL LIMIT 1").fetch_optional(db).await?;
        if let Some((org, user, mut data)) = row {
            ensure!(
                self.open(&format!("{org}:{user}"), &mut data).is_ok(),
                "TOTP key does not match the enrolled factors"
            );
        }
        Ok(())
    }
    pub(super) async fn verify_all(&self, db: &PgPool) -> anyhow::Result<()> {
        let mut last = (String::new(), String::new());
        let mut n = 0;
        loop {
            let rows:Vec<(String,String,Vec<u8>)>=sqlx::query_as("SELECT org_id::text,user_id::text,sealed FROM ops.console_totp
                WHERE enabled_at IS NOT NULL AND (org_id::text,user_id::text)>($1,$2) ORDER BY org_id::text,user_id::text LIMIT 256")
                .bind(&last.0).bind(&last.1).fetch_all(db).await?;
            if rows.is_empty() {
                break;
            }
            for (o, u, mut sealed) in rows {
                ensure!(
                    self.open(&format!("{o}:{u}"), &mut sealed)
                        .is_ok_and(|s| s.len() == 20),
                    "restored key mismatch"
                );
                last = (o, u);
                n += 1;
            }
        }
        ensure!(n > 0, "no active bindings to verify");
        eprintln!("verified {n} restored factors");
        Ok(())
    }
    pub(super) fn seal(&self, who: &str, secret: &[u8]) -> Api<Vec<u8>> {
        let mut nonce = [0; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| unavailable())?;
        let mut data = secret.to_vec();
        self.0
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(who),
                &mut data,
            )
            .map_err(|_| unavailable())?;
        let mut out = nonce.to_vec();
        out.extend(data);
        Ok(out)
    }
    pub(super) fn open<'a>(&self, who: &str, data: &'a mut [u8]) -> Api<&'a [u8]> {
        let (nonce, body) = data.split_at_mut_checked(12).ok_or_else(unavailable)?;
        self.0
            .open_in_place(
                aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| unavailable())?,
                aead::Aad::from(who),
                body,
            )
            .map(|v| &*v)
            .map_err(|_| unavailable())
    }
}

fn digits(secret: &[u8], step: i64) -> String {
    // RFC 6238 with the default interoperable authenticator app profile.
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let start = usize::from(tag.as_ref()[19] & 15);
    let value =
        u32::from_be_bytes(tag.as_ref()[start..start + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

pub(super) fn accepted_step(secret: &[u8], code: &str, now: i64, last: Option<i64>) -> Api<i64> {
    let mut matched = None;
    for step in now / 30 - 1..=now / 30 + 1 {
        if matches_secret(code, &digits(secret, step)) {
            matched = Some(step);
        }
    }
    matched
        .filter(|s| last.is_none_or(|l| *s > l))
        .ok_or_else(invalid)
}

// Persist failures even if the operation rolls back. Use a separate counter
// from password login. Neither a fresh browser nor a fresh challenge resets it.
pub(super) async fn limit(app: &App, u: &User) -> Api<()> {
    if app.totp.is_none() || u.session.is_none() {
        return Err(Problem(403, "mfa_unavailable"));
    }
    let home: String = sqlx::query_scalar("SELECT ops.console_home($1,$2)")
        .bind(&u.org)
        .bind(&u.user)
        .fetch_one(&app.db)
        .await?;
    let attempts:i32=sqlx::query_scalar("INSERT INTO ops.login_limits AS l VALUES($1,1,now()+interval '1 minute')
        ON CONFLICT(subject) DO UPDATE SET attempts=CASE WHEN l.reset_at<=now() THEN 1 ELSE l.attempts+1 END,
        reset_at=CASE WHEN l.reset_at<=now() THEN now()+interval '1 minute' ELSE l.reset_at END RETURNING attempts")
        .bind(auth::digest(&format!("totp:{}:{}",home,u.user))).fetch_one(&app.db).await?;
    if attempts > 6 {
        return Err(Problem(429, "too_many_attempts"));
    }
    Ok(())
}

pub(super) async fn enabled(tx: &mut Tx, org: &str, user: &str) -> Api<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.console_totp WHERE org_id=ops.console_home($1,$2) AND user_id=$2 AND enabled_at IS NOT NULL)")
        .bind(org).bind(user).fetch_one(&mut **tx).await?)
}

// UPDATE is part of the login/join transaction. Concurrent successful uses
// of one code serialize on the factor row.
pub(super) async fn consume(
    tx: &mut Tx,
    app: &App,
    org: &str,
    user: &str,
    code: &str,
    pending: Option<&str>,
) -> Api<()> {
    let key = app.totp.as_ref().ok_or_else(unavailable)?;
    let root = organizations::home(tx, org, user).await?;
    let org = root.as_str();
    let (mut sealed, last): (Vec<u8>, Option<i64>) = sqlx::query_as(
        "SELECT sealed,last_step FROM ops.console_totp WHERE org_id=$1 AND user_id=$2
         AND ( ($3::text IS NULL AND enabled_at IS NOT NULL)
           OR (pending_login=$3 AND pending_until>clock_timestamp())) FOR UPDATE",
    )
    .bind(org)
    .bind(user)
    .bind(pending)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(invalid)?;
    let secret = key.open(&format!("{org}:{user}"), &mut sealed)?;
    let step = accepted_step(secret, code, Utc::now().timestamp(), last)?;
    sqlx::query("UPDATE ops.console_totp SET last_step=$3,enabled_at=coalesce(enabled_at,clock_timestamp()),pending_login=NULL,pending_until=NULL
        WHERE org_id=$1 AND user_id=$2").bind(org).bind(user).bind(step).execute(&mut **tx).await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
    Begin { password: String },
    Confirm { code: String },
    Disable { password: String, code: String },
}

pub(super) async fn status(
    State(app): State<App>,
    Extension(u): Extension<User>,
) -> Api<Json<Value>> {
    if app.totp.is_none() || u.session.is_none() {
        return Ok(Json(json!({"available":false})));
    }
    let mut tx = begin(&app, &u).await?;
    let active = enabled(&mut tx, &u.org, &u.user).await?;
    let (required, version) = policy_state(&mut tx, &u.org).await?;
    let locked = organizations::factor_locked(&mut tx, &u).await?;
    let devices:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('device_id',c.device_id,'deployment_id',c.deployment_id,'valid_until',c.valid_until)
        FROM ops.console_inspectors c JOIN ops.deployments d USING(org_id,device_id,deployment_id)
        WHERE c.org_id=$1 AND c.user_id=$2 AND d.ended_at IS NULL AND c.valid_until>now() AND ops.visible_device(c.org_id,c.user_id,c.device_id)")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"available":true,"enabled":active,"locked":locked,"devices":devices,"required":required,"policy_version":version}),
    ))
}

pub(super) fn draft(app: &App, org: &str, user: &str) -> Api<(Vec<u8>, Value)> {
    let mut secret = [0; 20];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| unavailable())?;
    let owner = format!("{org}:{user}");
    let sealed = app
        .totp
        .as_ref()
        .ok_or_else(unavailable)?
        .seal(&owner, &secret)?;
    let secret = BASE32_NOPAD.encode(&secret);
    let issuer = format!("RemoteOps-{}", org);
    let uri=format!("otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}&digits=6&period=30&algorithm=SHA1",user);
    let qr = qrcode::QrCode::new(uri.as_bytes()).map_err(|_| unavailable())?;
    let bits: String = qr
        .to_colors()
        .iter()
        .map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' })
        .collect();
    Ok((
        sealed,
        json!({"secret":secret,"qr":bits,"width":qr.width()}),
    ))
}
pub(super) async fn begin_factor(
    tx: &mut Tx,
    app: &App,
    org: &str,
    user: &str,
    session: &str,
) -> Api<Value> {
    let root = organizations::home(tx, org, user).await?;
    let org = root.as_str();
    let (sealed, display) = draft(app, org, user)?;
    let n=sqlx::query("INSERT INTO ops.console_totp AS f(org_id,user_id,sealed,pending_login,pending_until)
               VALUES($1,$2,$3,$4,clock_timestamp()+interval '5 minutes')
               ON CONFLICT(org_id,user_id) DO UPDATE SET sealed=$3,pending_login=$4,pending_until=excluded.pending_until
               WHERE f.enabled_at IS NULL")
                .bind(org).bind(user).bind(sealed).bind(session).execute(&mut **tx).await?;
    if n.rows_affected() != 1 {
        return Err(Problem(409, "mfa_bound"));
    }
    Ok(display)
}

pub(super) async fn policy_state(tx: &mut Tx, org: &str) -> Api<(bool, i64)> {
    Ok(
        sqlx::query_as("SELECT required,version FROM ops.console_login_policy WHERE org_id=$1")
            .bind(org)
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or((false, 0)),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    required: bool,
    version: i64,
    password: String,
    code: String,
}

pub(super) async fn policy(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Json(b): Json<Policy>,
) -> Api<Json<Value>> {
    limit(&app, &u).await?;
    let mut tx = begin(&app, &u).await?;
    manage::require(&mut tx, &u, "security_admin", None, None).await?;
    let saved: String = sqlx::query_scalar(
        "SELECT phc FROM ops.console_credentials WHERE org_id=$1 AND user_id=$2",
    )
    .bind(&u.org)
    .bind(&u.user)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    if b.password.len() > 1024 || !auth::password_ok(&app, Some(saved), b.password).await? {
        return Err(Problem(403, "invalid_current_password"));
    }
    let mut tx = begin(&app, &u).await?;
    manage::require(&mut tx, &u, "security_admin", None, None).await?;
    let (old, version) = policy_state(&mut tx, &u.org).await?;
    manage::same(version, b.version)?;
    if old == b.required {
        return Err(Problem(409, "policy_changed"));
    }
    consume(&mut tx, &app, &u.org, &u.user, &b.code, None).await?;
    sqlx::query(
        "INSERT INTO ops.console_login_policy(org_id,required,version) VALUES($1,$2,$3)
        ON CONFLICT(org_id) DO UPDATE SET required=excluded.required,version=excluded.version",
    )
    .bind(&u.org)
    .bind(b.required)
    .bind(version + 1)
    .execute(&mut *tx)
    .await?;
    // Existing enrolled users already authenticated with a second factor.
    let ended = if b.required {
        sqlx::query("DELETE FROM ops.web_sessions s WHERE org_id=$1 AND provider_tag IS NULL
            AND NOT EXISTS(SELECT FROM ops.console_totp f WHERE f.org_id=ops.console_home(s.org_id,s.user_id) AND f.user_id=s.user_id AND f.enabled_at IS NOT NULL)")
            .bind(&u.org).execute(&mut *tx).await?.rows_affected()
    } else {
        0
    };
    audit(
        &mut tx,
        &u,
        None,
        "login_mfa_policy",
        json!({"required":b.required,"previous":old,"version":version+1,"ended_sessions":ended}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"required":b.required,"version":version+1,"ended_sessions":ended}),
    ))
}

pub(super) async fn change(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Json(body): Json<Change>,
) -> Api<Json<Value>> {
    limit(&app, &u).await?;
    if organizations::linked(&app, &u).await? {
        return Err(Problem(403, "home_required"));
    }
    let session = u.session.as_deref().ok_or_else(invalid)?;
    if let Change::Begin { password } | Change::Disable { password, .. } = &body {
        let saved: String = sqlx::query_scalar(
            "SELECT phc FROM ops.console_credentials WHERE org_id=$1 AND user_id=$2",
        )
        .bind(&u.org)
        .bind(&u.user)
        .fetch_one(&app.db)
        .await?;
        if password.len() > 1024 || !auth::password_ok(&app, Some(saved), password.clone()).await? {
            return Err(Problem(403, "invalid_current_password"));
        }
    }
    let mut tx = begin(&app, &u).await?;
    let result = match body {
        Change::Begin { .. } => {
            let display = begin_factor(&mut tx, &app, &u.org, &u.user, session).await?;
            audit(&mut tx, &u, None, "mfa_begin", json!({})).await?;
            display
        }
        Change::Confirm { code } => {
            consume(&mut tx, &app, &u.org, &u.user, &code, Some(session)).await?;
            sqlx::query(
                "DELETE FROM ops.web_sessions WHERE org_id=$1 AND user_id=$2 AND digest<>$3",
            )
            .bind(&u.org)
            .bind(&u.user)
            .bind(session)
            .execute(&mut *tx)
            .await?;
            audit(&mut tx, &u, None, "mfa_enabled", json!({"factor":"totp"})).await?;
            json!({"enabled":true})
        }
        Change::Disable { code, .. } => {
            if organizations::factor_locked(&mut tx, &u).await? {
                return Err(Problem(403, "mfa_enforced"));
            }
            consume(&mut tx, &app, &u.org, &u.user, &code, None).await?;
            sqlx::query("DELETE FROM ops.console_totp WHERE org_id=$1 AND user_id=$2")
                .bind(&u.org)
                .bind(&u.user)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM ops.web_sessions WHERE org_id=$1 AND user_id=$2")
                .bind(&u.org)
                .bind(&u.user)
                .execute(&mut *tx)
                .await?;
            access::close(&mut tx, &u, &u.user, None, "已解除个人验证器").await?;
            audit(&mut tx, &u, None, "mfa_disabled", json!({})).await?;
            json!({"enabled":false})
        }
    };
    tx.commit().await?;
    Ok(Json(result))
}

// A deployment-specific nomination is never an operator grant. Its expiry
// also limits the requested window. Rebinding invalidates a frozen approval.
pub(super) async fn candidate(
    tx: &mut Tx,
    u: &User,
    dev: &str,
    dep: &str,
    until: chrono::DateTime<Utc>,
) -> Api<chrono::DateTime<Utc>> {
    sqlx::query_scalar("SELECT f.enabled_at FROM ops.console_inspectors c JOIN ops.console_totp f ON f.org_id=ops.console_home(c.org_id,c.user_id) AND f.user_id=c.user_id
        WHERE c.org_id=$1 AND c.user_id=$2 AND c.device_id=$3 AND c.deployment_id=$4
        AND f.enabled_at IS NOT NULL AND c.valid_until>=greatest($5,clock_timestamp())
        AND ops.visible_device(c.org_id,c.user_id,c.device_id) FOR SHARE OF f")
        .bind(&u.org).bind(&u.user).bind(dev).bind(dep).bind(until).fetch_optional(&mut **tx).await?
        .ok_or(Problem(403,"inspection_denied"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn factor_is_bound_to_member_and_tampering_fails() {
        let key = Key(aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &[1u8; 32]).unwrap(),
        ));
        let mut body = key.seal("org:user", &[7u8; 20]).ok().unwrap();
        assert_eq!(body.len(), 48);
        assert!(key.open("org:someone", &mut body.clone()).is_err());
        assert_eq!(
            key.open("org:user", &mut body.clone()).ok().unwrap(),
            &[7u8; 20]
        );
        body[12] ^= 1;
        assert!(key.open("org:user", &mut body).is_err());
    }
    #[test]
    fn rfc6238_and_replay() {
        let secret = b"12345678901234567890";
        for (at, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1234567890, "005924"),
            (2000000000, "279037"),
        ] {
            assert_eq!(digits(secret, at / 30), code);
            assert!(accepted_step(secret, code, at - 30, None).is_ok());
            assert!(accepted_step(secret, code, at, Some(at / 30)).is_err());
            assert!(accepted_step(secret, code, at + 60, None).is_err());
        }
    }
}
