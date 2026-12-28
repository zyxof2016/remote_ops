//! Administrator-issued, single-use grants for the first credential only.
pub(crate) mod catalog;
use super::*;
use axum::extract::Path;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

const INVALID: Problem = Problem(401, "activation_invalid");
const DOWN: Problem = Problem(503, "enrollment_unavailable");
const TARGETS: [&str; 3] = ["linux_x86_64", "linux_arm64", "windows_x86_64"];

#[derive(Deserialize)]
pub(super) struct Settings {
    directory: PathBuf,
    socket: PathBuf,
    host: String,
    port: u16,
    origin: String,
    version: String,
    packages: BTreeMap<String, String>,
    signatures: BTreeMap<String, String>,
    #[serde(skip)]
    pin: Vec<u8>,
    #[serde(skip, default = "capacity")]
    capacity: tokio::sync::Semaphore,
}
fn capacity() -> tokio::sync::Semaphore {
    tokio::sync::Semaphore::new(3)
}

pub(super) fn settings(origin: &str) -> anyhow::Result<Option<Arc<Settings>>> {
    let Some(path) = std::env::var_os("OPS_ENROLLMENT_CONFIG") else {
        return Ok(None);
    };
    let mut s: Settings = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        s.origin == origin
            && origin.starts_with("https://")
            && s.socket.is_absolute()
            && s.directory.is_absolute()
    );
    ensure!(
        s.port != 0
            && !s.host.is_empty()
            && s.host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    );
    ensure!(
        s.version.split('.').count() == 3 && s.version.split('.').all(|n| n.parse::<u32>().is_ok())
    );
    s.pin = std::fs::read(ops_mqtt::required("OPS_RELEASE_PUBLIC_KEY")?)?;
    ensure!(
        s.pin.len() == 44
            && s.pin
                .starts_with(&[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0])
    );
    ensure!(s.packages.len() == TARGETS.len() && s.signatures.len() == TARGETS.len());
    for target in TARGETS {
        let bytes = std::fs::read(s.directory.join(format!("{target}.zip")))?;
        ensure!(s.matches(target, &bytes), "invalid installer: {target}");
    }
    Ok(Some(Arc::new(s)))
}

impl Settings {
    fn matches(&self, target: &str, data: &[u8]) -> bool {
        use base64::Engine;
        use ring::signature::{UnparsedPublicKey, ED25519};
        use sha2::{Digest, Sha256};
        let Some(sig) = self
            .signatures
            .get(target)
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        else {
            return false;
        };
        let hash = format!("{:x}", Sha256::digest(data));
        let msg = format!(
            "remote-ops-installer-v1\n{target}\n{}\n{}\n{}\n{}\n{hash}\n",
            self.version, self.origin, self.host, self.port
        );
        (1..=64 * 1024 * 1024).contains(&data.len())
            && self.packages.get(target) == Some(&hash)
            && UnparsedPublicKey::new(&ED25519, &self.pin[12..])
                .verify(msg.as_bytes(), &sig)
                .is_ok()
    }
}
fn config(a: &App) -> Api<&Settings> {
    a.enrollment.as_deref().ok_or(DOWN)
}

#[derive(Deserialize)]
pub(super) struct Download {
    version: Option<String>,
}
pub(super) async fn download(
    axum::extract::Query(q): axum::extract::Query<Download>,
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(target): Path<String>,
) -> Api<Response> {
    let s = config(&a)?;
    if (!u.roles.iter().any(|r| r == "device_admin")
        && !sqlx::query_scalar::<_, bool>("SELECT ops.allowed($1,$2,'release_manager',NULL,NULL)")
            .bind(&u.org)
            .bind(&u.user)
            .fetch_one(&a.db)
            .await?)
        || u.session.is_none()
    {
        return Err(Problem(403, "forbidden"));
    }
    if !TARGETS.contains(&target.as_str()) {
        return Err(Problem(404, "not_found"));
    }
    let _slot = catalog::slot()?;
    let version = match q.version {
        Some(v) => v,
        None => sqlx::query_scalar(
            "SELECT package_version FROM ops.installer_defaults WHERE org_id=$1 AND target=$2",
        )
        .bind(&u.org)
        .bind(&target)
        .fetch_optional(&a.db)
        .await?
        .unwrap_or_else(|| s.version.clone()),
    };
    catalog::available(&mut *a.db.acquire().await?, &u.org, &target, &version).await?;
    let asset:Option<(Vec<u8>,String,String)>=sqlx::query_as("SELECT installer,installer_sha256,installer_signature FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3")
        .bind(&u.org).bind(&target).bind(&version).fetch_optional(&a.db).await?;
    let bytes = if let Some((data, hash, sig)) = asset {
        if !catalog::verified(s, &target, &version, &data, &hash, &sig) {
            return Err(DOWN);
        }
        data
    } else if version == s.version {
        let bytes = tokio::fs::read(s.directory.join(format!("{target}.zip")))
            .await
            .map_err(|_| DOWN)?;
        if !s.matches(&target, &bytes) {
            return Err(DOWN);
        }
        bytes
    } else {
        return Err(Problem(404, "not_found"));
    };
    Ok((
        [
            ("content-type", "application/zip".to_owned()),
            (
                "content-disposition",
                format!(
                    "attachment; filename=\"remote-ops-{}-{target}.zip\"",
                    version
                ),
            ),
        ],
        bytes,
    )
        .into_response())
}

pub(super) async fn status(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
) -> Api<Json<Value>> {
    let Some(s) = a.enrollment.as_ref() else {
        return Ok(Json(json!({"available":false})));
    };
    let (target,expires,version):(String,Option<DateTime<Utc>>,Option<String>)=sqlx::query_as(
        "SELECT d.target::text,c.expires_at,coalesce(c.installer_version,i.package_version) FROM ops.devices d LEFT JOIN ops.agent_activation c
          ON c.device_id=d.device_id AND c.device_version=d.version AND c.code_digest IS NOT NULL AND c.expires_at>now()
          LEFT JOIN ops.installer_defaults i ON i.org_id=d.org_id AND i.target=d.target
          WHERE d.org_id=$1 AND d.device_id=$2 AND ops.allowed(d.org_id,$3,'device_admin',d.group_id,d.device_id)")
        .bind(&u.org).bind(dev).bind(&u.user).fetch_one(&a.db).await?;
    let version = version.as_ref().unwrap_or(&s.version);
    let (hash, sig): (String, String) = if version == &s.version {
        (s.packages[&target].clone(), s.signatures[&target].clone())
    } else {
        sqlx::query_as("SELECT installer_sha256,installer_signature FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3")
             .bind(&u.org).bind(&target).bind(version).fetch_one(&a.db).await?
    };
    Ok(Json(
        json!({"available":true,"target":target,"version":version,"sha256":hash,"signature":sig,"mqtt_port":s.port,"expires_at":expires}),
    ))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(super) enum Action {
    Issue,
    Revoke,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    installer_version: Option<String>,
}
pub(super) async fn grant(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    h: HeaderMap,
    Json(g): Json<Grant>,
) -> Api<Json<Value>> {
    config(&a)?;
    let mut tx = manage::begin(&a, &u).await?;
    let (v, state, _) = manage::device(&mut tx, &u, &dev, "device_admin").await?;
    manage::same(v, manage::version(&h, false)?)?;
    if state != "pending"
        || sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM ops.device_credentials WHERE device_id=$1)",
        )
        .bind(&dev)
        .fetch_one(&mut *tx)
        .await?
    {
        return Err(Problem(409, "invalid_state"));
    }
    // Never persist the bearer secret to replay an HTTP response.
    if register::reserve(
        &mut tx,
        &u,
        &h,
        &format!("/devices/{dev}/activation"),
        (&g, v),
        &dev,
    )
    .await?
    .is_some()
    {
        return Err(Problem(409, "activation_already_processed"));
    }
    let (event, value) = match g.action {
        Action::Issue => {
            let selected:String=sqlx::query_scalar("SELECT coalesce(i.package_version,$2) FROM ops.devices d LEFT JOIN ops.installer_defaults i USING(org_id,target) WHERE d.device_id=$1")
               .bind(&dev).bind(&config(&a)?.version).fetch_one(&mut *tx).await?;
            if g.installer_version.as_ref().is_some_and(|v| v != &selected) {
                return Err(Problem(409, "default_changed"));
            }
            let code = id();
            let expires:DateTime<Utc>=sqlx::query_scalar("INSERT INTO ops.agent_activation
                (org_id,device_id,issued_by,device_version,code_digest,expires_at,installer_version) VALUES ($1,$2,$3,$4,$5,clock_timestamp()+interval '15 minutes',$6)
                ON CONFLICT(device_id) DO UPDATE SET issued_by=EXCLUDED.issued_by,device_version=EXCLUDED.device_version,
                    code_digest=EXCLUDED.code_digest,expires_at=EXCLUDED.expires_at,installer_version=EXCLUDED.installer_version
                WHERE ops.agent_activation.used_at IS NULL RETURNING expires_at")
                .bind(&u.org).bind(&dev).bind(&u.user).bind(v).bind(auth::digest(&code)).bind(&selected).fetch_one(&mut *tx).await?;
            (
                "issue_activation",
                json!({"code":code,"expires_at":expires}),
            )
        }
        Action::Revoke => {
            sqlx::query("UPDATE ops.agent_activation SET code_digest=NULL WHERE device_id=$1 AND used_at IS NULL")
                .bind(&dev).execute(&mut *tx).await?;
            ("revoke_activation", json!({"revoked":true}))
        }
    };
    register::audit(&mut tx, &u, Some(&dev), event, json!({"device_version":v})).await?;
    tx.commit().await?;
    Ok(Json(value))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestKey {
    csr: String,
    recovery: String,
    target: String,
}
impl RequestKey {
    fn digest(&self) -> Api<String> {
        if !TARGETS.contains(&self.target.as_str())
            || !hex(&self.recovery, 64)
            || !self.csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----")
            || self.csr.len() > 4096
        {
            return Err(Problem(400, "invalid_activation_request"));
        }
        Ok(auth::digest(&format!(
            "{}:{}:{}",
            self.target, self.recovery, self.csr
        )))
    }
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_hexdigit())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Redemption {
    code: String,
    request: RequestKey,
}
#[derive(Deserialize)]
pub(crate) struct Issued {
    pub(crate) certificate: String,
    ca: String,
    pub(crate) serial: String,
    pub(crate) expires_at: DateTime<Utc>,
}

#[cfg(unix)]
async fn issue(socket: &std::path::Path, device: &str, csr: &str) -> Api<Issued> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let payload = serde_json::to_vec(&json!({"device":device,"csr":csr})).map_err(|_| DOWN)?;
    let response = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tokio::net::UnixStream::connect(socket).await?;
        stream.write_all(&payload).await?;
        stream.shutdown().await?;
        let mut data = vec![];
        stream.take(16384).read_to_end(&mut data).await?;
        Ok::<_, std::io::Error>(data)
    })
    .await
    .map_err(|_| DOWN)?
    .map_err(|_| DOWN)?;
    if response == b"invalid" {
        return Err(Problem(422, "invalid_csr"));
    }
    serde_json::from_slice(&response).map_err(|_| DOWN)
}
#[cfg(not(unix))]
async fn issue(_socket: &std::path::Path, _device: &str, _csr: &str) -> Api<Issued> {
    Err(DOWN)
}

pub(super) async fn redeem(
    State(a): State<App>,
    Extension(Trace(trace)): Extension<Trace>,
    Json(b): Json<Redemption>,
) -> Api<Json<Value>> {
    let s = config(&a)?;
    let recovery = b.request.digest()?;
    if !hex(&b.code, 32) {
        return Err(INVALID);
    }
    let digest = auth::digest(&b.code);
    let mut tx = a.db.begin().await?;
    // Same lock order as the admin API. Do not serialize unrelated organisations.
    let org: String = sqlx::query_scalar(
        "SELECT org_id::text FROM ops.agent_activation WHERE code_digest=$1 AND expires_at>now()",
    )
    .bind(&digest)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(INVALID)?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(&org)
        .execute(&mut *tx)
        .await?;
    let (dev,actor,version):(String,String,Option<String>)=sqlx::query_as(
        "SELECT d.device_id::text,c.issued_by::text,c.installer_version FROM ops.devices d JOIN ops.agent_activation c USING(org_id,device_id)
        WHERE c.code_digest=$1 AND c.org_id=$2 AND d.target=$3 AND d.version=c.device_version
          AND d.state='pending' AND c.expires_at>clock_timestamp() AND c.used_at IS NULL
          AND ops.allowed(d.org_id,c.issued_by,'device_admin',d.group_id,d.device_id)
          AND NOT EXISTS (SELECT 1 FROM ops.device_credentials x WHERE x.device_id=d.device_id)
          AND NOT EXISTS (SELECT 1 FROM ops.deployments x WHERE x.device_id=d.device_id)
        FOR UPDATE OF d,c")
        .bind(&digest).bind(&org).bind(&b.request.target).fetch_optional(&mut *tx).await?.ok_or(INVALID)?;
    let _slot = s.capacity.try_acquire().map_err(|_| DOWN)?;
    let cert = issue(&s.socket, &dev, &b.request.csr).await?;
    let version = version.as_ref().unwrap_or(&s.version);
    let deployment = format!("initial_{}", id());
    let result = json!({"device_id":dev,"deployment_id":deployment,"target":b.request.target,"version":version,
        "mqtt_host":s.host,"mqtt_port":s.port,"certificate":cert.certificate,"ca":cert.ca,"expires_at":cert.expires_at});
    let updated=sqlx::query("UPDATE ops.agent_activation SET code_digest=NULL,used_at=clock_timestamp(),recovery_digest=$2,certificate=$3
        WHERE code_digest=$1 AND expires_at>clock_timestamp()")
        .bind(&digest).bind(recovery).bind(&result).execute(&mut *tx).await?;
    if updated.rows_affected() != 1 {
        return Err(INVALID);
    }
    sqlx::query("INSERT INTO ops.device_credentials(org_id,device_id,identity_epoch,issuer_serial,state,expires_at,broker_confirmed_at)
        VALUES ($1,$2,1,$3,'active',$4,now())")
        .bind(&org).bind(&dev).bind(&cert.serial).bind(cert.expires_at).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.deployments(org_id,device_id,deployment_id,target,agent_version,started_at) VALUES($1,$2,$3,$4,$5,now())")
        .bind(&org).bind(&dev).bind(&deployment).bind(&b.request.target).bind(version).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE ops.devices SET state='enabled',version=version+1 WHERE device_id=$1 AND org_id=$2",
    )
    .bind(&dev)
    .bind(&org)
    .execute(&mut *tx)
    .await?;
    let details = json!({"source":"activation","deployment_id":deployment,"serial":cert.serial});
    sqlx::query("INSERT INTO ops.device_changes(org_id,change_id,device_id,kind,state,details) VALUES($1,$2,$3,'enroll','confirmed',$4)")
        .bind(&org).bind(id()).bind(&dev).bind(&details).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
                 VALUES($1,$2,$3,$4,'enroll','ok',$5,$6)")
        .bind(org).bind(id()).bind(actor).bind(dev).bind(trace).bind(details).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(result))
}

pub(super) async fn recover(State(a): State<App>, Json(key): Json<RequestKey>) -> Api<Json<Value>> {
    config(&a)?;
    let data=sqlx::query_scalar::<_,Value>("SELECT a.certificate FROM ops.agent_activation a
        JOIN ops.devices d USING(org_id,device_id) JOIN ops.device_credentials c USING(org_id,device_id)
        WHERE recovery_digest=$1 AND used_at>now()-interval '24 hours' AND d.state='enabled'
        AND c.identity_epoch=1 AND c.state='active' AND c.expires_at>now()")
        .bind(key.digest()?).fetch_optional(&a.db).await?.ok_or(INVALID)?;
    Ok(Json(data))
}

#[cfg(unix)]
pub(crate) async fn renewal(
    socket: &std::path::Path,
    device: &str,
    csr: &str,
) -> anyhow::Result<Issued> {
    issue(socket, device, csr)
        .await
        .map_err(|_| anyhow::anyhow!("renewal issuer unavailable or rejected CSR"))
}
