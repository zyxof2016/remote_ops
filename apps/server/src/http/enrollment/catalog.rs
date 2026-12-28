//! An upload is data only. Never unpack a user archive or trust uploaded keys.
use super::*;
use axum::body::Bytes;
use base64::{engine::general_purpose::STANDARD, Engine};
use manage::{begin, check, require, Tx};
use ring::signature::{UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use sqlx::Row;
const PART: usize = 160 * 1024;
const MAX: usize = 32 * 1024 * 1024;
const BAD: Problem = Problem(422, "invalid_release");
static TRANSFER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
pub(super) fn slot() -> Api<tokio::sync::SemaphorePermit<'static>> {
    TRANSFER
        .try_acquire()
        .map_err(|_| Problem(429, "transfer_busy"))
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Header {
    target: String,
    version: String,
    installer_size: usize,
    installer_signature: String,
    agent_signature: String,
}

fn valid(s: &Settings, msg: &str, sig: &str) -> bool {
    STANDARD.decode(sig).is_ok_and(|raw| {
        UnparsedPublicKey::new(&ED25519, &s.pin[12..])
            .verify(msg.as_bytes(), &raw)
            .is_ok()
    })
}
pub(super) fn verified(s: &Settings, t: &str, v: &str, data: &[u8], hash: &str, sig: &str) -> bool {
    sha(data) == hash
        && valid(
            s,
            &format!(
                "remote-ops-installer-v1\n{t}\n{v}\n{}\n{}\n{}\n{hash}\n",
                s.origin, s.host, s.port
            ),
            sig,
        )
}
struct Verified<'a> {
    header: Header,
    zip: &'a [u8],
    agent: &'a [u8],
    ih: String,
    ah: String,
}
fn unpack<'a>(s: &Settings, data: &'a [u8]) -> Api<Verified<'a>> {
    let raw = data.strip_prefix(b"ROPS1\n").ok_or(BAD)?;
    let end = raw.iter().take(1024).position(|&x| x == b'\n').ok_or(BAD)?;
    let h: Header = serde_json::from_slice(&raw[..end]).map_err(|_| BAD)?;
    if data.len() > MAX
        || !TARGETS.contains(&h.target.as_str())
        || !crate::release::supports_profile(&h.version)
        || h.installer_size >= raw.len() - end - 1
    {
        return Err(BAD);
    }
    let (zip, agent) = raw[end + 1..].split_at(h.installer_size);
    let ih = sha(zip);
    let ah = sha(agent);
    if !zip.starts_with(b"PK\x03\x04")
        || !verified(s, &h.target, &h.version, zip, &ih, &h.installer_signature)
        || !valid(
            s,
            &format!("remote-ops-v1\n{}\n{}\n{ah}\n", h.target, h.version),
            &h.agent_signature,
        )
    {
        return Err(BAD);
    }
    let arch = match h.target.as_str() {
        "linux_x86_64" | "linux_arm64" => {
            agent.starts_with(b"\x7fELF\x02\x01")
                && agent.get(18..20)
                    == Some(if h.target == "linux_arm64" {
                        &[183, 0]
                    } else {
                        &[62, 0]
                    })
        }
        _ => {
            agent.starts_with(b"MZ")
                && agent.get(60..64).is_some_and(|p| {
                    agent
                        .get(u32::from_le_bytes(p.try_into().unwrap()) as usize..)
                        .is_some_and(|v| v.starts_with(b"PE\0\0\x64\x86"))
                })
        }
    };
    if !arch {
        return Err(BAD);
    }
    Ok(Verified {
        header: h,
        zip,
        agent,
        ih,
        ah,
    })
}
async fn store(
    tx: &mut Tx,
    s: &Settings,
    org: &str,
    by: &str,
    trace: &str,
    data: &[u8],
) -> Api<Value> {
    let Verified {
        header: h,
        zip,
        agent,
        ih,
        ah,
    } = unpack(s, data)?;
    let (t, v) = (&h.target, &h.version);
    if v == &s.version && s.packages[t] != ih {
        return Err(Problem(409, "immutable_release"));
    }
    sqlx::query("INSERT INTO ops.packages(org_id,target,package_version,sha256) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
        .bind(org).bind(t).bind(v).bind(&ah).execute(&mut **tx).await?;
    let (registered,previous):(String,Option<String>)=sqlx::query_as("SELECT sha256,installer_sha256 FROM ops.packages LEFT JOIN ops.package_assets USING(org_id,target,package_version)
        WHERE org_id=$1 AND target=$2 AND package_version=$3").bind(org).bind(t).bind(v).fetch_one(&mut **tx).await?;
    if registered != ah || previous.as_ref().is_some_and(|p| p != &ih) {
        return Err(Problem(409, "immutable_release"));
    }
    let result = json!({"target":t,"version":v,"sha256":ah,"installer_sha256":ih,"existing":previous.is_some()});
    if previous.is_none() {
        sqlx::query("INSERT INTO ops.package_assets(org_id,target,package_version,installer_sha256,installer_signature,agent_signature,installer,agent,imported_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)").bind(org).bind(t).bind(v).bind(ih).bind(h.installer_signature).bind(h.agent_signature).bind(zip).bind(agent).bind(by)
            .execute(&mut **tx).await?;
        sqlx::query(
            "INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
         VALUES($1,gen_random_uuid()::text,$2,'import_release','ok',$3,$4)",
        )
        .bind(org)
        .bind(by)
        .bind(trace)
        .bind(&result)
        .execute(&mut **tx)
        .await?;
    }
    Ok(result)
}
pub(crate) async fn import(db: &PgPool) -> anyhow::Result<()> {
    let org = ops_mqtt::required("OPS_ORG_ID")?;
    let path = ops_mqtt::required("OPS_PORTABLE_FILE")?;
    ensure!(valid_id(&org) && std::fs::metadata(&path)?.len() <= MAX as u64);
    let s =
        settings(&auth::origin()?)?.ok_or_else(|| anyhow::anyhow!("missing enrollment config"))?;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(&org)
        .fetch_one(&mut *tx)
        .await?;
    let result = store(
        &mut tx,
        &s,
        &org,
        "provisioner",
        &id(),
        &std::fs::read(path)?,
    )
    .await
    .map_err(|e| anyhow::anyhow!("{}", e.1))?;
    tx.commit().await?;
    println!("{result}");
    Ok(())
}
async fn manager(a: &App, u: &User) -> Api<Tx> {
    config(a)?;
    let mut tx = begin(a, u).await?;
    require(&mut tx, u, "release_manager", None, None).await?;
    Ok(tx)
}
pub(in crate::http) async fn chunk(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((key, n)): Path<(String, i32)>,
    data: Bytes,
) -> Api<StatusCode> {
    let mut tx = manager(&a, &u).await?;
    check(
        valid_id(&key)
            && (0..MAX.div_ceil(PART) as i32).contains(&n)
            && (1..=PART).contains(&data.len()),
    )?;
    if n == 0 {
        sqlx::query("DELETE FROM ops.package_chunks WHERE expires_at<=now() OR (org_id=$1 AND user_id=$2 AND upload_id<>$3)")
            .bind(&u.org).bind(&u.user).bind(&key).execute(&mut *tx).await?;
    }
    let inserted=sqlx::query("INSERT INTO ops.package_chunks(org_id,user_id,upload_id,part,content)
        SELECT $1,$2,$3,$4,$5 WHERE $4=0 OR EXISTS(SELECT 1 FROM ops.package_chunks WHERE org_id=$1 AND user_id=$2 AND upload_id=$3 AND part=$4-1 AND expires_at>now())
        ON CONFLICT DO NOTHING").bind(&u.org).bind(&u.user).bind(&key).bind(n).bind(&*data).execute(&mut *tx).await?;
    if inserted.rows_affected() == 0 {
        let same:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.package_chunks WHERE org_id=$1 AND user_id=$2 AND upload_id=$3 AND part=$4 AND content=$5 AND expires_at>now())")
            .bind(&u.org).bind(&u.user).bind(&key).bind(n).bind(&*data).fetch_one(&mut *tx).await?;
        if !same {
            return Err(Problem(409, "chunk_conflict"));
        }
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::http) struct Finish {
    size: usize,
    sha256: String,
}
pub(in crate::http) async fn commit(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(b): Json<Finish>,
) -> Api<Json<Value>> {
    let _slot = slot()?;
    let mut tx = manager(&a, &u).await?;
    check(valid_id(&key) && (1..=MAX).contains(&b.size) && b.sha256.len() == 64)?;
    if register::reserve(
        &mut tx,
        &u,
        &h,
        &format!("/agent-uploads/{key}/commit"),
        &b,
        &key,
    )
    .await?
    .is_some()
    {
        return Ok(Json(json!({"existing":true})));
    }
    let mut data = Vec::with_capacity(b.size);
    {
        let rows=sqlx::query("SELECT part,content FROM ops.package_chunks WHERE org_id=$1 AND user_id=$2 AND upload_id=$3 AND expires_at>now() ORDER BY part")
            .bind(&u.org).bind(&u.user).bind(&key).fetch_all(&mut *tx).await?;
        for (i, row) in rows.iter().enumerate() {
            let bytes: &[u8] = row.try_get("content")?;
            if row.try_get::<i32, _>("part")? != i as i32
                || data.len() != i * PART
                || data.len() + bytes.len() > b.size
            {
                return Err(BAD);
            }
            data.extend_from_slice(bytes)
        }
    }
    if data.len() != b.size || sha(&data) != b.sha256 {
        return Err(BAD);
    }
    let result = store(&mut tx, config(&a)?, &u.org, &u.user, &u.trace, &data).await?;
    sqlx::query("DELETE FROM ops.package_chunks WHERE org_id=$1 AND user_id=$2 AND upload_id=$3")
        .bind(&u.org)
        .bind(&u.user)
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(result))
}
pub(in crate::http) async fn list(
    State(a): State<App>,
    Extension(u): Extension<User>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    let manager: bool = sqlx::query_scalar("SELECT ops.allowed($1,$2,'release_manager',NULL,NULL)")
        .bind(&u.org)
        .bind(&u.user)
        .fetch_one(&mut *tx)
        .await?;
    if !manager && !u.roles.iter().any(|r| r == "device_admin") {
        return Err(Problem(403, "forbidden"));
    }
    let Some(s) = a.enrollment.as_ref() else {
        return Ok(Json(json!({"available":false,"items":[]})));
    };
    let mut items:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('target',p.target,'version',p.package_version,'sha256',x.installer_sha256,
        'agent_sha256',p.sha256,'signature',x.installer_signature,'mqtt_port',$3::int,'registered_at',p.registered_at,
        'installer_size',octet_length(x.installer),'agent_size',octet_length(x.agent),'by',x.imported_by,'archived',coalesce(x.archived,false),
        'default',p.package_version=coalesce(d.package_version,$2),'devices',(SELECT count(*) FROM ops.deployments r JOIN ops.devices z USING(org_id,device_id)
        WHERE r.org_id=p.org_id AND r.ended_at IS NULL AND r.target=p.target AND r.agent_version=p.package_version AND ops.allowed(z.org_id,$4,'read',z.group_id,z.device_id)))
        FROM ops.packages p LEFT JOIN ops.package_assets x USING(org_id,target,package_version)
        LEFT JOIN ops.installer_defaults d USING(org_id,target) WHERE p.org_id=$1 ORDER BY p.target,p.registered_at DESC")
        .bind(&u.org).bind(&s.version).bind(s.port as i32).bind(&u.user).fetch_all(&mut *tx).await?;
    let running:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('target',r.target,'version',r.agent_version,'devices',count(*)) FROM ops.deployments r JOIN ops.devices z USING(org_id,device_id)
        WHERE r.org_id=$1 AND r.ended_at IS NULL AND ops.allowed(z.org_id,$2,'read',z.group_id,z.device_id)
        AND NOT EXISTS(SELECT FROM ops.packages p WHERE p.org_id=r.org_id AND p.target=r.target AND p.package_version=r.agent_version)
        GROUP BY r.target,r.agent_version").bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    items.extend(running);
    for t in TARGETS {
        let def = !items
            .iter()
            .any(|p| p["target"] == t && p["default"] == true);
        let idx = items
            .iter()
            .position(|p| p["target"] == t && p["version"] == s.version);
        let i = idx.unwrap_or_else(|| {
            items.push(json!({"target":t,"version":s.version,"default":def,"mqtt_port":s.port}));
            items.len() - 1
        });
        if items[i]["sha256"].is_null() {
            items[i]["mqtt_port"] = json!(s.port);
            items[i]["default"] = json!(def);
            items[i]["sha256"] = json!(s.packages[t]);
            items[i]["signature"] = json!(s.signatures[t]);
        }
    }
    tx.commit().await?;
    if !manager {
        items.retain(|p| p["archived"] != true && !p["sha256"].is_null())
    }
    Ok(Json(json!({"available":true,"items":items})))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::http) struct Select {
    previous: String,
    reason: String,
}
pub(in crate::http) async fn select(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((t, v)): Path<(String, String)>,
    h: HeaderMap,
    Json(b): Json<Select>,
) -> Api<Json<Value>> {
    let _slot = slot()?;
    let mut tx = manager(&a, &u).await?;
    let s = config(&a)?;
    check(
        TARGETS.contains(&t.as_str())
            && crate::release::supports_profile(&v)
            && register::label(&b.reason, 512),
    )?;
    if register::reserve(
        &mut tx,
        &u,
        &h,
        &format!("/agent-versions/{t}/{v}/default"),
        &b,
        &v,
    )
    .await?
    .is_none()
    {
        available(&mut tx, &u.org, &t, &v).await?;
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT package_version FROM ops.installer_defaults WHERE org_id=$1 AND target=$2",
        )
        .bind(&u.org)
        .bind(&t)
        .fetch_optional(&mut *tx)
        .await?;
        if previous.as_ref().unwrap_or(&s.version) != &b.previous {
            return Err(Problem(409, "default_changed"));
        }
        let artifact:Option<(Vec<u8>,String,String)>=sqlx::query_as("SELECT installer,installer_sha256,installer_signature FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3")
            .bind(&u.org).bind(&t).bind(&v).fetch_optional(&mut *tx).await?;
        if let Some((data, hash, sig)) = artifact {
            if !verified(s, &t, &v, &data, &hash, &sig) {
                return Err(BAD);
            }
            sqlx::query("INSERT INTO ops.installer_defaults VALUES($1,$2,$3) ON CONFLICT(org_id,target) DO UPDATE SET package_version=excluded.package_version")
                .bind(&u.org).bind(&t).bind(&v).execute(&mut *tx).await?;
        } else if v == s.version {
            sqlx::query("DELETE FROM ops.installer_defaults WHERE org_id=$1 AND target=$2")
                .bind(&u.org)
                .bind(&t)
                .execute(&mut *tx)
                .await?;
        } else {
            return Err(BAD);
        }
        register::audit(
            &mut tx,
            &u,
            None,
            "set_installer_default",
            json!({"target":t,"version":v,"previous":b.previous,"reason":b.reason}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"version":v})))
}
pub(in crate::http) async fn export(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((t, v)): Path<(String, String)>,
) -> Api<Response> {
    let _slot = slot()?;
    let mut tx = manager(&a, &u).await?;
    let r=sqlx::query("SELECT installer,installer_signature,agent,agent_signature FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3")
        .bind(&u.org).bind(&t).bind(&v).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    let zip: &[u8] = r.try_get("installer")?;
    let agent: &[u8] = r.try_get("agent")?;
    let mut data = Vec::with_capacity(zip.len() + agent.len() + 1031);
    data.extend_from_slice(b"ROPS1\n");
    serde_json::to_writer(
        &mut data,
        &Header {
            target: t.clone(),
            version: v.clone(),
            installer_size: zip.len(),
            installer_signature: r.try_get("installer_signature")?,
            agent_signature: r.try_get("agent_signature")?,
        },
    )
    .map_err(|_| BAD)?;
    data.push(b'\n');
    data.extend_from_slice(zip);
    data.extend_from_slice(agent);
    unpack(config(&a)?, &data)?;
    Ok((
        [
            ("content-type", "application/octet-stream".to_string()),
            (
                "content-disposition",
                format!("attachment; filename=\"remote-ops-{v}-{t}.rops\""),
            ),
        ],
        data,
    )
        .into_response())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::http) struct Archive {
    archived: bool,
    reason: String,
}
pub(in crate::http) async fn archive(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((t, v)): Path<(String, String)>,
    h: HeaderMap,
    Json(b): Json<Archive>,
) -> Api<Json<Value>> {
    let mut tx = manager(&a, &u).await?;
    let s = config(&a)?;
    check(
        TARGETS.contains(&t.as_str())
            && crate::release::supports_profile(&v)
            && register::label(&b.reason, 512),
    )?;
    if register::reserve(
        &mut tx,
        &u,
        &h,
        &format!("/agent-versions/{t}/{v}/archive"),
        &b,
        &v,
    )
    .await?
    .is_none()
    {
        if b.archived {
            let busy:bool=sqlx::query_scalar("SELECT coalesce((SELECT package_version FROM ops.installer_defaults WHERE org_id=$1 AND target=$2),$4)=$3
              OR EXISTS(SELECT FROM ops.agent_activation c JOIN ops.devices d USING(org_id,device_id)
                 WHERE c.org_id=$1 AND d.target=$2 AND c.code_digest IS NOT NULL AND c.expires_at>now() AND coalesce(c.installer_version,$4)=$3)
              OR EXISTS(SELECT FROM ops.deployments WHERE org_id=$1 AND target=$2 AND agent_version=$3 AND ended_at IS NULL)
              OR EXISTS(SELECT FROM ops.rollouts r JOIN ops.rollout_targets z USING(org_id,rollout_id) JOIN ops.devices d USING(org_id,device_id)
                 WHERE r.org_id=$1 AND d.target=$2 AND r.package_version=$3 AND r.state IN ('planned','running','paused'))")
                .bind(&u.org).bind(&t).bind(&v).bind(&s.version).fetch_one(&mut *tx).await?;
            if busy {
                return Err(Problem(409, "release_in_use"));
            }
        }
        let changed=sqlx::query("UPDATE ops.package_assets SET archived=$4 WHERE org_id=$1 AND target=$2 AND package_version=$3 AND archived<>$4")
            .bind(&u.org).bind(&t).bind(&v).bind(b.archived).execute(&mut *tx).await?;
        check(changed.rows_affected() == 1)?;
        register::audit(
            &mut tx,
            &u,
            None,
            if b.archived {
                "archive_release"
            } else {
                "restore_release"
            },
            json!({"target":t,"version":v,"reason":b.reason}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"archived":b.archived})))
}
pub(super) async fn available(
    conn: &mut sqlx::PgConnection,
    org: &str,
    t: &str,
    v: &str,
) -> Api<()> {
    let archived:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND archived)")
      .bind(org).bind(t).bind(v).fetch_one(conn).await?;
    if archived {
        return Err(Problem(409, "archived_release"));
    }
    Ok(())
}
