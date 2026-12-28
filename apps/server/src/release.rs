//! Offline installer hand-off. No package paths or commands come from the network.
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Duration, Utc};
use ops_mqtt::{id, required};
use ops_protocol::{DeploymentProfile, Health};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::{fs, path::PathBuf};

pub(crate) struct Package {
    pub bytes: Vec<u8>,
    pub digest: String,
    pub sig: Vec<u8>,
}
pub(crate) fn version(v: &str) -> Result<[u32; 3]> {
    let parts: Vec<u32> = v.split('.').map(str::parse).collect::<Result<_, _>>()?;
    ensure!(
        parts.len() == 3 && v == format!("{}.{}.{}", parts[0], parts[1], parts[2]),
        "expected x.y.z"
    );
    Ok([parts[0], parts[1], parts[2]])
}
pub(super) fn supports_profile(v: &str) -> bool {
    version(v).is_ok_and(|parts| parts >= [0, 2, 0])
}
fn verify(target: &str, v: &str) -> Result<Package> {
    version(v)?;
    let file = required("OPS_PACKAGE_FILE")?;
    ensure!(
        (1..=268435456).contains(&fs::metadata(&file)?.len()),
        "invalid package size"
    );
    verify_bytes(
        target,
        v,
        fs::read(file)?,
        fs::read(required("OPS_PACKAGE_SIGNATURE")?)?,
    )
}
fn verify_bytes(target: &str, v: &str, bytes: Vec<u8>, sig: Vec<u8>) -> Result<Package> {
    version(v)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let message = format!("remote-ops-v1\n{target}\n{v}\n{digest}\n");
    let key = fs::read(required("OPS_RELEASE_PUBLIC_KEY")?)?;
    let raw = key
        .strip_prefix(&[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ])
        .context("expected Ed25519 SPKI DER")?;
    UnparsedPublicKey::new(&ED25519, raw)
        .verify(message.as_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("package signature mismatch"))?;
    Ok(Package { digest, bytes, sig })
}
pub async fn package(db: &PgPool) -> Result<()> {
    let org = required("OPS_ORG_ID")?;
    let target = required("OPS_TARGET")?;
    ensure!(
        matches!(
            target.as_str(),
            "linux_x86_64" | "linux_arm64" | "windows_x86_64"
        ),
        "unsupported target"
    );
    let v = required("OPS_PACKAGE_VERSION")?;
    let package = verify(&target, &v)?;
    let mut tx = db.begin().await?;
    let n=sqlx::query("INSERT INTO ops.packages(org_id,target,package_version,sha256) VALUES($1,$2,$3,$4)
      ON CONFLICT(org_id,target,package_version) DO UPDATE SET sha256=excluded.sha256 WHERE ops.packages.sha256=excluded.sha256")
      .bind(&org).bind(&target).bind(&v).bind(&package.digest).execute(&mut *tx).await?;
    ensure!(
        n.rows_affected() == 1,
        "version already bound to a different artifact"
    );
    let recovery = std::env::var("OPS_ROLLBACK_ONLY").as_deref() == Ok("1");
    if recovery {
        use base64::Engine;
        sqlx::query(
            "INSERT INTO ops.rollback_assets VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
        )
        .bind(&org)
        .bind(&target)
        .bind(&v)
        .bind(package.bytes)
        .bind(base64::engine::general_purpose::STANDARD.encode(package.sig))
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,'provisioner','register_package','ok',gen_random_uuid()::text,$2)")
        .bind(&org).bind(json!({"target":target,"package_version":v,"sha256":package.digest,"recovery_copy":recovery})).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn stored(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    org: &str,
    target: &str,
    v: &str,
    recovery: bool,
) -> Result<Package> {
    use base64::Engine;
    let (bytes,sig,digest):(Vec<u8>,String,String)=sqlx::query_as("SELECT x.agent,x.agent_signature,p.sha256::text FROM ops.packages p JOIN (
        SELECT target,package_version,agent,agent_signature FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND (NOT archived OR $4)
        UNION ALL SELECT target,package_version,agent,agent_signature FROM ops.rollback_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND $4
        ) x USING(target,package_version) WHERE p.org_id=$1 LIMIT 1")
        .bind(org).bind(target).bind(v).bind(recovery).fetch_one(&mut **tx).await?;
    let package = verify_bytes(
        target,
        v,
        bytes,
        base64::engine::general_purpose::STANDARD.decode(sig)?,
    )?;
    ensure!(digest == package.digest, "registry digest mismatch");
    Ok(package)
}
pub(crate) enum Delivery<'a> {
    Automatic,
    Offline(PathBuf),
    Console { actor: &'a str, unswitched: bool },
}
pub async fn prepare(db: &PgPool) -> Result<()> {
    let org = required("OPS_ORG_ID")?;
    let dev = required("OPS_DEVICE_ID")?;
    let key = required("OPS_ROLLOUT_ID")?;
    let dir = PathBuf::from(required("OPS_OUTPUT_DIR")?);
    assemble(db.begin().await?, org, dev, key, Delivery::Offline(dir)).await
}
pub(crate) async fn assemble(
    mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
    org: String,
    dev: String,
    key: String,
    delivery: Delivery<'_>,
) -> Result<()> {
    let actor = match &delivery {
        Delivery::Automatic => "update_service",
        Delivery::Offline(_) => "provisioner",
        Delivery::Console { actor, .. } => *actor,
    };
    sqlx::query("SELECT 1 FROM ops.organizations WHERE org_id=$1 FOR UPDATE")
        .bind(&org)
        .fetch_one(&mut *tx)
        .await?;
    let row=sqlx::query("SELECT i.consumed_by::text AS operation,i.item_id::text,r.approval_id::text,d.target::text,
        r.package_version,p.sha256,r.config_version::bigint AS revision,l.snapshot,t.source_deployment::text,
        r.rollback_of::text,old.agent_version AS installed,old.config_version::bigint AS installed_config,
        least(now()+interval '30 minutes',a.authorized_until,(SELECT max(w.ends_at) FROM ops.maintenance_windows w WHERE w.org_id=d.org_id
           AND w.device_id=d.device_id AND w.cancelled_at IS NULL AND w.starts_at<=now())) AS deadline
        FROM ops.rollouts r JOIN ops.rollout_targets t USING(org_id,rollout_id) JOIN ops.devices d USING(org_id,device_id)
        JOIN ops.device_latest l USING(org_id,device_id) JOIN ops.approvals a USING(org_id,approval_id)
        JOIN ops.approval_items i USING(org_id,approval_id,device_id)
        JOIN ops.deployments old ON old.org_id=d.org_id AND old.device_id=d.device_id AND old.deployment_id=t.source_deployment
        LEFT JOIN ops.packages p ON p.org_id=r.org_id AND p.target=d.target AND p.package_version=r.package_version
        WHERE r.org_id=$1 AND r.rollout_id=$2 AND t.device_id=$3 AND r.state='running' AND t.state='ready'
          AND a.state='approved' AND a.authorized_until>now() AND i.consumed_at IS NOT NULL
          AND ops.allowed(a.org_id,a.applicant,'release_manager',NULL,NULL) AND ops.allowed(a.org_id,a.reviewer,'approver',NULL,NULL)
          AND NOT EXISTS(SELECT FROM ops.incidents n JOIN ops.alert_instances e USING(org_id,alert_id)
              WHERE n.org_id=d.org_id AND e.device_id=d.device_id AND n.state='executing')
          AND old.ended_at IS NULL AND old.target=d.target AND t.source_version=d.version AND d.state='enabled'
          AND (r.rollback_of IS NOT NULL OR (NOT l.closed AND l.heartbeat_at>now()-interval '60 seconds'
              AND l.snapshot->>'deployment_id'=t.source_deployment AND l.snapshot->>'degraded'='false'
              AND EXISTS(SELECT 1 FROM ops.active_ingest WHERE subscribed_at<=l.heartbeat_at)))
          AND EXISTS(SELECT 1 FROM ops.device_credentials c WHERE c.device_id=d.device_id AND c.org_id=d.org_id AND c.identity_epoch=l.identity_epoch AND c.state='active' AND c.expires_at>now())
          AND EXISTS(SELECT 1 FROM ops.maintenance_windows w WHERE w.org_id=d.org_id AND w.device_id=d.device_id AND w.cancelled_at IS NULL AND w.starts_at<=now() AND w.ends_at>now())
        FOR UPDATE OF d,r,t")
        .bind(&org).bind(&key).bind(&dev).fetch_one(&mut *tx).await.context("target not eligible, check wave, approval, maintenance window and heartbeat")?;
    let automatic:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.auto_updates WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3)")
      .bind(&org).bind(&key).bind(&dev).fetch_one(&mut *tx).await?;
    ensure!(
        automatic == matches!(delivery, Delivery::Automatic),
        "delivery mode mismatch"
    );
    let target: String = row.try_get("target")?;
    let old: String = row.try_get("source_deployment")?;
    let op: String = row.try_get("operation")?;
    let snap: Value = row.try_get("snapshot")?;
    let rollback: Option<String> = row.try_get("rollback_of")?;
    let (prior, before) = if rollback.is_some() {
        (
            row.try_get::<&str, _>("installed")?,
            row.try_get::<i64, _>("installed_config")?,
        )
    } else {
        (
            snap["agent_version"]
                .as_str()
                .context("missing source version")?,
            snap["config_version"]
                .as_i64()
                .context("missing source config")?,
        )
    };
    let package: Option<String> = row.try_get("package_version")?;
    let release = package.as_deref().unwrap_or(prior);
    ensure!(supports_profile(release), "agent lacks deployment profiles");
    let revision = row
        .try_get::<Option<i64>, _>("revision")?
        .unwrap_or(if rollback.is_some() { 1 } else { before });
    let mut journal_source = old.clone();
    let mut services = snap["services"]
        .as_object()
        .map(|o| o.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    if let Some(source) = &rollback {
        ensure!(package.is_some(), "recovery requires a registered package");
        // A recovery may replace exactly the operation being recovered. No unlocked interval.
        let previous=sqlx::query("SELECT t.source_deployment::text,t.operation_id::text,t.state,t.evidence FROM ops.rollout_targets t
            JOIN ops.rollouts r USING(org_id,rollout_id)
            WHERE t.org_id=$1 AND t.rollout_id=$2 AND t.device_id=$3 AND t.deployment_id=$4
              AND r.rollback_of IS NULL AND r.state IN ('paused','completed','failed')
              AND t.state IN ('verified','verifying','unconfirmed') AND t.evidence->>'previous_agent'=$5
              AND (t.evidence->>'previous_config')::bigint=$6 FOR UPDATE OF t,r")
            .bind(&org).bind(source).bind(&dev).bind(&old).bind(release).bind(revision)
            .fetch_one(&mut *tx).await.context("recovery no longer matches the original deployment")?;
        // A failed upgrade may have stopped reporting services. Verify the original set on recovery.
        let original: Value = previous.try_get("evidence")?;
        services = serde_json::from_value(original["required_services"].clone())?;
        let local = match delivery {
            Delivery::Offline(_) => std::env::var("OPS_RECOVERY_JOURNAL_DEPLOYMENT").ok(),
            Delivery::Console {
                unswitched: true, ..
            } => {
                ensure!(
                    previous.try_get::<&str, _>("state")? != "verified",
                    "already applied"
                );
                Some(previous.try_get::<String, _>("source_deployment")?)
            }
            _ => None,
        };
        if let Some(local) = local {
            ensure!(
                local == old || local == previous.try_get::<String, _>("source_deployment")?,
                "unrelated local journal"
            );
            journal_source = local;
        }
        if previous.try_get::<&str, _>("state")? != "verified" {
            let n=sqlx::query("UPDATE ops.device_operations SET phase='closed',released_at=now(),version=version+1
               WHERE org_id=$1 AND device_id=$2 AND operation_id=$3 AND kind='rollout' AND released_at IS NULL")
                .bind(&org).bind(&dev).bind(previous.try_get::<String,_>("operation_id")?).execute(&mut *tx).await?;
            ensure!(n.rows_affected() == 1, "operation no longer reserved");
            sqlx::query("UPDATE ops.rollout_targets SET state='superseded' WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3")
               .bind(&org).bind(source).bind(&dev).execute(&mut *tx).await?;
        }
        sqlx::query("UPDATE ops.rollout_targets SET state='cancelled' WHERE org_id=$1 AND rollout_id=$2 AND state IN ('waiting','ready')")
           .bind(&org).bind(source).execute(&mut *tx).await?;
        sqlx::query("UPDATE ops.rollouts SET state='failed',version=version+1 WHERE org_id=$1 AND rollout_id=$2 AND state='paused'")
           .bind(&org).bind(source).execute(&mut *tx).await?;
    } else {
        ensure!(
            version(release)? >= version(prior)?
                && revision >= before
                && (revision > before || release != prior),
            "downgrade or no change"
        );
    }
    if !matches!(delivery, Delivery::Offline(_)) && rollback.is_none() {
        ensure!(supports_profile(prior), "unsupported source");
        stored(&mut tx, &org, &target, prior, true)
            .await
            .context("missing recovery package")?;
        ensure!(before==1 || sqlx::query_scalar::<_,bool>("select exists(select from ops.config_revisions where org_id=$1 and target=$2 and version=$3)").bind(&org).bind(&target).bind(before).fetch_one(&mut *tx).await?, "missing recovery config");
    }
    let artifact = if package.is_some() {
        let verified = if matches!(delivery, Delivery::Offline(_))
            && (std::env::var_os("OPS_PACKAGE_FILE").is_some()
                || std::env::var_os("OPS_PACKAGE_SIGNATURE").is_some())
        {
            verify(&target, release)?
        } else {
            stored(&mut tx, &org, &target, release, rollback.is_some()).await?
        };
        ensure!(
            Some(&verified.digest) == row.try_get::<Option<String>, _>("sha256")?.as_ref(),
            "artifact changed"
        );
        Some(verified)
    } else {
        None
    };
    let period: Option<i32> = sqlx::query_scalar(
        "SELECT (definition->>'probe_interval_secs')::integer FROM ops.config_revisions
         WHERE org_id=$1 AND version=$2 AND target=$3",
    )
    .bind(&org)
    .bind(revision)
    .bind(&target)
    .fetch_optional(&mut *tx)
    .await?;
    let profile = DeploymentProfile {
        device_id: dev.clone(),
        target: target.clone(),
        previous_deployment: journal_source,
        deployment_id: id(),
        operation_id: op.clone(),
        agent_version: release.into(),
        config_version: revision as u64,
        probe_interval_secs: period.map(|n| n as u64),
    };
    profile.validate(&dev, &target, release)?;
    let deployment = &profile.deployment_id;
    let mut deadline: DateTime<Utc> = row.try_get("deadline")?;
    ensure!(deadline > Utc::now(), "window closed");
    if !matches!(delivery, Delivery::Offline(_)) {
        ensure!(
            deadline > Utc::now() + Duration::seconds(observation_secs()?),
            "insufficient observation time"
        );
    }
    if automatic {
        let seconds = observation_secs()?;
        ensure!(
            deadline > Utc::now() + Duration::seconds(seconds + 90),
            "window too short"
        );
        let interval:Option<i32>=sqlx::query_scalar("SELECT (definition->>'probe_interval_secs')::integer FROM ops.config_revisions WHERE org_id=$1 AND version=$2 AND target=$3")
           .bind(&org).bind(before).bind(&target).fetch_optional(&mut *tx).await?;
        let recovery:String=sqlx::query_scalar("SELECT recovery::text FROM ops.auto_updates WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3 AND phase='downloading' FOR UPDATE")
           .bind(&org).bind(&key).bind(&dev).fetch_one(&mut *tx).await?;
        let restore = DeploymentProfile {
            device_id: dev.clone(),
            target: target.clone(),
            previous_deployment: deployment.clone(),
            deployment_id: recovery,
            operation_id: op.clone(),
            agent_version: prior.into(),
            config_version: before as u64,
            probe_interval_secs: interval.map(|x| x as u64),
        };
        restore.validate(&dev, &target, prior)?;
        let end = deadline.min(Utc::now() + Duration::seconds(seconds + 150));
        deadline = end;
        let permit = json!({"profile":profile,"restore":restore,"until":end.timestamp(),"hash":artifact.as_ref().context("no package")?.digest});
        sqlx::query("UPDATE ops.auto_updates SET phase='trial',touched_at=now(),permit=$4 WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3").bind(&org).bind(&key).bind(&dev).bind(permit).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO ops.device_operations(org_id,operation_id,device_id,kind,approval_id,item_id,phase)
        VALUES($1,$2,$3,'rollout',$4,$5,'verifying')")
        .bind(&org).bind(&op).bind(&dev).bind(row.try_get::<String,_>("approval_id")?).bind(row.try_get::<String,_>("item_id")?).execute(&mut *tx).await?;
    sqlx::query("UPDATE ops.deployments SET ended_at=now() WHERE org_id=$1 AND device_id=$2 AND deployment_id=$3")
        .bind(&org).bind(&dev).bind(&old).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.deployments(org_id,device_id,deployment_id,target,agent_version,started_at,config_version)
        VALUES($1,$2,$3,$4,$5,now(),$6)").bind(&org).bind(&dev).bind(deployment).bind(&target).bind(release).bind(revision).execute(&mut *tx).await?;
    sqlx::query("UPDATE ops.devices SET version=version+1 WHERE org_id=$1 AND device_id=$2")
        .bind(&org)
        .bind(&dev)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE ops.device_latest SET closed=true,link='offline',version=version+1 WHERE org_id=$1 AND device_id=$2").bind(&org).bind(&dev).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM ops.alert_progress WHERE org_id=$1 AND device_id=$2")
        .bind(&org)
        .bind(&dev)
        .execute(&mut *tx)
        .await?;
    let evidence = json!({"rollback_of":rollback,"previous_agent":prior,"previous_config":before,"agent_version":release,"config_version":revision,
        "required_services":services});
    sqlx::query("UPDATE ops.rollout_targets SET deployment_id=$4,operation_id=$5,state='verifying',deadline=$6,evidence=$7
        WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3")
        .bind(&org).bind(&key).bind(&dev).bind(deployment).bind(&op).bind(deadline).bind(&evidence).execute(&mut *tx).await?;
    sqlx::query("UPDATE ops.rollouts SET version=version+1 WHERE org_id=$1 AND rollout_id=$2")
        .bind(&org)
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,$6,$2,$5,'ok',$3,$4)")
        .bind(&org).bind(&dev).bind(&op).bind(json!({"rollout_id":key,"deployment_id":deployment,"rollback_of":rollback})).bind(if rollback.is_some(){"prepare_rollback"}else{"prepare_rollout"}).bind(actor).execute(&mut *tx).await?;
    // A new directory only. The installer must check the exit code and committed operation before switching.
    if let Delivery::Offline(dir) = delivery {
        fs::create_dir(&dir)?;
        if let Some(p) = artifact {
            fs::write(dir.join("agent.bin"), p.bytes)?;
        }
        fs::write(
            dir.join("profile.json"),
            serde_json::to_vec_pretty(&profile)?,
        )?;
        fs::write(
            dir.join("previous.json"),
            serde_json::to_vec_pretty(&evidence)?,
        )?;
    } else if !automatic {
        sqlx::query("insert into ops.deployment_handoffs(org_id,rollout_id,device_id,profile,created_by) values($1,$2,$3,$4,$5)").bind(&org).bind(&key).bind(&dev).bind(json!(profile)).bind(actor).execute(&mut *tx).await?;
    }
    ensure!(deadline > Utc::now(), "window closed");
    tx.commit().await?;
    Ok(())
}
pub(crate) fn observation_secs() -> Result<i64> {
    let seconds = std::env::var("OPS_OBSERVATION_SECS")
        .unwrap_or_else(|_| "600".into())
        .parse::<i64>()?;
    ensure!(
        (30..=3600).contains(&seconds),
        "invalid observation duration"
    );
    Ok(seconds)
}
pub fn start(db: PgPool) -> Result<()> {
    let seconds = observation_secs()?;
    tokio::spawn(async move {
        loop {
            if let Err(e) = observe(&db, seconds).await {
                eprintln!("release observation failed: {e}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    });
    Ok(())
}
async fn observe(db: &PgPool, seconds: i64) -> Result<()> {
    // Expired plans must never hold future waves open. In-flight permits
    // are reconciled independently, including an acknowledgement lost in transit.
    sqlx::query("UPDATE ops.rollouts r SET state='paused',version=r.version+1 FROM ops.approvals a
        WHERE (a.org_id,a.approval_id)=(r.org_id,r.approval_id) AND r.state='running'
        AND EXISTS(SELECT FROM ops.auto_updates z WHERE (z.org_id,z.rollout_id)=(r.org_id,r.rollout_id)
         AND (a.authorized_until<=now() OR NOT ops.allowed(a.org_id,a.applicant,'release_manager',NULL,NULL)
         OR NOT ops.allowed(a.org_id,a.reviewer,'approver',NULL,NULL)
         OR (z.phase IN ('trial','accept') AND (z.permit->>'until')::bigint<=extract(epoch FROM now()))))").execute(db).await?;
    let ids:Vec<(String,String,String)>=sqlx::query_as("SELECT org_id::text,rollout_id::text,device_id::text FROM ops.rollout_targets
       WHERE state IN ('verifying','unconfirmed') ORDER BY last_seen NULLS FIRST,device_id LIMIT 500")
       .fetch_all(db).await?;
    for (org, key, dev) in ids {
        let mut tx = db.begin().await?;
        let Some(row)=sqlx::query("SELECT clock_timestamp() AS observed_at,l.identity_epoch::bigint,l.connect_seq::bigint,l.connection_id::text,l.closed,l.presence_seq::bigint,
            l.heartbeat_at,l.snapshot,t.deployment_id::text,t.evidence,t.operation_id::text,t.observed_since,t.last_seen,t.state,t.deadline,
            (d.state='enabled' AND c.state='active' AND c.expires_at>now()) AS enabled,
            EXISTS(SELECT 1 FROM ops.active_ingest WHERE subscribed_at<=l.heartbeat_at) AS fresh_link
            FROM ops.rollouts r JOIN ops.rollout_targets t USING(org_id,rollout_id)
            JOIN ops.devices d USING(org_id,device_id) JOIN ops.device_latest l USING(org_id,device_id)
            JOIN ops.device_credentials c USING(org_id,device_id,identity_epoch)
            WHERE t.org_id=$1 AND t.rollout_id=$2 AND t.device_id=$3 AND t.state IN ('verifying','unconfirmed') FOR UPDATE OF r,t,d SKIP LOCKED")
            .bind(&org).bind(&key).bind(&dev).fetch_optional(&mut *tx).await? else{continue};
        let now: DateTime<Utc> = row.try_get("observed_at")?;
        let l = ops_server_core::latest(&row)?.context("missing snapshot")?;
        let s = &l.snapshot;
        let mut evidence: Value = row.try_get("evidence")?;
        let operation: String = row.try_get("operation_id")?;
        let started: Option<DateTime<Utc>> = row.try_get("observed_since")?;
        let last: Option<DateTime<Utc>> = row.try_get("last_seen")?;
        let deadline: DateTime<Utc> = row.try_get("deadline")?;
        let current = s.deployment_id.as_deref() == Some(row.try_get::<&str, _>("deployment_id")?)
            && l.link(now) == "online"
            && row.try_get::<bool, _>("fresh_link")?;
        let mismatch = current
            && (s.agent_version.as_deref() != evidence["agent_version"].as_str()
                || s.config_version != evidence["config_version"].as_u64());
        let unhealthy = current && (s.degraded || s.health(now) == Health::Unhealthy);
        let services = evidence["required_services"]
            .as_array()
            .is_some_and(|names| {
                names
                    .iter()
                    .all(|name| s.services.contains_key(name.as_str().unwrap_or_default()))
            });
        let good = current
            && !mismatch
            && !unhealthy
            && row.try_get::<bool, _>("enabled")?
            && services
            && (s.services.is_empty() || s.health(now) == Health::Healthy)
            && s.freshness(now) == "fresh";
        let continuous = last.is_some_and(|t| t <= now && now - t < Duration::seconds(15))
            && evidence["connection_id"] == l.origin.connection_id;
        let since = if good {
            Some(started.filter(|_| continuous).unwrap_or(now))
        } else {
            None
        };
        if good {
            evidence["connection_id"] = json!(l.origin.connection_id);
        }
        let verified = since.is_some_and(|start| {
            now - start >= Duration::seconds(seconds) && l.heartbeat_at.is_some_and(|t| t > start)
        });
        let pause = mismatch
            || unhealthy
            || deadline <= now
            || !row.try_get::<bool, _>("enabled")?
            || (started.is_some() && !good);
        let prev: &str = row.try_get("state")?;
        let auto:Option<String>=sqlx::query_scalar("SELECT phase FROM ops.auto_updates WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3 FOR UPDATE")
            .bind(&org).bind(&key).bind(&dev).fetch_optional(&mut *tx).await?;
        let state = if let Some(phase) = auto.as_deref() {
            let outcome = if phase == "restoring" && verified {
                "restored"
            } else if phase == "restoring" {
                "restoring"
            } else if matches!(phase, "blocked" | "revert" | "accept") {
                phase
            } else if pause {
                "revert"
            } else if verified {
                "accept"
            } else {
                phase
            };
            if outcome != phase {
                sqlx::query("UPDATE ops.auto_updates SET phase=$4,touched_at=now(),reason=CASE WHEN $4='revert' THEN $5 ELSE reason END WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3").bind(&org).bind(&key).bind(&dev).bind(outcome).bind(if unhealthy{"degraded"}else if mismatch{"mismatch"}else{"health_timeout"}).execute(&mut *tx).await?;
            }
            match outcome {
                "restored" => "restored",
                "revert" | "blocked" => "unconfirmed",
                "restoring" if pause || prev == "unconfirmed" => "unconfirmed",
                "accept" if pause || prev == "unconfirmed" => "unconfirmed",
                _ => "verifying",
            }
        } else if verified {
            "verified"
        } else if pause || prev == "unconfirmed" {
            "unconfirmed"
        } else {
            "verifying"
        };
        evidence["reason"] = json!(if state == "verified" || state == "restored" {
            "accepted"
        } else if mismatch {
            "version_mismatch"
        } else if unhealthy {
            "degraded"
        } else if !current {
            "awaiting_heartbeat"
        } else if good {
            "observing"
        } else {
            "awaiting_samples"
        });
        sqlx::query(
            "UPDATE ops.rollout_targets SET state=$4,observed_since=$5,last_seen=now(),evidence=$6
          WHERE org_id=$1 AND rollout_id=$2 AND device_id=$3",
        )
        .bind(&org)
        .bind(&key)
        .bind(&dev)
        .bind(state)
        .bind(since)
        .bind(&evidence)
        .execute(&mut *tx)
        .await?;
        if state != prev {
            let verified = matches!(state, "verified" | "restored");
            sqlx::query("UPDATE ops.device_operations SET phase=CASE WHEN $3 THEN 'closed' ELSE 'unconfirmed' END,
                released_at=CASE WHEN $3 THEN now() END,version=version+1 WHERE org_id=$1 AND operation_id=$2 AND released_at IS NULL")
              .bind(&org).bind(&operation).bind(verified).execute(&mut *tx).await?;
            sqlx::query("UPDATE ops.rollouts SET version=version+1,state=CASE WHEN state='failed' THEN state WHEN NOT $3 THEN 'paused'
                WHEN NOT EXISTS(SELECT 1 FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state<>'verified') THEN 'completed' ELSE state END
                WHERE org_id=$1 AND rollout_id=$2")
              .bind(&org).bind(&key).bind(verified).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
                VALUES($1,gen_random_uuid()::text,'observer_service',$2,'verify_rollout',$3,$4,$5)")
                .bind(&org).bind(&dev).bind(state).bind(operation).bind(json!({"rollout_id":key,"evidence":evidence})).execute(&mut *tx).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_release_versions() {
        assert!(version("0.10.0").unwrap() > version("0.9.12").unwrap());
        for invalid in ["1.2", "0.01.0", "1.1.1\n", "1.2.3.4", "v1.2.3", "1.2.x"] {
            assert!(version(invalid).is_err());
        }
    }
}
