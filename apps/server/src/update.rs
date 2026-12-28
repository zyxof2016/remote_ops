//! Only the mTLS device endpoint can call this module. Scope and artifact paths
//! are always resolved from an approved rollout, never from the request.
use crate::release::{self, Delivery};
use anyhow::{ensure, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use ops_protocol::valid_id;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Row, Transaction};

type Tx = Transaction<'static, Postgres>;
type Response = (Value, Vec<u8>);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub action: String,
    pub nonce: String,
    pub job: String,
    source: String,
    hash: String,
    target: String,
    updater: String,
    free: i64,
}
fn status(s: &str) -> Response {
    (json!({"status":s}), vec![])
}
async fn audit(tx: &mut Tx, org: &str, dev: &str, job: &str, phase: &str) -> Result<()> {
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
      VALUES($1,gen_random_uuid()::text,'update_service',$2,'automatic_update',$4,$3,jsonb_build_object('rollout_id',$3::text))")
      .bind(org).bind(dev).bind(job).bind(phase).execute(&mut **tx).await?;
    Ok(())
}

async fn healthy(tx: &mut Tx, org: &str, dev: &str, deployment: &str) -> Result<bool> {
    let row=sqlx::query("SELECT l.identity_epoch::bigint,l.connect_seq::bigint,l.connection_id::text,l.closed,l.presence_seq::bigint,l.heartbeat_at,l.snapshot,
      EXISTS(SELECT FROM ops.active_ingest WHERE subscribed_at<=l.heartbeat_at) AS fresh_link
      FROM ops.device_latest l WHERE l.org_id=$1 AND l.device_id=$2 FOR SHARE")
        .bind(org).bind(dev).fetch_one(&mut **tx).await?;
    let now = Utc::now();
    let Some(l) = ops_server_core::latest(&row)? else {
        return Ok(false);
    };
    let s = &l.snapshot;
    Ok(l.link(now) == "online"
        && row.try_get::<bool, _>("fresh_link")?
        && s.deployment_id.as_deref() == Some(deployment)
        && !s.degraded
        && s.freshness(now) == "fresh"
        && (s.services.is_empty() || s.health(now) == ops_protocol::Health::Healthy))
}

async fn download(tx: &mut Tx, org: &str, dev: &str, q: &Request) -> Result<Response> {
    ensure!(
        valid_id(&q.source) && q.hash.len() == 64 && q.hash.bytes().all(|c| c.is_ascii_hexdigit())
    );
    sqlx::query("INSERT INTO ops.update_clients(org_id,device_id,deployment_id,digest,updater,free_bytes) VALUES($1,$2,$3,$4,$5,$6)
      ON CONFLICT(org_id,device_id) DO UPDATE SET seen_at=now(),deployment_id=excluded.deployment_id,digest=excluded.digest,updater=excluded.updater,free_bytes=excluded.free_bytes")
        .bind(org).bind(dev).bind(&q.source).bind(&q.hash).bind(&q.updater).bind(q.free).execute(&mut **tx).await?;
    if q.free < 128 * 1024 * 1024 {
        return Ok(status("idle"));
    }
    let row:Option<(String,String,String,bool)>=sqlx::query_as("SELECT z.rollout_id::text,p.agent_version,r.package_version,r.rollback_of IS NOT NULL
        FROM ops.auto_updates z JOIN ops.rollout_targets t USING(org_id,rollout_id,device_id)
        JOIN ops.rollouts r USING(org_id,rollout_id) JOIN ops.approvals a USING(org_id,approval_id)
        JOIN ops.devices d USING(org_id,device_id) JOIN ops.device_latest l USING(org_id,device_id)
        JOIN ops.deployments p USING(org_id,device_id)
        WHERE z.org_id=$1 AND z.device_id=$2 AND z.source_hash=$3 AND t.source_deployment=$4 AND t.source_version=d.version
        AND p.deployment_id=$4 AND p.ended_at IS NULL AND p.agent_version=l.snapshot->>'agent_version'
        AND t.state='ready' AND r.state='running' AND z.phase IN ('queued','downloading')
        AND a.state='approved' AND a.authorized_until>now() AND ops.allowed(a.org_id,a.applicant,'release_manager',NULL,NULL)
        AND ops.allowed(a.org_id,a.reviewer,'approver',NULL,NULL) AND NOT l.closed AND l.heartbeat_at>now()-interval '60 seconds'
        AND EXISTS(SELECT FROM ops.maintenance_windows w WHERE w.org_id=$1 AND w.device_id=$2 AND w.cancelled_at IS NULL AND w.starts_at<=now() AND w.ends_at>now())
        AND NOT EXISTS(SELECT FROM ops.device_operations o WHERE o.org_id=$1 AND o.device_id=$2 AND released_at IS NULL)
        FOR UPDATE OF z,r,t").bind(org).bind(dev).bind(&q.hash).bind(&q.source).fetch_optional(&mut **tx).await?;
    let Some((job, previous, version, rollback)) = row else {
        return Ok(status("idle"));
    };
    let old = release::stored(tx, org, &q.target, &previous, true).await?;
    ensure!(q.hash == old.digest);
    let new = release::stored(tx, org, &q.target, &version, rollback).await?;
    ensure!(new.bytes.len() <= 32 * 1024 * 1024);
    let n=sqlx::query("UPDATE ops.auto_updates SET phase='downloading',touched_at=now() WHERE org_id=$1 AND device_id=$2 AND rollout_id=$3 AND phase='queued'")
        .bind(org).bind(dev).bind(&job).execute(&mut **tx).await?;
    if n.rows_affected() > 0 {
        audit(tx, org, dev, &job, "downloading").await?;
    }
    Ok((
        json!({"stage":{"job":job,"source":q.source,"old":{"version":previous,"hash":old.digest,"signature":B64.encode(old.sig)},
      "new":{"version":version,"hash":new.digest,"signature":B64.encode(new.sig)}}}),
        new.bytes,
    ))
}
async fn advance(tx: &mut Tx, org: &str, job: &str) -> Result<()> {
    // The rollout row serializes the last acknowledgements in a wave.
    sqlx::query("UPDATE ops.rollouts SET version=version+1,state=CASE WHEN NOT EXISTS(
         SELECT FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state<>'verified') THEN 'completed' ELSE state END
         WHERE org_id=$1 AND rollout_id=$2").bind(org).bind(job).execute(&mut **tx).await?;
    sqlx::query("UPDATE ops.rollout_targets SET state='ready' WHERE org_id=$1 AND rollout_id=$2 AND ordinal IN
      (SELECT ordinal FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state='waiting' ORDER BY ordinal LIMIT
       (SELECT max_parallel FROM ops.rollouts WHERE org_id=$1 AND rollout_id=$2))
      AND NOT EXISTS(SELECT FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state NOT IN ('verified','waiting'))")
      .bind(org).bind(job).execute(&mut **tx).await?;
    Ok(())
}
async fn restore(tx: &mut Tx, org: &str, dev: &str, job: &str, p: &Value) -> Result<()> {
    let profile: ops_protocol::DeploymentProfile = serde_json::from_value(p["restore"].clone())?;
    ensure!(profile.device_id == dev);
    let n=sqlx::query("UPDATE ops.deployments SET ended_at=now() WHERE org_id=$1 AND device_id=$2 AND deployment_id=$3 AND ended_at IS NULL")
        .bind(org).bind(dev).bind(&profile.previous_deployment).execute(&mut **tx).await?;
    ensure!(n.rows_affected() == 1);
    sqlx::query("INSERT INTO ops.deployments(org_id,device_id,deployment_id,target,agent_version,started_at,config_version)
        VALUES($1,$2,$3,$4,$5,now(),$6)").bind(org).bind(dev).bind(&profile.deployment_id).bind(&profile.target)
        .bind(&profile.agent_version).bind(profile.config_version as i64).execute(&mut **tx).await?;
    sqlx::query("UPDATE ops.devices SET version=version+1 WHERE org_id=$1 AND device_id=$2")
        .bind(org)
        .bind(dev)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE ops.device_latest SET closed=true,link='offline',version=version+1 WHERE org_id=$1 AND device_id=$2")
        .bind(org).bind(dev).execute(&mut **tx).await?;
    sqlx::query("UPDATE ops.rollout_targets SET deployment_id=$4,observed_since=NULL,last_seen=NULL,state='verifying',
        deadline=now()+interval '30 minutes',evidence=(evidence-'connection_id')||jsonb_build_object('agent_version',$5::text,
        'config_version',$6::bigint,'reason','awaiting_recovery','failed_deployment',$7::text) WHERE org_id=$1 AND device_id=$2 AND rollout_id=$3")
        .bind(org).bind(dev).bind(job).bind(&profile.deployment_id).bind(&profile.agent_version)
        .bind(profile.config_version as i64).bind(&profile.previous_deployment).execute(&mut **tx).await?;
    Ok(())
}
pub async fn exchange(db: &PgPool, device: &(String, String), q: &Request) -> Result<Response> {
    let (dev, serial) = device;
    ensure!(valid_id(&q.nonce) && release::version(&q.updater)? >= [0, 2, 4]);
    let mut tx = db.begin().await?;
    let org:String=sqlx::query_scalar("SELECT d.org_id::text FROM ops.devices d JOIN ops.device_credentials c USING(org_id,device_id)
       JOIN ops.organizations g USING(org_id)
       WHERE d.device_id=$1 AND c.issuer_serial=$2 AND d.target=$3 AND d.state='enabled' AND c.identity_epoch=1
         AND c.state='active' AND c.expires_at>clock_timestamp() AND c.broker_confirmed_at IS NOT NULL
         AND NOT (SELECT frozen FROM ops.ingest_lease) FOR UPDATE OF g,d,c")
        .bind(dev).bind(serial).bind(&q.target).fetch_one(&mut *tx).await?;
    if q.action == "poll" {
        let reply = download(&mut tx, &org, dev, q).await?;
        tx.commit().await?;
        return Ok(reply);
    }
    let job = &q.job;
    ensure!(valid_id(job));
    let row=sqlx::query("SELECT z.phase,z.source_hash,z.permit,t.source_deployment::text,t.operation_id::text,
        r.state='running' AND t.state='ready' AND a.authorized_until>now() AND
        NOT EXISTS(SELECT FROM ops.device_renewals n WHERE n.device_id=$2 AND n.committed_at IS NULL AND n.abandoned_at IS NULL AND n.staged_at>now()-interval '24 hours') AS runnable
        FROM ops.auto_updates z JOIN ops.rollout_targets t USING(org_id,device_id,rollout_id)
        JOIN ops.rollouts r USING(org_id,rollout_id) JOIN ops.approvals a USING(org_id,approval_id)
        WHERE z.org_id=$1 AND z.device_id=$2 AND z.rollout_id=$3 FOR UPDATE OF r,t,z")
        .bind(&org).bind(dev).bind(job).fetch_one(&mut *tx).await?;
    let phase: &str = row.try_get("phase")?;
    let permit = row
        .try_get::<Option<Value>, _>("permit")?
        .unwrap_or_default();
    let source = q.hash == row.try_get::<&str, _>("source_hash")?
        && q.source == row.try_get::<&str, _>("source_deployment")?;
    let candidate = permit["profile"]["deployment_id"] == q.source && permit["hash"] == q.hash;
    let live = permit["until"]
        .as_i64()
        .is_some_and(|t| t > Utc::now().timestamp());
    let (next, reason) = match q.action.as_str() {
        "ready" if source => {
            if phase == "cancelled" || phase == "failed" {
                return Ok(status("cancel"));
            }
            if phase == "downloading" {
                if !row.try_get::<bool, _>("runnable")?
                    || !healthy(&mut tx, &org, dev, &q.source).await?
                {
                    return Ok(status("wait"));
                }
                release::assemble(
                    tx,
                    org.clone(),
                    dev.clone(),
                    job.clone(),
                    Delivery::Automatic,
                )
                .await?;
                let p:Value=sqlx::query_scalar("SELECT permit FROM ops.auto_updates WHERE org_id=$1 AND device_id=$2 AND rollout_id=$3")
                    .bind(&org).bind(dev).bind(job).fetch_one(db).await?;
                return Ok((json!({"status":"start","permit":p}), vec![]));
            }
            ensure!(matches!(phase, "trial" | "revert" | "blocked"));
            // Lost switch response. No second grant after an interruption.
            return Ok((json!({"status":"revert","permit":permit}), vec![]));
        }
        "health" if candidate => {
            if phase == "accept" && !healthy(&mut tx, &org, dev, &q.source).await? {
                return Ok(status("revert"));
            }
            return Ok(status(match phase {
                "accept" if live => "accept",
                "trial" if live => "wait",
                _ => "revert",
            }));
        }
        "committed" if candidate => {
            if phase == "committed" {
                return Ok(status("ack"));
            }
            ensure!(phase == "accept");
            let op: &str = row.try_get("operation_id")?;
            let good:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.device_latest l JOIN ops.rollout_targets t USING(org_id,device_id)
             WHERE l.org_id=$1 AND l.device_id=$2 AND t.rollout_id=$3 AND l.snapshot->>'deployment_id'=t.deployment_id AND NOT l.closed
             AND l.heartbeat_at>now()-interval '60 seconds' AND t.last_seen>now()-interval '15 seconds' AND t.observed_since IS NOT NULL
             AND t.evidence->>'reason'='observing')").bind(&org).bind(dev).bind(job).fetch_one(&mut *tx).await?;
            if !good || !healthy(&mut tx, &org, dev, &q.source).await? {
                return Ok(status("wait"));
            }
            sqlx::query("UPDATE ops.rollout_targets SET state='verified',evidence=evidence||'{\"reason\":\"accepted\"}'::jsonb WHERE org_id=$1 AND device_id=$2 AND rollout_id=$3")
                .bind(&org).bind(dev).bind(job).execute(&mut *tx).await?;
            sqlx::query("UPDATE ops.device_operations SET phase='closed',released_at=now(),version=version+1 WHERE org_id=$1 AND operation_id=$2 AND released_at IS NULL")
                .bind(&org).bind(op).execute(&mut *tx).await?;
            advance(&mut tx, &org, job).await?;
            ("committed", None)
        }
        "restored"
            if permit["restore"]["deployment_id"] == q.source
                && q.hash == row.try_get::<&str, _>("source_hash")? =>
        {
            if matches!(phase, "restoring" | "restored") {
                return Ok(status("ack"));
            }
            ensure!(matches!(phase, "trial" | "accept" | "revert" | "blocked"));
            restore(&mut tx, &org, dev, job, &permit).await?;
            ("restoring", Some("local_recovery"))
        }
        "rejected" if source => {
            if matches!(phase, "failed" | "cancelled") {
                return Ok(status("ack"));
            }
            ensure!(phase == "downloading");
            sqlx::query("UPDATE ops.rollout_targets SET state='failed' WHERE org_id=$1 AND device_id=$2 AND rollout_id=$3")
                .bind(&org).bind(dev).bind(job).execute(&mut *tx).await?;
            ("failed", Some("staging_failed"))
        }
        "blocked" if matches!(phase, "trial" | "revert" | "accept" | "blocked") => {
            ("blocked", Some("recovery_failed"))
        }
        _ => anyhow::bail!("out of order update receipt"),
    };
    if matches!(next, "committed" | "restoring") {
        sqlx::query("UPDATE ops.update_clients SET digest=$3,deployment_id=$4,seen_at=now() WHERE org_id=$1 AND device_id=$2")
          .bind(&org).bind(dev).bind(&q.hash).bind(&q.source).execute(&mut *tx).await?;
    }
    if next != "committed" {
        sqlx::query("UPDATE ops.rollouts SET state='paused',version=version+1 WHERE org_id=$1 AND rollout_id=$2").bind(&org).bind(job).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE ops.auto_updates SET phase=$4,reason=coalesce(reason,$5),touched_at=now() WHERE org_id=$1 AND device_id=$2 AND rollout_id=$3")
        .bind(&org).bind(dev).bind(job).bind(next).bind(reason).execute(&mut *tx).await?;
    audit(&mut tx, &org, dev, job, next).await?;
    tx.commit().await?;
    Ok(status("ack"))
}
