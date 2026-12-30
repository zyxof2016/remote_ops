use anyhow::{ensure, Result};
use ops_mqtt::required;
use ops_protocol::valid_id;
use sqlx::PgPool;

static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

pub async fn check_schema(db: &PgPool) -> Result<()> {
    let applied: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT version,checksum FROM public._sqlx_migrations WHERE success ORDER BY version",
    )
    .fetch_all(db)
    .await?;
    ensure!(
        MIGRATIONS
            .iter()
            .map(|m| (m.version, m.checksum.as_ref()))
            .eq(applied.iter().map(|(v, h)| (*v, h.as_slice()))),
        "schema mismatch, check the binary version and run ops-server migrate"
    );
    Ok(())
}

fn serial(raw: &str) -> Result<String> {
    ensure!(
        !raw.is_empty() && raw.len() <= 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid hex serial"
    );
    let raw = raw.trim_start_matches('0');
    ensure!(!raw.is_empty(), "invalid zero serial");
    Ok(raw.to_ascii_uppercase())
}

fn id(key: &str) -> Result<String> {
    let v = required(key)?;
    ensure!(valid_id(&v), "invalid {key}");
    Ok(v)
}

pub async fn run(command: &str, db: &PgPool) -> Result<()> {
    match command {
        "migrate" => {
            MIGRATIONS.run(db).await?;
            sqlx::raw_sql(include_str!("../../../deploy/console-login.sql"))
                .execute(db)
                .await?;
            sqlx::raw_sql(include_str!("../../../deploy/console-organizations.sql"))
                .execute(db)
                .await?;
            sqlx::raw_sql(include_str!("../../../deploy/console-patrol.sql"))
                .execute(db)
                .await?;
            sqlx::raw_sql(include_str!("../../../deploy/console-duty.sql"))
                .execute(db)
                .await?;
            sqlx::raw_sql(include_str!("../../../deploy/console-notifications.sql"))
                .execute(db)
                .await?;
        }
        "summarize" | "retention" => {
            let day = std::env::var("OPS_UTC_DAY")
                .ok()
                .map(|s| s.parse::<chrono::NaiveDate>())
                .transpose()?;
            let today = chrono::Utc::now().date_naive();
            if command == "summarize" {
                for d in day.map_or_else(
                    || (0..=7).map(|i| today - chrono::Duration::days(i)).collect(),
                    |d| vec![d],
                ) {
                    let n: i64 = sqlx::query_scalar("SELECT ops.summarize_day($1)")
                        .bind(d)
                        .fetch_one(db)
                        .await?;
                    println!("{d}: {n} points");
                }
            } else {
                let d = day.unwrap_or(today - chrono::Duration::days(8));
                let apply = std::env::var("OPS_RETIRE_DAY").ok();
                if let Some(confirm) = apply {
                    ensure!(
                        day.is_some() && confirm == d.to_string(),
                        "explicit matching retirement dates required"
                    );
                    let mut tx = db.begin().await?;
                    sqlx::query("SET LOCAL lock_timeout='3s'")
                        .execute(&mut *tx)
                        .await?;
                    let n: i64 = sqlx::query_scalar("SELECT ops.retire_day($1)")
                        .bind(d)
                        .fetch_one(&mut *tx)
                        .await?;
                    tx.commit().await?;
                    println!("retired {d}: {n} points");
                } else {
                    let n:i64=sqlx::query_scalar("SELECT count(*) FROM ops.metric_points WHERE window_start>=$1 AND window_start<$1+interval '1 day'")
                        .bind(d.and_hms_opt(0,0,0).unwrap().and_utc()).fetch_one(db).await?;
                    println!("preview {d}: {n} points, no deletion");
                }
            }
        }
        "partitions" => {
            sqlx::query("SELECT ops.ensure_windows((now() AT TIME ZONE 'UTC')::date,15)")
                .execute(db)
                .await?;
        }
        "passwd" => crate::http::passwd(db, id("OPS_ORG_ID")?, id("OPS_USER_ID")?).await?,
        "stage" => stage(db).await?,
        "import-release" => crate::http::enrollment::catalog::import(db).await?,
        "package" => {
            crate::release::package(db).await?;
        }
        "prepare" => {
            crate::release::prepare(db).await?;
        }
        "confirm" => confirm(db).await?,
        "bootstrap" => bootstrap(db).await?,
        "provision" => provision(db).await?,
        "route" => {
            let (org, group, user) = (id("OPS_ORG_ID")?, id("OPS_GROUP_ID")?, id("OPS_USER_ID")?);
            let n=sqlx::query("INSERT INTO ops.notification_routes(org_id,route_id,version,group_id,policy,active)
                SELECT $1,$2,1,$2,jsonb_build_object('channel','webhook','recipient',$3::text),true
                FROM ops.members WHERE org_id=$1 AND user_id=$3 AND active
                ON CONFLICT(org_id,route_id,version) DO UPDATE SET active=true
                WHERE ops.notification_routes.policy=EXCLUDED.policy AND ops.notification_routes.active")
                .bind(org).bind(group).bind(user).execute(db).await?;
            ensure!(
                n.rows_affected() == 1,
                "no active member or conflicting route"
            );
        }
        _ => unreachable!(),
    }
    println!("{command} completed");
    Ok(())
}
async fn bootstrap(db: &PgPool) -> Result<()> {
    let org = id("OPS_ORG_ID")?;
    let user = id("OPS_USER_ID")?;
    let group = id("OPS_GROUP_ID")?;
    let role = id("OPS_ROLE")?;
    ensure!(
        matches!(
            role.as_str(),
            "device_admin"
                | "viewer"
                | "operator"
                | "approver"
                | "security_admin"
                | "monitoring_admin"
                | "release_manager"
                | "auditor"
        ),
        "unsupported bootstrap role"
    );
    let mut tx = db.begin().await?;
    sqlx::query("INSERT INTO ops.organizations(org_id,name) VALUES($1,$1) ON CONFLICT DO NOTHING")
        .bind(&org)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.members(org_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(&org)
        .bind(&user)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.device_groups(org_id,group_id,name) VALUES($1,$2,$2) ON CONFLICT DO NOTHING")
        .bind(&org).bind(group).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.role_bindings(org_id,binding_id,user_id,role,scope,granted_by,valid_from,valid_until)
        VALUES($1,md5($2::text||':'||$3::text),$2,$3,'org',$2,now(),now()+interval '1 year') ON CONFLICT DO NOTHING")
        .bind(&org).bind(&user).bind(role).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.alert_rules VALUES ($1,'cpu_high',1,'active','{\"metric\":\"cpu_pct\",\"min\":90,\"recover_max\":75}'),
        ($1,'service_down',1,'active','{\"health\":\"unhealthy\"}') ON CONFLICT DO NOTHING").bind(&org).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// Trusted provisioning boundary. The offline installer verifies the certificate and Broker ACL first.
async fn provision(db: &PgPool) -> Result<()> {
    let (org, device) = (id("OPS_ORG_ID")?, id("OPS_DEVICE_ID")?);
    let target = id("OPS_TARGET")?;
    let deployment = id("OPS_DEPLOYMENT_ID")?;
    let serial = serial(&required("OPS_CERT_SERIAL")?)?;
    let expires = required("OPS_CERT_EXPIRES")?.parse::<chrono::DateTime<chrono::Utc>>()?;
    ensure!(expires > chrono::Utc::now(), "credential expired");
    let mut tx = db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.devices WHERE org_id=$1 AND device_id=$2 AND target=$3 AND state='pending' FOR UPDATE")
        .bind(&org).bind(&device).bind(target).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.device_credentials (org_id,device_id,identity_epoch,issuer_serial,state,expires_at,broker_confirmed_at) VALUES ($1,$2,1,$3,'staged',$4,now())")
        .bind(&org)
        .bind(&device)
        .bind(serial)
        .bind(expires)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.deployments(org_id,device_id,deployment_id,target,agent_version,started_at)
        SELECT org_id,device_id,$3,target,$4,now() FROM ops.devices WHERE org_id=$1 AND device_id=$2")
        .bind(&org).bind(&device).bind(&deployment).bind(std::env::var("OPS_AGENT_VERSION").unwrap_or_else(|_|"0.2.2".into())).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,'provisioner',$2,'stage_device','ok',gen_random_uuid()::text,'{}')")
        .bind(org).bind(device).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
// The provisioning operator verifies the issuer, key possession and Broker policy out of band.
// Read the next leaf certificate, never its private key.
async fn stage(db: &PgPool) -> Result<()> {
    use x509_parser::prelude::*;
    let (org, dev) = (id("OPS_ORG_ID")?, id("OPS_DEVICE_ID")?);
    let pem = std::fs::read(required("OPS_NEW_CERT")?)?;
    let (_, pem) = parse_x509_pem(&pem).map_err(|_| anyhow::anyhow!("invalid PEM"))?;
    let cert = pem.parse_x509()?;
    let mut tx = db.begin().await?;
    sqlx::query(
        "SELECT 1 FROM ops.devices WHERE org_id=$1 AND device_id=$2 AND state='enabled' FOR UPDATE",
    )
    .bind(&org)
    .bind(&dev)
    .fetch_one(&mut *tx)
    .await?;
    let epoch:i64=sqlx::query_scalar("SELECT max(identity_epoch)::bigint+1 FROM ops.device_credentials WHERE org_id=$1 AND device_id=$2")
        .bind(&org).bind(&dev).fetch_one(&mut *tx).await?;
    let mut names = cert.subject().iter_common_name();
    let expected = format!("{dev}.e{epoch}");
    ensure!(
        cert.validity().is_valid()
            && !cert.is_ca()
            && names.next().and_then(|a| a.as_str().ok()) == Some(&expected)
            && names.next().is_none()
            && cert
                .extended_key_usage()?
                .is_some_and(|ext| ext.value.client_auth),
        "expected valid client leaf with CN={expected}"
    );
    let serial = serial(&cert.raw_serial_as_string().replace(':', ""))?;
    let expires = chrono::DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .ok_or_else(|| anyhow::anyhow!("invalid expiration"))?;
    sqlx::query("INSERT INTO ops.device_credentials(org_id,device_id,identity_epoch,issuer_serial,state,expires_at)
        VALUES($1,$2,$3,$4,'staged',$5)").bind(&org).bind(&dev).bind(epoch).bind(serial).bind(expires).execute(&mut *tx).await?;
    sqlx::query("UPDATE ops.devices SET version=version+1 WHERE org_id=$1 AND device_id=$2")
        .bind(&org)
        .bind(&dev)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,'provisioner',$2,'stage_rotation','ok',gen_random_uuid()::text,$3)")
        .bind(&org).bind(&dev).bind(serde_json::json!({"epoch":epoch})).execute(&mut *tx).await?;
    tx.commit().await?;
    println!("staged epoch {epoch}");
    Ok(())
}

async fn confirm(db: &PgPool) -> Result<()> {
    let (org, dev, key) = (
        id("OPS_ORG_ID")?,
        id("OPS_DEVICE_ID")?,
        id("OPS_CHANGE_ID")?,
    );
    let mut tx = db.begin().await?;
    sqlx::query("SELECT 1 FROM ops.devices WHERE org_id=$1 AND device_id=$2 AND state IN ('quarantined','disabled') FOR UPDATE")
        .bind(&org).bind(&dev).fetch_one(&mut *tx).await?;
    let (kind,details):(String,serde_json::Value)=sqlx::query_as("SELECT kind::text,details FROM ops.device_changes
        WHERE org_id=$1 AND device_id=$2 AND change_id=$3 AND state='pending' AND kind IN ('rotate','quarantine','disable') FOR UPDATE")
        .bind(&org).bind(&dev).bind(&key).fetch_one(&mut *tx).await?;
    let removed:Vec<(i64,String)>=sqlx::query_as("SELECT identity_epoch::bigint,issuer_serial::text FROM ops.device_credentials WHERE org_id=$1 AND device_id=$2 AND state='revoked' AND removal_confirmed_at IS NULL ORDER BY identity_epoch FOR UPDATE")
        .bind(&org).bind(&dev).fetch_all(&mut *tx).await?;
    let removed: Vec<_> = removed
        .into_iter()
        .map(|(epoch, serial)| crate::evidence::Leaf { epoch, serial })
        .collect();
    let next = if kind == "rotate" {
        Some(crate::evidence::Leaf {
            epoch: details["new_epoch"]
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("missing epoch"))?,
            serial: serial(&required("OPS_CERT_SERIAL")?)?,
        })
    } else {
        None
    };
    let info = crate::evidence::verify(&org, &dev, &key, &kind, &removed, next.as_ref())?;
    sqlx::query("UPDATE ops.device_credentials SET removal_confirmed_at=now() WHERE org_id=$1 AND device_id=$2 AND state='revoked'
        AND removal_confirmed_at IS NULL").bind(&org).bind(&dev).execute(&mut *tx).await?;
    if kind == "rotate" {
        let n=sqlx::query("UPDATE ops.device_credentials SET state='active',broker_confirmed_at=now()
          WHERE org_id=$1 AND device_id=$2 AND state='staged' AND identity_epoch=$3 AND expires_at>now() AND issuer_serial=$4")
          .bind(&org).bind(&dev).bind(details["new_epoch"].as_i64()).bind(serial(&required("OPS_CERT_SERIAL")?)?).execute(&mut *tx).await?;
        ensure!(
            n.rows_affected() == 1,
            "next credential missing, mismatched or expired"
        );
        sqlx::query("UPDATE ops.devices SET state='enabled',version=version+1 WHERE org_id=$1 AND device_id=$2")
            .bind(&org).bind(&dev).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE ops.device_changes SET state='confirmed',version=version+1,details=details||$3 WHERE org_id=$1 AND change_id=$2")
        .bind(&org).bind(&key).bind(&info).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details)
        VALUES($1,gen_random_uuid()::text,'provisioner',$2,'broker_confirm','ok',gen_random_uuid()::text,$3)")
        .bind(&org).bind(&dev).bind(info).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
#[cfg(test)]
mod tests {
    #[test]
    fn openssl_and_der_serial_numbers_match() {
        assert_eq!(
            super::serial("008a10").unwrap(),
            super::serial("8A10").unwrap()
        );
        assert!(super::serial("00").is_err());
        assert!(super::serial("8a:10").is_err());
    }
}
