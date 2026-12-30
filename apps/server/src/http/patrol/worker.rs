use super::*;
use sqlx::Acquire;
async fn tick(db: &PgPool) -> Api<bool> {
    let mut tx = db.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='500ms'")
        .execute(&mut *tx)
        .await?;
    // Serialize only this short scheduling/observation step across replicas.
    if !sqlx::query_scalar::<_, bool>(
        "SELECT pg_try_advisory_xact_lock(183912,36) AND NOT frozen FROM ops.ingest_lease",
    )
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or(false)
    {
        return Ok(false);
    }
    let plan=sqlx::query("SELECT org_id::text,id::text,owner::text,devices,template,next_at,schedule FROM ops.patrol_plans
       WHERE state='active' AND next_at<=now() ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED").fetch_optional(&mut *tx).await?;
    let mut worked = plan.is_some();
    if let Some(row) = plan {
        let org: String = row.try_get("org_id")?;
        let owner: String = row.try_get("owner")?;
        let plan: String = row.try_get("id")?;
        let devices: Vec<String> = row.try_get("devices")?;
        let template: Value = row.try_get("template")?;
        let slot: DateTime<Utc> = row.try_get("next_at")?;
        let ok = authorized(&mut tx, &org, &owner, &devices, true).await?;
        let run = id();
        if ok {
            enqueue(
                &mut tx,
                Batch {
                    id: &run,
                    org: &org,
                    owner: &owner,
                    devices: &devices,
                    template: &template,
                    source: "scheduled",
                    plan: Some(&plan),
                    slot: Some(slot),
                },
            )
            .await?;
        }
        let when = if ok {
            Some(next(row.try_get("schedule")?, Utc::now())?)
        } else {
            None
        };
        sqlx::query("UPDATE ops.patrol_plans SET next_at=$3,state=$4,version=version+1 WHERE org_id=$1 AND id=$2")
          .bind(&org).bind(&plan).bind(when).bind(if ok{"active"}else{"blocked"}).execute(&mut *tx).await?;
        sqlx::query(
            "INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
            VALUES($1,gen_random_uuid()::text,$2,'patrol_schedule',$3,$4,$5)",
        )
        .bind(&org)
        .bind(&owner)
        .bind(if ok { "ok" } else { "denied" })
        .bind(&run)
        .bind(json!({"plan":plan,"slot":slot,"run":ok.then_some(&run)}))
        .execute(&mut *tx)
        .await?;
    }
    let task=sqlx::query("SELECT r.org_id::text,r.id::text,r.owner::text,r.template,r.plan_id IS NOT NULL AS planned,
        i.device_id::text,coalesce(i.deployment,'') dep FROM ops.patrol_runs r JOIN ops.patrol_items i ON i.org_id=r.org_id AND i.run_id=r.id
        WHERE r.finished IS NULL AND i.status='queued' ORDER BY r.created,i.device_id LIMIT 1 FOR UPDATE OF i SKIP LOCKED")
        .fetch_optional(&mut *tx).await?;
    if let Some(row) = task {
        worked = true;
        let org: String = row.try_get("org_id")?;
        let run: String = row.try_get("id")?;
        let actor: String = row.try_get("owner")?;
        let dev: String = row.try_get("device_id")?;
        let dep: String = row.try_get("dep")?;
        let cfg: Value = row.try_get("template")?;
        // An ACL update and a device read must occur on opposite sides of the
        // organization lock. Never hold a lock between devices in a batch.
        sqlx::query("SELECT policy_version FROM ops.organizations WHERE org_id=$1 FOR SHARE")
            .bind(&org)
            .fetch_one(&mut *tx)
            .await?;
        let mut inner = tx.begin().await?;
        let data = if !authorized(
            &mut inner,
            &org,
            &actor,
            std::slice::from_ref(&dev),
            row.try_get("planned")?,
        )
        .await?
        {
            Err(DENIED)
        } else {
            inspect::snapshot(&mut inner, &org, &dev, &dep, &cfg).await
        };
        let data = match data {
            Ok(v) => {
                inner.commit().await?;
                v
            }
            Err(Problem(_, code)) => {
                inner.rollback().await?;
                json!({"status":"failed","error":code})
            }
        };
        sqlx::query("UPDATE ops.patrol_items SET status=$4,result=$5,checked=clock_timestamp() WHERE org_id=$1 AND run_id=$2 AND device_id=$3 AND status='queued'")
            .bind(&org).bind(&run).bind(&dev).bind(data["status"].as_str()).bind(&data).execute(&mut *tx).await?;
        if let Some(checks) = data["checks"].as_object() {
            for (kind, item) in checks {
                // When the entire device is unreachable, one heartbeat finding
                // explains the missing values. Keep the full report for every check.
                if kind != "heartbeat"
                    && item["state"] == "unknown"
                    && checks
                        .get("heartbeat")
                        .is_some_and(|h| h["state"] == "unknown" || h["disconnected"] == true)
                {
                    continue;
                }
                if item["state"] != "normal" {
                    sqlx::query("INSERT INTO ops.patrol_issues AS f(org_id,id,device_id,deployment,template_id,revision,kind,first_run,last_run,alert_id)
                        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$8,$9)
                        ON CONFLICT(org_id,device_id,deployment,template_id,revision,kind) WHERE closed IS NULL
                        DO UPDATE SET updated=clock_timestamp(),last_run=excluded.last_run,verified_run=NULL,
                          alert_id=coalesce(excluded.alert_id,f.alert_id),version=f.version+1")
                        .bind(&org).bind(id()).bind(&dev).bind(&dep).bind(cfg["id"].as_str()).bind(cfg["version"].as_i64())
                        .bind(kind).bind(&run).bind(item["alert"].as_str()).execute(&mut *tx).await?;
                } else {
                    // Recovery requires a later observation from the same deployment and check.
                    sqlx::query("UPDATE ops.patrol_issues f SET verified_run=$7,updated=clock_timestamp(),version=version+1
                     FROM ops.patrol_items old WHERE f.org_id=$1 AND f.device_id=$2 AND f.deployment=$3 AND f.template_id=$4
                     AND f.revision=$5 AND f.kind=$6 AND f.closed IS NULL AND old.org_id=f.org_id AND old.device_id=f.device_id
                     AND old.run_id=f.last_run AND $8::timestamptz > coalesce((old.result->'checks'->$6->>'at')::timestamptz,old.checked)
                     AND NOT EXISTS(SELECT FROM ops.alert_instances a WHERE a.org_id=f.org_id AND a.alert_id=f.alert_id AND a.recovered_at IS NULL)")
                     .bind(&org).bind(&dev).bind(&dep).bind(cfg["id"].as_str()).bind(cfg["version"].as_i64()).bind(kind)
                     .bind(&run).bind(item["at"].as_str().and_then(|v|v.parse::<DateTime<Utc>>().ok())).execute(&mut *tx).await?;
                }
            }
        }
        sqlx::query("INSERT INTO ops.patrol_links SELECT org_id,$2,id FROM ops.patrol_issues WHERE org_id=$1 AND device_id=$3 AND ($2=last_run OR $2=verified_run) ON CONFLICT DO NOTHING")
        .bind(&org).bind(&run).bind(&dev).execute(&mut *tx).await?;
        let done=sqlx::query("UPDATE ops.patrol_runs r SET finished=clock_timestamp() WHERE org_id=$1 AND id=$2
          AND NOT EXISTS(SELECT FROM ops.patrol_items i WHERE i.org_id=$1 AND i.run_id=$2 AND i.status='queued')")
          .bind(&org).bind(&run).execute(&mut *tx).await?;
        if done.rows_affected() == 1 {
            sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
             SELECT $1,gen_random_uuid()::text,$2,'patrol_complete','ok',$3,jsonb_build_object('id',$3::text,'count',count(*),'failed',count(*) FILTER(WHERE status='failed'))
             FROM ops.patrol_items WHERE org_id=$1 AND run_id=$3")
             .bind(&org).bind(&actor).bind(&run).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    Ok(worked)
}
pub(crate) async fn watch(db: PgPool) {
    loop {
        let delay = match tick(&db).await {
            Ok(true) => 25,
            Ok(false) => 2000,
            Err(Problem(_, code)) => {
                eprintln!("patrol worker retry: {code}");
                5000
            }
        };
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
}

pub(super) async fn finding(
    tx: &mut Tx,
    u: &User,
    key: &str,
    k: &str,
    version: i64,
    mode: &str,
    recipient: Option<&str>,
) -> Api<String> {
    let row=sqlx::query("SELECT f.device_id::text,d.group_id::text,f.deployment,f.kind,f.version,f.owner::text,f.alert_id::text,r.template,
        a.recovered_at IS NOT NULL recovered,n.state incident,v.checked
        FROM ops.patrol_issues f JOIN ops.devices d USING(org_id,device_id)
        JOIN ops.patrol_runs r ON r.org_id=f.org_id AND r.id=f.last_run
        LEFT JOIN ops.patrol_items v ON v.org_id=f.org_id AND v.device_id=f.device_id AND v.run_id=f.verified_run
        LEFT JOIN ops.alert_instances a ON a.org_id=f.org_id AND a.alert_id=f.alert_id
        LEFT JOIN ops.incidents n ON n.org_id=f.org_id AND n.alert_id=f.alert_id
        WHERE f.org_id=$1 AND f.id=$2 AND f.closed IS NULL FOR UPDATE OF f")
        .bind(&u.org).bind(k).fetch_one(&mut **tx).await?;
    let dev: String = row.try_get("device_id")?;
    let group: String = row.try_get("group_id")?;
    let (can_manage, can_handle): (bool, bool) = sqlx::query_as(
        "SELECT
      ops.allowed($1,$2,'monitoring_admin',$3,$4) OR ops.allowed($1,$2,'patrol_manager',$3,$4),
      ops.allowed($1,$2,'operator',$3,$4) OR ops.allowed($1,$2,'patrol_operator',$3,$4)",
    )
    .bind(&u.org)
    .bind(&u.user)
    .bind(&group)
    .bind(&dev)
    .fetch_one(&mut **tx)
    .await?;
    let cfg: Value = row.try_get("template")?;
    let dep: String = row.try_get("deployment")?;
    let kind: String = row.try_get("kind")?;
    let owner: Option<String> = row.try_get("owner")?;
    let alert: Option<String> = row.try_get("alert_id")?;
    let incident: Option<String> = row.try_get("incident")?;
    let recovered: bool = row.try_get("recovered")?;
    let checked: Option<DateTime<Utc>> = row.try_get("checked")?;
    if mode != "retire"
        && !authorized(tx, &u.org, &u.user, std::slice::from_ref(&dev), false).await?
    {
        return Err(DENIED);
    }
    same(row.try_get("version")?, version)?;
    if recipient.is_some() != (mode == "transfer") {
        return Err(INVALID);
    }
    let mut assigned = owner.clone();
    match mode {
        "transfer" | "note" => {
            if owner.is_none()
                || incident.is_some()
                || !(can_manage || can_handle && owner.as_ref() == Some(&u.user))
            {
                return Err(DENIED);
            }
            if let Some(target) = recipient {
                if owner.as_deref() == Some(target) {
                    return Err(INVALID);
                }
                duty::check_recipient(tx, &u.org, target, &dev).await?;
                assigned = Some(target.to_string());
            }
        }
        "retire" => {
            if !can_manage {
                return Err(DENIED);
            }
            let obsolete:bool=sqlx::query_scalar("SELECT d.state='retired' OR coalesce(p.deployment_id::text,'')<>$3
              FROM ops.devices d LEFT JOIN ops.deployments p ON d.org_id=p.org_id AND d.device_id=p.device_id AND p.ended_at IS NULL
              WHERE d.org_id=$1 AND d.device_id=$2")
                .bind(&u.org).bind(&dev).bind(&dep).fetch_one(&mut **tx).await?;
            if !obsolete
                || incident.as_ref().is_some_and(|s| s != "closed")
                || (alert.is_some() && !recovered)
            {
                return Err(STALE);
            }
        }
        "recheck" => {
            let current:Option<String>=sqlx::query_scalar("SELECT deployment_id::text FROM ops.deployments WHERE org_id=$1 AND device_id=$2 AND ended_at IS NULL")
                .bind(&u.org).bind(&dev).fetch_optional(&mut **tx).await?;
            if current.unwrap_or_default() != dep {
                return Err(STALE);
            }
            enqueue(
                tx,
                Batch {
                    id: key,
                    org: &u.org,
                    owner: &u.user,
                    devices: std::slice::from_ref(&dev),
                    template: &cfg,
                    source: "recheck",
                    plan: None,
                    slot: None,
                },
            )
            .await?;
        }
        "claim" if owner.is_none() && incident.is_none() && (alert.is_none() || recovered) => {
            if !can_handle {
                return Err(DENIED);
            }
            assigned = Some(u.user.clone());
        }
        "close" => {
            if !can_handle {
                return Err(DENIED);
            }
            if !can_manage && owner.as_ref().is_some_and(|o| o != &u.user) {
                return Err(DENIED);
            }
            if incident.is_none() && owner.is_none() {
                return Err(Problem(409, "patrol_unclaimed"));
            }
            if alert.is_some() && !recovered {
                return Err(Problem(409, "patrol_alert_active"));
            }
            if incident.as_ref().is_some_and(|v| v != "closed") {
                return Err(Problem(409, "patrol_incident_open"));
            }
            if checked.is_none_or(|t| Utc::now() - t > Duration::seconds(90)) {
                return Err(Problem(409, "patrol_unverified"));
            }
            let live = inspect::snapshot(tx, &u.org, &dev, &dep, &cfg).await?;
            if live["checks"][&kind]["state"] != "normal" {
                return Err(Problem(
                    409,
                    if live["checks"][&kind]["state"] == "unknown" {
                        "patrol_no_data"
                    } else {
                        "patrol_relapse"
                    },
                ));
            }
        }
        _ => return Err(STALE),
    }
    sqlx::query(
        "UPDATE ops.patrol_issues SET updated=clock_timestamp(),version=version+1,owner=$3,
      closed=CASE WHEN $4 THEN clock_timestamp() ELSE NULL END WHERE org_id=$1 AND id=$2",
    )
    .bind(&u.org)
    .bind(k)
    .bind(assigned)
    .bind(matches!(mode, "close" | "retire"))
    .execute(&mut **tx)
    .await?;
    Ok(dev)
}
