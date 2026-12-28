//! Atomic ingestion for validated, authenticated read-only telemetry.
#![forbid(unsafe_code)]
mod alarms;
use anyhow::{ensure, Result};
use chrono::{DateTime, Duration, Utc};
use ops_domain::{recent, Decision, Latest};
use ops_protocol::{Ack, Body, Frame, Origin};
use serde_json::{json, Value};
use sqlx::{postgres::PgRow, PgPool, Row};

pub fn latest(row: &PgRow) -> Result<Option<Latest>> {
    let Some(epoch) = row.try_get::<Option<i64>, _>("identity_epoch")? else {
        return Ok(None);
    };
    Ok(Some(Latest {
        origin: Origin {
            identity_epoch: epoch as u64,
            connect_seq: row.try_get::<i64, _>("connect_seq")? as u64,
            connection_id: row.try_get("connection_id")?,
        },
        closed: row.try_get("closed")?,
        presence_seq: row
            .try_get::<Option<i64>, _>("presence_seq")?
            .unwrap_or_default() as u64,
        heartbeat_at: row.try_get("heartbeat_at")?,
        snapshot: serde_json::from_value(row.try_get("snapshot")?)?,
    }))
}

pub async fn ingest(
    pool: &PgPool,
    f: &Frame,
    now: DateTime<Utc>,
    epoch: i64,
) -> Result<Option<Ack>> {
    let mut tx = pool.begin().await?;
    let subscribed:DateTime<Utc>=sqlx::query_scalar("SELECT subscribed_at FROM ops.ingest_lease
        WHERE epoch=$1 AND expires_at>clock_timestamp() AND NOT frozen AND subscribed_at IS NOT NULL FOR SHARE")
        .bind(epoch).fetch_one(&mut *tx).await?;
    // Serialize initial snapshot creation as well as updates. Topic fields never supply org_id.
    // Acquire the same device lock as an epoch switch before reading the credential.
    sqlx::query("SELECT 1 FROM ops.devices WHERE device_id=$1 FOR UPDATE")
        .bind(&f.device_id)
        .fetch_one(&mut *tx)
        .await?;
    let (org, deployment): (String, String) = sqlx::query_as(
        "SELECT d.org_id::text,p.deployment_id::text FROM ops.devices d
         JOIN ops.device_credentials c USING(org_id,device_id)
         JOIN ops.deployments p USING(org_id,device_id)
         WHERE d.device_id=$1 AND d.state='enabled' AND c.state='active'
          AND c.identity_epoch=$2 AND c.expires_at>now() AND c.broker_confirmed_at IS NOT NULL
          AND p.ended_at IS NULL AND p.target=d.target FOR UPDATE OF d",
    )
    .bind(&f.device_id)
    .bind(f.identity_epoch as i64)
    .fetch_one(&mut *tx)
    .await?;
    let row=sqlx::query("SELECT identity_epoch::bigint,connect_seq::bigint,connection_id::text,closed,presence_seq::bigint,heartbeat_at,snapshot
        FROM ops.device_latest WHERE org_id=$1 AND device_id=$2 FOR UPDATE")
        .bind(&org).bind(&f.device_id).fetch_optional(&mut *tx).await?;
    let prev = row.as_ref().map(latest).transpose()?.flatten();
    if let Body::Presence(p) = &f.body {
        ensure!(
            p.deployment_id == deployment
                && p.clock_trusted
                && f.sent_at >= subscribed
                && recent(f.sent_at, now, 60),
            "untrusted or stale presence"
        );
    }
    let mut current = prev.unwrap_or_else(|| Latest::pending(f.origin()));
    let decision = current.observe(f, now);
    ensure!(
        decision != Decision::Conflict,
        "connection identity conflict"
    );
    let mut ack = None;
    match &f.body {
        Body::Window(w) => {
            ensure!(current.is_current(f), "unconfirmed connection");
            let end = w.window_start + Duration::seconds(w.window_s.into());
            ensure!(
                end <= now + Duration::seconds(5) && end > now - Duration::days(7),
                "window outside retention"
            );
            let mut summaries = json!({});
            for s in &w.items {
                summaries[&s.metric][&s.dimension] =
                    json!({"count":s.count,"slots":s.slots,"period_s":s.period_s,"stats":s.stats});
            }
            if decision == Decision::Update {
                let saved=sqlx::query("INSERT INTO ops.metric_windows(org_id,device_id,window_start,config_version,window_s,summaries)
                    VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
                    .bind(&org).bind(&f.device_id).bind(w.window_start).bind(w.config_version as i64)
                    .bind(w.window_s as i32).bind(&summaries).execute(&mut *tx).await?;
                if saved.rows_affected() == 0 {
                    let original:Value=sqlx::query_scalar("SELECT summaries FROM ops.metric_windows
                        WHERE org_id=$1 AND device_id=$2 AND window_start=$3 AND config_version=$4 AND window_s=$5")
                        .bind(&org).bind(&f.device_id).bind(w.window_start).bind(w.config_version as i64).bind(w.window_s as i32)
                        .fetch_one(&mut *tx).await?;
                    ensure!(original == summaries, "window content conflict");
                } else {
                    alarms::metrics(&mut tx, &org, &f.device_id, w).await?;
                }
            } else if f.historical == Some(true) || !current.snapshot.timely(w, now) {
                ensure!(
                    w.origin.identity_epoch == f.identity_epoch,
                    "unverified historical epoch"
                );
                // If the live commit succeeded but its receipt was lost, never add a second sample.
                let live: Option<Value> = sqlx::query_scalar(
                    "SELECT summaries FROM ops.metric_windows WHERE org_id=$1
                    AND device_id=$2 AND window_start=$3 AND config_version=$4 AND window_s=$5",
                )
                .bind(&org)
                .bind(&f.device_id)
                .bind(w.window_start)
                .bind(w.config_version as i64)
                .bind(w.window_s as i32)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(original) = live {
                    ensure!(original == summaries, "window content conflict");
                } else {
                    let saved=sqlx::query("INSERT INTO ops.metric_corrections(org_id,device_id,correction_id,window_start,body)
                        VALUES($1,$2,$3,$4,$5) ON CONFLICT(org_id,device_id,correction_id)
                        DO UPDATE SET body=EXCLUDED.body WHERE ops.metric_corrections.body=EXCLUDED.body")
                        .bind(&org).bind(&f.device_id).bind(&f.message_id).bind(w.window_start)
                        .bind(serde_json::to_value(w)?).execute(&mut *tx).await?;
                    ensure!(saved.rows_affected() == 1, "correction identity conflict");
                }
            } else {
                return Ok(None);
            }
            ack = Some(Ack::Metrics {
                origin_epoch: w.origin.identity_epoch,
                window_id: f.message_id.clone(),
            });
        }
        Body::Event(e) => {
            ensure!(current.is_current(f), "unconfirmed connection");
            let (origin, id, n, at, _) = e.key();
            ensure!(
                origin.identity_epoch == f.identity_epoch,
                "unverified historical epoch"
            );
            let body = serde_json::to_value(e)?;
            let saved=sqlx::query("INSERT INTO ops.device_events(org_id,device_id,event_id,origin_epoch,event_seq,occurred_at,body,processed_at,historical)
                VALUES($1,$2,$3,$4,$5,$6,$7,now(),$8) ON CONFLICT DO NOTHING")
                .bind(&org).bind(&f.device_id).bind(id).bind(origin.identity_epoch as i64).bind(n as i64)
                .bind(at).bind(&body).bind(f.historical==Some(true)).execute(&mut *tx).await?;
            if saved.rows_affected() == 0 {
                let original:Option<Value>=sqlx::query_scalar("SELECT body FROM ops.device_events WHERE org_id=$1 AND device_id=$2 AND event_id=$3")
                    .bind(&org).bind(&f.device_id).bind(id).fetch_optional(&mut *tx).await?;
                ensure!(original.as_ref() == Some(&body), "event identity conflict");
                // A redelivery may confirm a historical event, never promote it to live status.
                tx.commit().await?;
                return Ok(Some(Ack::Event {
                    origin_epoch: origin.identity_epoch,
                    event_id: id.into(),
                    event_seq: n,
                }));
            }
            ack = Some(Ack::Event {
                origin_epoch: origin.identity_epoch,
                event_id: id.into(),
                event_seq: n,
            });
        }
        _ => {}
    }
    if decision == Decision::Update {
        if matches!(f.body, Body::Event(_) | Body::Presence(_)) {
            for s in current
                .snapshot
                .services
                .values()
                .filter(|s| recent(s.checked_at, now, 90))
            {
                alarms::service(&mut tx, &org, &f.device_id, s).await?;
            }
        }
        sqlx::query("INSERT INTO ops.device_latest(org_id,device_id,identity_epoch,connect_seq,connection_id,link,closed,presence_seq,heartbeat_at,snapshot)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            ON CONFLICT(org_id,device_id) DO UPDATE SET
            identity_epoch=EXCLUDED.identity_epoch,connect_seq=EXCLUDED.connect_seq,connection_id=EXCLUDED.connection_id,
            link=EXCLUDED.link,closed=EXCLUDED.closed,presence_seq=EXCLUDED.presence_seq,heartbeat_at=EXCLUDED.heartbeat_at,
            snapshot=EXCLUDED.snapshot,version=ops.device_latest.version+1")
            .bind(&org).bind(&f.device_id).bind(current.origin.identity_epoch as i64).bind(current.origin.connect_seq as i64)
            .bind(&current.origin.connection_id).bind(current.link(now)).bind(current.closed)
            .bind((current.presence_seq>0).then_some(current.presence_seq as i64)).bind(current.heartbeat_at)
            .bind(serde_json::to_value(current.snapshot)?).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(ack)
}
