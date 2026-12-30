//! Low-cardinality operational metrics. No user or device identifiers.
use super::*;
use sqlx::Row;
use std::{fmt::Write, time::Duration};

pub(super) async fn metrics(State(app): State<App>, headers: HeaderMap) -> Api<Response> {
    let expected = app
        .scrape_token
        .as_deref()
        .ok_or(Problem(404, "not_found"))?;
    let supplied = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Problem(401, "login_required"))?;
    if !matches_secret(expected, supplied) {
        return Err(Problem(403, "forbidden"));
    }
    let mut out = String::from("# TYPE ops_db_up gauge\n");
    let result=tokio::time::timeout(Duration::from_secs(2),sqlx::query(
      "SELECT EXISTS(SELECT 1 FROM ops.active_ingest) AS connected,EXISTS(SELECT 1 FROM ops.active_ingest WHERE owner_id=$1) AS leader,
       (SELECT epoch FROM ops.ingest_lease) AS epoch,
       (SELECT count(*) FROM ops.notification_deliveries WHERE status='queued' AND next_at<=now()) + (SELECT count(*) FROM ops.notice_jobs WHERE status='queued' AND next_at<=now()) AS due,
       (SELECT count(*) FROM ops.notification_deliveries WHERE status IN ('unknown','failed') AND updated_at>=now()-interval '24 hours') + (SELECT count(*) FROM ops.notice_jobs WHERE status IN ('unknown','failed') AND updated>=now()-interval '24 hours') AS failed,
       (SELECT count(*) FROM ops.device_operations WHERE phase='unconfirmed') AS uncertain,
       (SELECT count(*) FROM generate_series(0,7) n WHERE NOT EXISTS(SELECT 1 FROM pg_inherits
         WHERE inhparent='ops.metric_windows'::regclass AND inhrelid=to_regclass('ops.metric_windows_'||to_char((now() AT TIME ZONE 'UTC')::date+n,'YYYYMMDD')))) AS gaps,
       pg_database_size(current_database()) AS bytes,
       (SELECT count(*) FROM ops.rollup_days WHERE updated_at>=now()-interval '24 hours') AS refreshed")
       .bind(&app.worker).fetch_one(&app.db)).await;
    if let Ok(Ok(r)) = result {
        out.push_str("ops_db_up 1\n");
        for (name, value) in [
            ("mqtt_up", r.try_get::<bool, _>("connected")? as i64),
            ("mqtt_leader", r.try_get::<bool, _>("leader")? as i64),
            ("mqtt_epoch", r.try_get("epoch")?),
            ("notification_due", r.try_get("due")?),
            ("notification_failed_24h", r.try_get("failed")?),
            ("operations_unconfirmed", r.try_get("uncertain")?),
            ("partitions_missing", r.try_get("gaps")?),
            ("db_bytes", r.try_get("bytes")?),
            ("rollup_days_updated_24h", r.try_get("refreshed")?),
            ("db_pool_size", app.db.size() as i64),
            ("db_pool_idle", app.db.num_idle() as i64),
        ] {
            writeln!(&mut out, "# TYPE ops_{name} gauge\nops_{name} {value}").unwrap();
        }
    } else {
        out.push_str("ops_db_up 0\n")
    }
    Ok((
        [
            ("content-type", "text/plain; version=0.0.4; charset=utf-8"),
            ("cache-control", "no-store"),
        ],
        out,
    )
        .into_response())
}
