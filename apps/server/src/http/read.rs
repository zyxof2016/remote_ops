use super::*;
use axum::extract::{Path, Query};
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgRow, Row};

#[derive(Deserialize, serde::Serialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Filters {
    limit: Option<i64>,
    #[serde(skip_serializing)]
    cursor: Option<String>,
    state: Option<String>,
    group_id: Option<String>,
    site: Option<String>,
    tag: Option<String>,
    target: Option<String>,
    health: Option<String>,
    agent_version: Option<String>,
    heartbeat_before: Option<DateTime<Utc>>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    metric: Option<String>,
    dimension: Option<String>,
    latest: Option<bool>,
    pub(super) device_id: Option<String>,
    severity: Option<String>,
    alert_state: Option<String>,
    acknowledged: Option<bool>,
    owner_id: Option<String>,
    pub(super) actor_id: Option<String>,
    pub(super) trace_id: Option<String>,
    pub(super) action: Option<String>,
}
pub(super) struct Page {
    pub(super) limit: i64,
    pub(super) offset: i64,
    scope: String,
}
impl Filters {
    pub(super) fn page(&self, u: &User, scope: &str) -> Api<Page> {
        let limit = self.limit.unwrap_or(50);
        if !(1..=200).contains(&limit) {
            return Err(Problem(400, "invalid_limit"));
        }
        let scope = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&(&u.org, &u.user, u.policy, &u.grants, scope, self)).unwrap()
            )
        );
        let offset = match &self.cursor {
            None => 0,
            Some(s) => s
                .split_once('.')
                .filter(|(_, k)| *k == scope)
                .and_then(|(v, _)| v.parse::<i64>().ok())
                .filter(|v| (0..=100_000_000).contains(v))
                .ok_or(Problem(410, "cursor_expired"))?,
        };
        Ok(Page {
            limit,
            offset,
            scope,
        })
    }
    pub(super) fn range(&self, days: i64) -> Api<(DateTime<Utc>, DateTime<Utc>)> {
        match (self.from, self.to) {
            (Some(a), Some(b)) if a < b && b - a <= Duration::days(days) => Ok((a, b)),
            _ => Err(Problem(400, "invalid_range")),
        }
    }
}
impl Page {
    pub(super) fn result(self, mut rows: Vec<Value>) -> Json<Value> {
        let more = rows.len() > self.limit as usize;
        rows.truncate(self.limit as usize);
        let mut out = json!({"items":rows});
        if more {
            out["next_cursor"] = json!(format!("{}.{}", self.offset + self.limit, self.scope));
        }
        Json(out)
    }
}
pub(super) async fn groups(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "groups")?;
    let rows = sqlx::query_scalar(
        "SELECT jsonb_build_object('group_id',group_id,'name',name) FROM ops.device_groups
        WHERE org_id=$1 AND ops.allowed(org_id,$4,'read',group_id,NULL) ORDER BY group_id LIMIT $2 OFFSET $3",
    )
    .bind(u.org)
    .bind(p.limit + 1)
    .bind(p.offset)
    .bind(u.user)
    .fetch_all(&a.db)
    .await?;
    Ok(p.result(rows))
}
pub(super) const DEV:&str="SELECT jsonb_strip_nulls(jsonb_build_object('device_id',d.device_id,
    'group_id',d.group_id,'owner_id',d.owner_id,'name',d.name,'asset_code',d.asset_code,
    'site',d.site,'tags',d.tags,'target',d.target,'state',d.state,'version',d.version)) AS device,
    l.identity_epoch::bigint,l.connect_seq::bigint,l.connection_id::text,l.closed,l.presence_seq::bigint,
    (SELECT subscribed_at FROM ops.active_ingest) AS subscribed_at,l.heartbeat_at,l.snapshot,l.version::bigint AS snapshot_version,p.deployment_id::text,
    (c.state='active' AND c.expires_at>now()) IS TRUE AS valid
    FROM ops.devices d LEFT JOIN ops.device_latest l USING(org_id,device_id)
    LEFT JOIN ops.device_credentials c ON (l.org_id,l.device_id,l.identity_epoch)=(c.org_id,c.device_id,c.identity_epoch)
    LEFT JOIN ops.deployments p ON p.device_id=d.device_id AND p.org_id=d.org_id AND p.ended_at IS NULL
    WHERE d.org_id=$1";
pub(super) fn view(row: PgRow) -> Api<Value> {
    let mut v: Value = row.try_get("device")?;
    let now = Utc::now();
    v["link"] = json!("unknown");
    v["health"] = json!("unknown");
    v["freshness"] = json!("unknown");
    v["service_terminal_status"] = json!("unverified");
    if let Some(id) = row.try_get::<Option<String>, _>("deployment_id")? {
        v["deployment_id"] = json!(id)
    }
    if let Some(l) = ops_server_core::latest(&row).map_err(|_| Problem(503, "invalid_snapshot"))? {
        v["snapshot_version"] = json!(row.try_get::<i64, _>("snapshot_version")?);
        if let Some(at) = l.heartbeat_at {
            v["heartbeat_at"] = json!(at);
        }
        if let Some(ver) = l.snapshot.config_version {
            v["config_version"] = json!(ver);
        }
        if let Some(ver) = &l.snapshot.agent_version {
            v["agent_version"] = json!(ver);
        }
        if v["state"] == "enabled" && row.try_get::<bool, _>("valid")? {
            v["freshness"] = json!(l.snapshot.freshness(now));
        }
        v["degraded"] = json!(l.snapshot.degraded);
        if let Some(stats) = l.snapshot.outbox {
            v["outbox"] = json!(stats);
        }
        let connected: Option<DateTime<Utc>> = row.try_get("subscribed_at")?;
        if v["state"] == "enabled"
            && row.try_get::<bool, _>("valid")?
            && connected
                .is_some_and(|since| l.closed || l.heartbeat_at.is_some_and(|at| at >= since))
        {
            let state = l.link(now);
            v["link"] = json!(state);
            if state == "online" {
                v["health"] = json!(l.snapshot.health(now));
                v["services"] = json!(l
                    .snapshot
                    .services
                    .values()
                    .map(|s| {
                        let mut item = json!(s);
                        if (now - s.checked_at).num_seconds() > 90
                            || s.checked_at > now + Duration::seconds(5)
                        {
                            item["health"] = json!("unknown");
                        }
                        item
                    })
                    .collect::<Vec<_>>());
            }
        }
    }
    Ok(v)
}
pub(super) async fn locked_device(tx: &mut manage::Tx, u: &User, dev: &str) -> Api<Value> {
    locked_snapshot(tx, &u.org, dev).await
}
pub(super) async fn locked_snapshot(tx: &mut manage::Tx, org: &str, dev: &str) -> Api<Value> {
    sqlx::query("SELECT 1 FROM ops.device_latest WHERE org_id=$1 AND device_id=$2 FOR SHARE")
        .bind(org)
        .bind(dev)
        .execute(&mut **tx)
        .await?;
    let row = sqlx::query(&format!("{DEV} AND d.device_id=$2"))
        .bind(org)
        .bind(dev)
        .fetch_one(&mut **tx)
        .await?;
    view(row)
}
pub(super) async fn get_device(a: &App, u: &User, dev: &str) -> Api<Value> {
    let row = sqlx::query(&format!(
        "{DEV} AND d.device_id=$2 AND ops.allowed(d.org_id,$3,'read',d.group_id,d.device_id)"
    ))
    .bind(&u.org)
    .bind(dev)
    .bind(&u.user)
    .fetch_one(&a.db)
    .await?;
    view(row)
}
pub(super) async fn detail(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
) -> Api<Json<Value>> {
    Ok(Json(get_device(&a, &u, &dev).await?))
}
pub(super) async fn devices(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "devices")?;
    let sql=format!("{DEV} AND ($2::text IS NULL OR d.state=$2) AND ($3::text IS NULL OR d.group_id=$3)
        AND ($4::text IS NULL OR d.site=$4) AND ($5::text IS NULL OR $5=ANY(d.tags))
        AND ($6::text IS NULL OR d.target=$6) AND ($7::text IS NULL OR l.snapshot->>'agent_version'=$7)
        AND ($8::timestamptz IS NULL OR l.heartbeat_at<$8) AND ops.allowed(d.org_id,$11,'read',d.group_id,d.device_id) ORDER BY d.group_id,d.device_id LIMIT $9 OFFSET $10");
    let mut offset = if q.health.is_none() { p.offset } else { 0 };
    let mut matched = offset;
    let mut out = Vec::new();
    // Health is derived at read time, including expiry and Broker availability.
    while out.len() <= p.limit as usize {
        let chunk = sqlx::query(&sql)
            .bind(&u.org)
            .bind(&q.state)
            .bind(&q.group_id)
            .bind(&q.site)
            .bind(&q.tag)
            .bind(&q.target)
            .bind(&q.agent_version)
            .bind(q.heartbeat_before)
            .bind(200i64)
            .bind(offset)
            .bind(&u.user)
            .fetch_all(&a.db)
            .await?;
        let count = chunk.len();
        for row in chunk {
            let v = view(row)?;
            if q.health.as_ref().is_none_or(|h| v["health"] == *h) {
                if matched >= p.offset {
                    out.push(v);
                }
                matched += 1;
            }
        }
        if count < 200 {
            break;
        }
        offset += 200i64;
    }
    Ok(p.result(out))
}
pub(super) async fn get_change(a: &App, u: &User, id: &str) -> Api<Value> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('device_id',device_id,'change_id',change_id,'state',state,'version',version)
        FROM ops.device_changes WHERE org_id=$1 AND change_id=$2 AND ops.visible_device(org_id,$3,device_id)").bind(&u.org).bind(id).bind(&u.user).fetch_one(&a.db).await?)
}
pub(super) async fn change(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(id): Path<String>,
) -> Api<Json<Value>> {
    Ok(Json(get_change(&a, &u, &id).await?))
}
pub(super) async fn metrics(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, &format!("metrics/{dev}"))?;
    let (start, end) = q.range(7)?;
    get_device(&a, &u, &dev).await?;
    let rows=sqlx::query_scalar("WITH filtered AS (
        SELECT *,CASE WHEN $9 THEN row_number() OVER (PARTITION BY metric,dimension ORDER BY window_start DESC,config_version DESC)
                      ELSE 1 END AS position_in_group
        FROM ops.metric_points WHERE ops.visible_device(org_id,$10,device_id) AND org_id=$1 AND device_id=$2 AND window_start>=$3 AND window_start<$4
        AND ($5::text IS NULL OR metric=$5) AND ($6::text IS NULL OR dimension=$6))
        SELECT jsonb_build_object('window_start',to_char(w.window_start AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
        'config_version',w.config_version,'window_s',w.window_s,'metric',w.metric,'dimension',w.dimension,'historical',w.historical,
        'quality',CASE WHEN NOT w.trusted THEN 'untrusted' WHEN (w.sample->>'count')::int=0 THEN 'missing' WHEN position('0' in w.sample->>'slots')>0 THEN 'partial' ELSE 'complete' END)
        ||(w.sample-'period_s') FROM filtered w WHERE position_in_group=1
        ORDER BY w.window_start,w.window_s,w.config_version,w.metric,w.dimension LIMIT $7 OFFSET $8")
        .bind(u.org).bind(dev).bind(start).bind(end).bind(q.metric).bind(q.dimension).bind(p.limit+1).bind(p.offset).bind(q.latest.unwrap_or(false)).bind(u.user).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
pub(super) async fn events(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, &format!("events/{dev}"))?;
    let (start, end) = q.range(31)?;
    get_device(&a, &u, &dev).await?;
    let rows=sqlx::query_scalar("SELECT jsonb_build_object('event_id',event_id,'at',body->>'occurred_at','kind',body->>'kind',
        'historical',historical,'summary',COALESCE(body->'service'->>'target'||' '||(body->'service'->>'health'),body->>'reason'))
        FROM ops.device_events WHERE ops.visible_device(org_id,$7,device_id) AND org_id=$1 AND device_id=$2 AND occurred_at>=$3 AND occurred_at<$4
        ORDER BY occurred_at,origin_epoch,event_seq,event_id LIMIT $5 OFFSET $6")
        .bind(u.org).bind(dev).bind(start).bind(end).bind(p.limit+1).bind(p.offset).bind(u.user).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
const ALERT: &str =
    "SELECT jsonb_strip_nulls(jsonb_build_object('alert_id',a.alert_id,'device_id',a.device_id,
    'rule_id',a.rule_id,'rule_version',a.rule_version,'severity',a.severity,'version',a.version,'dimension',a.dimension,
    'notification',(SELECT jsonb_build_object('status',n.status,'attempts',n.attempts)
        FROM ops.notification_deliveries n WHERE n.org_id=a.org_id AND n.alert_id=a.alert_id
        AND n.version<=a.version AND n.channel='webhook' ORDER BY n.version DESC,n.updated_at DESC LIMIT 1),
    'ack_by',a.ack_by,'ack_at',ops.utc_stamp(a.ack_at),'fired_at',to_char(a.fired_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'),
    'recovered_at',to_char(a.recovered_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'),
    'state',CASE WHEN a.recovered_at IS NULL THEN 'firing' ELSE 'recovered' END))
    FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id) WHERE a.org_id=$1";
pub(super) async fn alerts(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "alerts")?;
    let sql=format!("{ALERT} AND ($2::text IS NULL OR a.device_id=$2) AND ($3::text IS NULL OR d.group_id=$3)
        AND ($4::text IS NULL OR a.severity=$4) AND ($5::text IS NULL OR (a.recovered_at IS NULL)=($5='firing'))
        AND ($6::bool IS NULL OR (a.ack_at IS NOT NULL)=$6) AND ($7::text IS NULL OR d.owner_id=$7)
        AND ops.allowed(d.org_id,$10,'read',d.group_id,d.device_id) ORDER BY a.fired_at DESC,a.alert_id DESC LIMIT $8 OFFSET $9");
    let rows = sqlx::query_scalar(&sql)
        .bind(u.org)
        .bind(q.device_id)
        .bind(q.group_id)
        .bind(q.severity)
        .bind(q.alert_state)
        .bind(q.acknowledged)
        .bind(q.owner_id)
        .bind(p.limit + 1)
        .bind(p.offset)
        .bind(u.user)
        .fetch_all(&a.db)
        .await?;
    Ok(p.result(rows))
}
pub(super) async fn get_alert(a: &App, u: &User, id: &str) -> Api<Value> {
    Ok(sqlx::query_scalar(&format!(
        "{ALERT} AND a.alert_id=$2 AND ops.allowed(d.org_id,$3,'read',d.group_id,d.device_id)"
    ))
    .bind(&u.org)
    .bind(id)
    .bind(&u.user)
    .fetch_one(&a.db)
    .await?)
}
pub(super) async fn alert(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(id): Path<String>,
) -> Api<Response> {
    let v = get_alert(&a, &u, &id).await?;
    Ok(([("etag", format!("\"{}\"", v["version"]))], Json(v)).into_response())
}
pub(super) async fn timeline(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(id): Path<String>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, &format!("timeline/{id}"))?;
    get_alert(&a, &u, &id).await?;
    let rows=sqlx::query_scalar("SELECT jsonb_strip_nulls(jsonb_build_object('event_id',version::text,'version',version,'kind',kind,'summary',COALESCE(e.evidence->>'note',kind),
         'deliveries',(SELECT jsonb_agg(jsonb_build_object('status',n.status,'attempts',n.attempts,'escalation',n.escalation,'recipient',n.recipient) ORDER BY n.escalation,n.updated_at)
            FROM ops.notification_deliveries n WHERE n.org_id=e.org_id AND n.alert_id=e.alert_id AND n.version=e.version),
         'notification',(SELECT jsonb_build_object('status',n.status,'attempts',n.attempts)
            FROM ops.notification_deliveries n WHERE n.org_id=e.org_id AND n.alert_id=e.alert_id AND n.version=e.version
            AND n.channel='webhook' ORDER BY n.updated_at DESC LIMIT 1),
         'at',to_char(at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')))
         FROM ops.alert_events e WHERE ops.visible_device(org_id,$5,(SELECT a.device_id FROM ops.alert_instances a WHERE a.org_id=e.org_id AND a.alert_id=e.alert_id)) AND org_id=$1 AND alert_id=$2 ORDER BY version LIMIT $3 OFFSET $4")
        .bind(u.org).bind(id).bind(p.limit+1).bind(p.offset).bind(u.user).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
pub(super) async fn hourly(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    Query(q): Query<Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, &format!("hourly/{dev}"))?;
    let (start, end) = q.range(90)?;
    get_device(&a, &u, &dev).await?;
    let rows=sqlx::query_scalar("SELECT jsonb_strip_nulls(jsonb_build_object('hour',ops.utc_stamp(bucket),
        'config_version',config_version,'window_s',window_s,'metric',metric,'dimension',dimension,
        'windows',windows,'complete_windows',complete_windows,'historical_windows',historical_windows,
        'untrusted_windows',untrusted_windows,'samples',samples,'min',low,'max',high,'mean',mean))
        FROM ops.metric_hourly WHERE org_id=$1 AND device_id=$2 AND ops.visible_device(org_id,$3,device_id)
        AND bucket>=$4 AND bucket<$5 AND ($6::text IS NULL OR metric=$6) AND ($7::text IS NULL OR dimension=$7)
        ORDER BY bucket,config_version,window_s,metric,dimension LIMIT $8 OFFSET $9")
        .bind(&u.org).bind(dev).bind(&u.user).bind(start).bind(end).bind(q.metric).bind(q.dimension).bind(p.limit+1).bind(p.offset)
        .fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
