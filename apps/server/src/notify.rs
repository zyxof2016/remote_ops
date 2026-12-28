//! Transactional webhook outbox. URLs exist only in the service configuration.
use anyhow::{ensure, Context, Result};
use ops_protocol::valid_id;
use reqwest::{redirect::Policy, Client, Url};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;
use std::{net::IpAddr, time::Duration};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    org_id: String,
    group_id: String,
    version: i64,
    recipient: Option<String>,
    url: String,
}
fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    let local = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    ensure!(
        (url.scheme() == "https" || (local && url.scheme() == "http"))
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid webhook endpoint"
    );
    Ok(url)
}
pub fn start(db: PgPool) -> Result<()> {
    let Some(config) = std::env::var_os("OPS_WEBHOOKS") else {
        return Ok(());
    };
    let routes: Vec<Route> =
        serde_json::from_str(config.to_str().context("invalid webhook encoding")?)
            .map_err(|_| anyhow::anyhow!("invalid webhook configuration"))?;
    ensure!(routes.len() <= 128, "too many notification routes");
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .no_proxy()
        .build()?;
    let unit = std::env::var("OPS_ESCALATION_UNIT_SECS")
        .unwrap_or_else(|_| "60".into())
        .parse::<i32>()?;
    ensure!((1..=60).contains(&unit), "invalid escalation interval");
    let pool = db.clone();
    tokio::spawn(async move {
        loop {
            if sqlx::query("SELECT ops.promote_notifications($1)")
                .bind(unit)
                .execute(&pool)
                .await
                .is_err()
            {
                eprintln!("escalation worker unavailable");
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
    let mut configured = std::collections::HashSet::new();
    for route in routes {
        ensure!(
            valid_id(&route.org_id)
                && valid_id(&route.group_id)
                && route.version > 0
                && route.recipient.as_deref().is_none_or(valid_id)
                && configured.insert((
                    route.org_id.clone(),
                    route.group_id.clone(),
                    route.version,
                    route.recipient.clone()
                )),
            "invalid or duplicate route"
        );
        let url = endpoint(&route.url)?;
        let db = db.clone();
        let client = client.clone();
        tokio::spawn(async move {
            loop {
                let wait = match deliver(&db, &client, &route, &url).await {
                    Ok(true) => Duration::from_millis(100),
                    Ok(false) => Duration::from_secs(1),
                    Err(_) => {
                        eprintln!("webhook outbox unavailable");
                        Duration::from_secs(5)
                    }
                };
                tokio::time::sleep(wait).await;
            }
        });
    }
    Ok(())
}

fn outcome(code: Option<u16>, attempts: i32) -> (&'static str, i32) {
    match code {
        Some(200..=299) => ("submitted", 0),
        Some(408 | 429 | 500..=599) | None if (1..=3).contains(&attempts) => {
            ("queued", [30, 120, 300][(attempts - 1) as usize])
        }
        None => ("unknown", 0),
        _ => ("failed", 0),
    }
}

async fn deliver(db: &PgPool, client: &Client, route: &Route, url: &Url) -> Result<bool> {
    // A short, renewable-by-retry lease. No SQL locks are held during the HTTP call.
    let candidate:Option<(String,i32,bool,Value)>=sqlx::query_as(r#"
        WITH candidate AS (
          SELECT n.delivery_id, n.attempts, (
              (a.version=n.version OR (e.kind='fired' AND a.recovered_at IS NULL)) AND d.group_id=n.group_id AND d.state='enabled'
              AND EXISTS (SELECT 1 FROM ops.notification_routes r WHERE r.org_id=n.org_id AND r.group_id=n.group_id
                 AND r.version=n.route_version AND r.active AND r.policy->>'channel'='webhook'
                 AND ops.audience(n.org_id,n.group_id,a.severity,n.escalation::integer,r.policy->>'recipient')=n.recipient)
              AND (n.escalation=0 OR a.ack_at IS NULL)
              AND ops.allowed(n.org_id,n.recipient,'read',d.group_id,d.device_id)
          ) AS eligible,
          jsonb_build_object('delivery_id',n.delivery_id,'org_id',a.org_id,'device_id',a.device_id,
             'alert_id',a.alert_id,'version',e.version,'recipient',n.recipient,'escalation',n.escalation,'kind',e.kind,'at',e.at,'rule_id',a.rule_id,
             'dimension',a.dimension,'severity',a.severity) AS payload
          FROM ops.notification_deliveries n JOIN ops.alert_events e USING(org_id,alert_id,version)
          JOIN ops.alert_instances a USING(org_id,alert_id) JOIN ops.devices d USING(org_id,device_id)
          WHERE n.status='queued' AND n.next_at<=now() AND n.channel='webhook'
            AND NOT EXISTS (SELECT 1 FROM ops.maintenance_windows mw WHERE mw.org_id=d.org_id
                  AND mw.device_id=d.device_id AND mw.rule_ids ? a.rule_id::text AND mw.cancelled_at IS NULL
                  AND mw.starts_at<=now() AND mw.ends_at>now())
            AND n.org_id=$1 AND n.group_id=$2 AND n.route_version=$3
            AND (n.recipient=$4::text OR ($4 IS NULL AND EXISTS(SELECT 1 FROM ops.notification_routes r
              WHERE r.org_id=n.org_id AND r.group_id=n.group_id AND r.version=n.route_version AND r.policy->>'recipient'=n.recipient)))
          ORDER BY n.next_at,n.delivery_id LIMIT 1 FOR UPDATE OF n SKIP LOCKED
        )
        UPDATE ops.notification_deliveries n SET
          status=CASE WHEN NOT c.eligible THEN 'cancelled' WHEN c.attempts>=4 THEN 'unknown' ELSE 'queued' END,
          attempts=CASE WHEN c.eligible AND c.attempts<4 THEN c.attempts+1 ELSE c.attempts END,
          next_at=now()+interval '30 seconds',updated_at=now()
        FROM candidate c WHERE n.delivery_id=c.delivery_id
        RETURNING n.delivery_id::text,n.attempts,n.status='queued',c.payload
    "#).bind(&route.org_id).bind(&route.group_id).bind(route.version).bind(&route.recipient).fetch_optional(db).await?;
    let Some((id, attempts, send, body)) = candidate else {
        return Ok(false);
    };
    if !send {
        return Ok(true);
    }
    let code = client
        .post(url.clone())
        .header("Idempotency-Key", &id)
        .json(&body)
        .send()
        .await
        .ok()
        .map(|r| r.status().as_u16());
    let (status, delay) = outcome(code, attempts);
    sqlx::query("UPDATE ops.notification_deliveries SET status=$1,first_failure=CASE WHEN $1='submitted' THEN first_failure ELSE coalesce(first_failure,now()) END,next_at=now()+make_interval(secs=>$2),updated_at=now()
        WHERE delivery_id=$3::text::uuid AND status='queued' AND attempts=$4")
        .bind(status).bind(delay as f64).bind(id).bind(attempts).execute(db).await?;
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn webhook_transport_is_restricted() {
        assert!(endpoint("http://127.0.0.1:8080/test").is_ok());
        assert!(endpoint("https://notify.example.invalid/hooks").is_ok());
        assert!(endpoint("http://notify.example.invalid/hooks").is_err());
        assert!(endpoint("https://secret@notify.example.invalid").is_err());
    }
    #[test]
    fn bounded_retries_and_ambiguous_delivery() {
        assert_eq!(outcome(Some(503), 1), ("queued", 30));
        assert_eq!(outcome(Some(429), 2), ("queued", 120));
        assert_eq!(outcome(None, 3), ("queued", 300));
        assert_eq!(outcome(None, 4), ("unknown", 0));
        assert_eq!(outcome(Some(400), 1), ("failed", 0));
        assert_eq!(outcome(Some(202), 2), ("submitted", 0));
    }
}
