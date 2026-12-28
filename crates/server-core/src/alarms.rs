//! Live, versioned threshold rules and built-in service health.
use anyhow::Result;
use chrono::{DateTime, Utc};
use ops_protocol::{Health, Service, Window};
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
type Tx<'a> = Transaction<'a, Postgres>;

pub async fn service(tx: &mut Tx<'_>, org: &str, dev: &str, s: &Service) -> Result<()> {
    if s.health != Health::Unknown {
        set(
            tx,
            org,
            dev,
            ("service_down", 1, "critical"),
            &s.target,
            s.health == Health::Unhealthy,
            serde_json::to_value(s)?,
        )
        .await?;
    }
    Ok(())
}
pub async fn metrics(tx: &mut Tx<'_>, org: &str, dev: &str, w: &Window) -> Result<()> {
    if w.window_s != 30 {
        return Ok(());
    }
    let rules:Vec<(String,i64,Value)>=sqlx::query_as("SELECT rule_id::text,version::bigint,definition FROM ops.alert_rules
         WHERE org_id=$1 AND status='active' AND rule_id<>'service_down' ORDER BY rule_id FOR SHARE")
         .bind(org).fetch_all(&mut **tx).await?;
    for (rule, v, def) in rules {
        let sev = def["severity"].as_str().unwrap_or("warning");
        let trigger = (
            def["trigger_min_pct"].as_f64().unwrap_or(90.),
            def["trigger_windows"].as_i64().unwrap_or(10) as i32,
        );
        let recover = (
            def["recover_max_pct"].as_f64().unwrap_or(75.),
            def["recover_windows"].as_i64().unwrap_or(4) as i32,
        );
        let previous: Option<(DateTime<Utc>, i32, i32)> = sqlx::query_as(
            "SELECT last_window,above_count,below_count FROM ops.alert_progress
            WHERE org_id=$1 AND device_id=$2 AND rule_id=$3 AND rule_version=$4 AND dimension=''",
        )
        .bind(org)
        .bind(dev)
        .bind(&rule)
        .bind(v)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((above, below)) = ops_domain::threshold_progress(
            previous,
            w,
            def["metric"].as_str().unwrap_or("cpu_pct"),
            trigger,
            recover,
        ) else {
            continue;
        };
        sqlx::query("INSERT INTO ops.alert_progress(org_id,device_id,rule_id,rule_version,last_window,above_count,below_count)
           VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(org_id,device_id,rule_id,rule_version,dimension)
           DO UPDATE SET last_window=$5,above_count=$6,below_count=$7")
           .bind(org).bind(dev).bind(&rule).bind(v).bind(w.window_start).bind(above).bind(below).execute(&mut **tx).await?;
        if above == trigger.1 || below == recover.1 {
            set(tx,org,dev,(&rule,v,sev),"",above==trigger.1,json!({"window":w.window_start,"above":above,"below":below,"rule_version":v,"definition":def})).await?;
        }
    }
    Ok(())
}
async fn set(
    tx: &mut Tx<'_>,
    org: &str,
    dev: &str,
    rule: (&str, i64, &str),
    dimension: &str,
    fire: bool,
    evidence: Value,
) -> Result<()> {
    let sql = if fire {
        "INSERT INTO ops.alert_instances(org_id,alert_id,device_id,rule_id,rule_version,dimension,severity,fired_at)
         VALUES($1,gen_random_uuid()::text,$2,$3,$5,$4,$6, now())
         ON CONFLICT DO NOTHING RETURNING alert_id::text,version::bigint"
    } else {
        "UPDATE ops.alert_instances SET recovered_at=now(),version=version+1
         WHERE org_id=$1 AND device_id=$2 AND rule_id=$3 AND dimension=$4 AND rule_version=$5 AND severity=$6 AND recovered_at IS NULL
         RETURNING alert_id::text,version::bigint"
    };
    let updated: Option<(String, i64)> = sqlx::query_as(sql)
        .bind(org)
        .bind(dev)
        .bind(rule.0)
        .bind(dimension)
        .bind(rule.1)
        .bind(rule.2)
        .fetch_optional(&mut **tx)
        .await?;
    if let Some((id, version)) = updated {
        sqlx::query("INSERT INTO ops.alert_events VALUES($1,$2,$3,$4,now(),$5)")
            .bind(org)
            .bind(id)
            .bind(version)
            .bind(if fire { "fired" } else { "recovered" })
            .bind(evidence)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
