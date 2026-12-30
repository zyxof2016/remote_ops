use super::*;
fn at(v: &Value) -> Option<DateTime<Utc>> {
    serde_json::from_value(v.clone()).ok()
}
fn item(state: &str, detail: impl Into<String>, observed: &Value) -> Value {
    json!({"state":state,"detail":detail.into(),"at":observed})
}
fn unknown() -> Value {
    item("unknown", "缺少新鲜、完整的上报数据", &Value::Null)
}
fn resource(
    metric: &str,
    threshold: u32,
    n: u32,
    points: &[Value],
    now: DateTime<Utc>,
    severity: &str,
) -> Value {
    if points.len() < n as usize {
        return unknown();
    }
    let mut means = vec![];
    let mut start = None;
    for p in points.iter().take(n as usize) {
        let v = &p[metric];
        let (Some(ts), Some(mean), Some(slots), Some(period), Some(width)) = (
            at(&p["at"]),
            v["stats"]["mean"].as_f64(),
            v["slots"].as_str(),
            v["period_s"].as_i64(),
            p["width"].as_i64(),
        ) else {
            return unknown();
        };
        if slots.is_empty()
            || !slots.bytes().all(|c| c == b'1')
            || period * slots.len() as i64 != width
            || v["count"].as_u64() != Some(slots.len() as u64)
            || ts > now + Duration::seconds(5)
            || start.map_or(now - ts >= Duration::seconds(60), |t| ts != t)
        {
            return unknown();
        }
        start = Some(ts - Duration::seconds(width));
        means.push(mean);
    }
    let state = if means.iter().all(|m| *m >= threshold as f64) {
        severity
    } else {
        "normal"
    };
    item(
        state,
        format!(
            "最新均值 {:.1}% · 连续 {} 窗口阈值 {}%",
            means[0], n, threshold
        ),
        &points[0]["at"],
    )
}
pub(super) async fn snapshot(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org: &str,
    dev: &str,
    dep: &str,
    cfg: &Value,
) -> Api<Value> {
    let r: Rules = serde_json::from_value(cfg["rules"].clone()).map_err(|_| INVALID)?;
    let row = sqlx::query(&format!("{} AND d.device_id=$2", read::DEV))
        .bind(org)
        .bind(dev)
        .fetch_one(&mut **tx)
        .await?;
    let raw: Option<Value> = row.try_get("snapshot")?;
    let d = read::view(row)?;
    if d["deployment_id"].as_str().unwrap_or_default() != dep || d["state"] != "enabled" {
        return Err(STALE);
    }
    let relevant = raw.as_ref().is_some_and(|s| s["deployment_id"] == dep);
    let online = relevant && d["link"] == "online";
    let alerts:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',a.alert_id,'rule',a.rule_id,'target',a.dimension,'at',a.fired_at,'incident',i.incident_id)
      FROM ops.alert_instances a LEFT JOIN ops.incidents i USING(org_id,alert_id)
      WHERE a.org_id=$1 AND a.device_id=$2 AND a.recovered_at IS NULL ORDER BY a.fired_at")
        .bind(org).bind(dev).fetch_all(&mut **tx).await?;
    let samples: Vec<Value> = if online
        && r.checks
            .iter()
            .any(|s| matches!(s.as_str(), "cpu" | "memory" | "quality"))
    {
        sqlx::query_scalar("SELECT jsonb_build_object('at',w.window_start+make_interval(secs=>w.window_s),'width',w.window_s,
          'cpu',w.summaries->'cpu_pct'->'','memory',w.summaries->'memory_pct'->'')
          FROM ops.metric_windows w JOIN ops.deployments p USING(org_id,device_id)
          WHERE w.org_id=$1 AND w.device_id=$2 AND p.deployment_id=$3 AND w.window_start>=p.started_at AND
          w.window_start>=now()-interval '7 minutes' AND w.config_version=$4 ORDER BY w.window_start DESC LIMIT 5")
         .bind(org).bind(dev).bind(dep).bind(d["config_version"].as_i64()).fetch_all(&mut **tx).await?
    } else {
        vec![]
    };
    let expected: Vec<String> = if r.checks.iter().any(|s| s == "services") {
        sqlx::query_scalar("SELECT jsonb_object_keys(checks) FROM ops.probe_plans WHERE org_id=$1 AND device_id=$2")
         .bind(org).bind(dev).fetch_all(&mut **tx).await?
    } else {
        vec![]
    };
    let now = Utc::now();
    let heartbeat = &d["heartbeat_at"];
    let mut checks = json!({});
    let bad = r.severity.as_str();
    let mut status = "normal";
    let mut rank = 0;
    for k in &r.checks {
        let mut entry = match k.as_str() {
            "heartbeat" if d["link"] == "offline" || d["link"] == "lost" => {
                let mut h = item("abnormal", "设备离线或心跳丢失", heartbeat);
                h["disconnected"] = json!(true);
                h
            }
            "alerts" if !alerts.is_empty() => {
                item(bad, format!("{} 条未恢复告警", alerts.len()), &json!(now))
            }
            _ if !online => unknown(),
            "heartbeat" => {
                if let Some(ts) = at(heartbeat) {
                    let age = (now - ts).num_seconds();
                    item(
                        if age >= i64::from(r.heartbeat) {
                            bad
                        } else {
                            "normal"
                        },
                        format!("心跳距今 {age} 秒 · 阈值 {} 秒", r.heartbeat),
                        heartbeat,
                    )
                } else {
                    unknown()
                }
            }
            "cpu" | "memory" => resource(
                k,
                if k == "cpu" { r.cpu } else { r.memory },
                r.windows,
                &samples,
                now,
                bad,
            ),
            "services" => {
                let services = d["services"].as_array().ok_or(INVALID)?;
                let selected: Vec<_> = services
                    .iter()
                    .filter(|s| r.service.is_empty() || s["target"] == r.service)
                    .collect();
                let missing = expected.iter().any(|name| {
                    (r.service.is_empty() || r.service == *name)
                        && !selected.iter().any(|s| s["target"] == *name)
                });
                let failed = selected.iter().find(|s| s["health"] == "unhealthy");
                if let Some(s) = failed {
                    item(
                        bad,
                        format!("{} 探针异常", s["target"].as_str().unwrap_or_default()),
                        &s["checked_at"],
                    )
                } else if missing
                    || selected.is_empty()
                    || selected.iter().any(|s| s["health"] != "healthy")
                {
                    item("unknown", "探针缺失或状态过期", &Value::Null)
                } else {
                    item(
                        "normal",
                        format!("{} 个探针健康", selected.len()),
                        &json!(selected.iter().filter_map(|s| at(&s["checked_at"])).min()),
                    )
                }
            }
            "agent" => {
                if let Some(v) = d["agent_version"].as_str() {
                    let degraded = d["degraded"] != false;
                    let wrong = !r.version.is_empty() && v != r.version;
                    item(
                        if degraded || wrong { bad } else { "normal" },
                        format!(
                            "v{v} · {}",
                            if degraded {
                                "采集降级"
                            } else if wrong {
                                "版本不符"
                            } else {
                                "采集正常"
                            }
                        ),
                        heartbeat,
                    )
                } else {
                    unknown()
                }
            }
            "quality" => {
                let q = &d["outbox"];
                if let (Some(w), Some(e), Some(l)) = (
                    q["windows"].as_u64(),
                    q["events"].as_u64(),
                    q["dropped"].as_u64(),
                ) {
                    if w > 0 || e > 0 || l > 0 {
                        item(
                            bad,
                            format!("积压 {w} 窗口 / {e} 事件 · 累计丢弃 {l}"),
                            heartbeat,
                        )
                    } else if d["freshness"] != "fresh"
                        || ["cpu", "memory"]
                            .iter()
                            .any(|m| resource(m, 100, 1, &samples, now, bad)["state"] == "unknown")
                    {
                        unknown()
                    } else {
                        item("normal", "最新窗口完整，队列为空", &samples[0]["at"])
                    }
                } else {
                    unknown()
                }
            }
            "alerts" => item("normal", "无未恢复告警", &json!(now)),
            _ => unknown(),
        };
        if matches!(entry["state"].as_str(), Some("warning" | "abnormal")) {
            if let Some(a) = alerts.iter().find(|a| match k.as_str() {
                "cpu" => a["rule"] == "cpu_high",
                "services" => {
                    a["rule"] == "service_down"
                        && (r.service.is_empty() || a["target"] == r.service)
                }
                "alerts" => true,
                _ => false,
            }) {
                entry["alert"] = a["id"].clone();
            }
        }
        let s = entry["state"].as_str().unwrap_or("unknown");
        let n = match s {
            "abnormal" => 3,
            "warning" => 2,
            "unknown" => 1,
            _ => 0,
        };
        if n > rank {
            rank = n;
            status = match n {
                3 => "abnormal",
                2 => "warning",
                _ => "unknown",
            };
        }
        checks[k] = entry;
    }
    Ok(
        json!({"status":status,"checks":checks,"alerts":alerts,"heartbeat":heartbeat,"snapshot":d["snapshot_version"]}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_or_nonconsecutive_is_unknown() {
        let now = Utc::now();
        let p = |age: i64, slots: &str| json!({"at":now-Duration::seconds(age),"width":30,"cpu":{"stats":{"mean":93},"slots":slots,"period_s":5,"count":6}});
        let state = |a, b| resource("cpu", 90, 2, &[a, b], now, "warning")["state"].clone();
        assert_eq!(state(p(2, "111111"), p(32, "111111")), "warning");
        assert_eq!(state(p(2, "111111"), p(32, "011111")), "unknown");
        assert_eq!(state(p(2, "111111"), p(62, "111111")), "unknown");
        assert_eq!(state(p(62, "111111"), p(92, "111111")), "unknown");
    }
}
