//! Read-only patrols consume the monitoring store. They never issue device commands.
use super::{
    manage::{begin, check, same, Tx},
    register::{audit, label, reserve},
    *,
};
use axum::extract::{Path, Query};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::Row;
use std::collections::BTreeSet;
pub(crate) mod duty;
mod inspect;
mod worker;
pub(crate) use worker::watch;

const DENIED: Problem = Problem(403, "forbidden");
const INVALID: Problem = Problem(422, "invalid_patrol");
const STALE: Problem = Problem(409, "patrol_changed");

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rules {
    checks: Vec<String>,
    heartbeat: u32,
    cpu: u32,
    memory: u32,
    windows: u32,
    #[serde(default)]
    service: String,
    #[serde(default)]
    version: String,
    severity: String,
}
fn defaults() -> Vec<Value> {
    let make = |key: &str, name: &str, checks: &str| {
        json!({"id":key,"name":name,"version":1,"builtin":true,
        "rules":{"checks":checks.split(' ').collect::<Vec<_>>(),"cpu":90,"memory":90,"windows":1,"service":"","version":"","heartbeat":75,"severity":"abnormal"}})
    };
    vec![
        make("quick", "快速巡视", "heartbeat agent services"),
        make(
            "daily",
            "日常巡视",
            "heartbeat cpu memory services agent quality alerts",
        ),
        make("business", "业务专项巡视", "services alerts"),
        make(
            "maintenance",
            "维护前后巡视",
            "heartbeat services agent quality alerts",
        ),
    ]
}
fn valid_rules(r: &Rules) -> bool {
    (1..=7).contains(&r.checks.len())
        && r.checks.iter().collect::<BTreeSet<_>>().len() == r.checks.len()
        && r.checks.iter().all(|k| {
            matches!(
                k.as_str(),
                "heartbeat" | "cpu" | "memory" | "services" | "agent" | "quality" | "alerts"
            )
        })
        && (1..=90).contains(&r.heartbeat)
        && (1..=100).contains(&r.cpu)
        && (1..=100).contains(&r.memory)
        && (1..=5).contains(&r.windows)
        && matches!(r.severity.as_str(), "warning" | "abnormal")
        && (r.service.is_empty() || valid_id(&r.service))
        && r.version.len() <= 48
        && r.version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
}
fn next(schedule: &str, now: DateTime<Utc>) -> Api<DateTime<Utc>> {
    if let Some(n) = schedule.strip_prefix("every:") {
        let n = n.parse::<i64>().map_err(|_| INVALID)?;
        if !(1..=1440).contains(&n) {
            return Err(INVALID);
        }
        return Ok(now + Duration::minutes(n));
    }
    let day = (now + Duration::hours(8)).date_naive();
    let mut times = BTreeSet::new();
    for s in schedule.split(',') {
        let t = chrono::NaiveTime::parse_from_str(s, "%H:%M").map_err(|_| INVALID)?;
        let mut dt = day.and_time(t).and_utc() - Duration::hours(8);
        if dt <= now {
            dt += Duration::days(1);
        }
        if !times.insert(dt) || times.len() > 12 {
            return Err(INVALID);
        }
    }
    times.first().copied().ok_or(INVALID)
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Edit {
    Duty {
        shift: duty::Shift,
    },
    Template {
        name: String,
        rules: Rules,
        id: Option<String>,
        version: Option<i64>,
    },
    Archive {
        id: String,
        version: i64,
    },
    Start {
        devices: Vec<String>,
        template: String,
        version: i64,
    },
    Plan {
        devices: Vec<String>,
        template: String,
        version: i64,
        name: String,
        schedule: String,
    },
    Schedule {
        id: String,
        version: i64,
        mode: String,
    },
    Repeat {
        id: String,
        mode: String,
    },
    Finding {
        recipient: Option<String>,
        id: String,
        version: i64,
        mode: String,
        note: String,
    },
}
async fn template(tx: &mut Tx, u: &User, key: &str, v: i64) -> Api<Value> {
    let t = if let Some(t) = defaults().into_iter().find(|t| t["id"] == key) {
        t
    } else {
        sqlx::query_scalar("SELECT to_jsonb(t)-'org_id' FROM ops.patrol_templates t WHERE org_id=$1 AND id=$2 AND active AND (personal_owner IS NULL OR personal_owner=$3)")
            .bind(&u.org).bind(key).bind(&u.user).fetch_one(&mut **tx).await?
    };
    same(t["version"].as_i64().ok_or(INVALID)?, v)?;
    Ok(t)
}
async fn authorized(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org: &str,
    actor: &str,
    devs: &[String],
    plan: bool,
) -> Api<bool> {
    if devs.is_empty() || devs.len() > 1000 || devs.iter().any(|s| !valid_id(s)) {
        return Err(INVALID);
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ops.devices d JOIN ops.console_org_state os USING(org_id)
     WHERE d.org_id=$1 AND d.device_id=ANY($3) AND os.enabled AND d.state='enabled'
     AND (ops.allowed(d.org_id,$2,'monitoring_admin',d.group_id,d.device_id)
       OR ops.allowed(d.org_id,$2,'patrol_manager',d.group_id,d.device_id) OR (NOT $4 AND (ops.allowed(d.org_id,$2,'operator',d.group_id,d.device_id) OR ops.allowed(d.org_id,$2,'patrol_operator',d.group_id,d.device_id))))",
    )
    .bind(org)
    .bind(actor)
    .bind(devs)
    .bind(plan)
    .fetch_one(&mut **tx)
    .await?;
    Ok(n == devs.len() as i64)
}
struct Batch<'a> {
    id: &'a str,
    org: &'a str,
    owner: &'a str,
    devices: &'a [String],
    template: &'a Value,
    source: &'a str,
    plan: Option<&'a str>,
    slot: Option<DateTime<Utc>>,
}
async fn enqueue(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, b: Batch<'_>) -> Api<()> {
    if !authorized(tx, b.org, b.owner, b.devices, b.plan.is_some()).await? {
        return Err(DENIED);
    }
    sqlx::query("INSERT INTO ops.patrol_runs(org_id,id,owner,source,template,plan_id,slot) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(b.org).bind(b.id).bind(b.owner).bind(b.source).bind(b.template).bind(b.plan).bind(b.slot)
        .execute(&mut **tx).await?;
    sqlx::query("INSERT INTO ops.patrol_items(org_id,run_id,device_id,asset,deployment)
      SELECT d.org_id,$2,d.device_id,d.asset_code,p.deployment_id FROM ops.devices d
      LEFT JOIN ops.deployments p ON p.org_id=d.org_id AND p.device_id=d.device_id AND p.ended_at IS NULL
      WHERE d.org_id=$1 AND d.device_id=ANY($3)")
        .bind(b.org).bind(b.id).bind(b.devices).execute(&mut **tx).await?;
    Ok(())
}
async fn template_owner<'a>(tx: &mut Tx, u: &'a User) -> Api<Option<&'a str>> {
    let (global,scoped):(bool,bool)=sqlx::query_as("SELECT ops.allowed($1,$2,'monitoring_admin',null,null) OR ops.allowed($1,$2,'patrol_manager',null,null),
        EXISTS(SELECT FROM ops.current_bindings WHERE org_id=$1 AND user_id=$2 AND role='patrol_manager')")
       .bind(&u.org).bind(&u.user).fetch_one(&mut **tx).await?;
    if global {
        Ok(None)
    } else if scoped {
        Ok(Some(&u.user))
    } else {
        Err(DENIED)
    }
}
pub(super) async fn change(
    State(app): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(e): Json<Edit>,
) -> Api<Json<Value>> {
    let mut tx = begin(&app, &u).await?;
    let key = match &e {
        Edit::Template { id: Some(k), .. } | Edit::Archive { id: k, .. } => k.clone(),
        Edit::Finding { id: k, mode, .. } if mode != "recheck" => k.clone(),
        Edit::Schedule { id: k, mode, .. } if mode != "run" => k.clone(),
        _ => id(),
    };
    check(valid_id(&key))?;
    if let Some(prior) = reserve(&mut tx, &u, &h, "/patrols", &e, &key).await? {
        return Ok(Json(json!({"id":prior,"replayed":true})));
    }
    let mut log = json!({"id":key});
    let mut device = None;
    match e {
        Edit::Duty { shift } => {
            log = json!({"action":"duty","id":key,"shift":shift});
            duty::change(&mut tx, &u, &key, shift).await?;
        }
        Edit::Template {
            name,
            rules,
            id,
            version,
        } => {
            let personal = template_owner(&mut tx, &u).await?;
            if !label(&name, 64) || !valid_rules(&rules) {
                return Err(INVALID);
            }
            if id.is_some() {
                if sqlx::query("UPDATE ops.patrol_templates SET name=$3,rules=$4,version=version+1 WHERE org_id=$1 AND id=$2 AND active AND version=$5 AND personal_owner IS NOT DISTINCT FROM $6")
                .bind(&u.org).bind(&key).bind(name.trim()).bind(json!(rules)).bind(version).bind(personal).execute(&mut *tx).await?.rows_affected()!=1{return Err(STALE)}
            } else {
                sqlx::query(
                    "INSERT INTO ops.patrol_templates(org_id,id,name,rules,personal_owner) VALUES($1,$2,$3,$4,$5)",
                )
                .bind(&u.org)
                .bind(&key)
                .bind(name.trim())
                .bind(json!(rules)).bind(personal)
                .execute(&mut *tx)
                .await?;
            }
            log = json!({"id":key,"action":"template","name":name,"rules":rules});
        }
        Edit::Archive { id, version } => {
            let personal = template_owner(&mut tx, &u).await?;
            if sqlx::query("UPDATE ops.patrol_templates SET active=false,version=version+1 WHERE org_id=$1 AND id=$2 AND version=$3 AND active AND personal_owner IS NOT DISTINCT FROM $4")
                .bind(&u.org).bind(&id).bind(version).bind(personal).execute(&mut *tx).await?.rows_affected()!=1{return Err(STALE)}
            log["action"] = json!("archive");
        }
        Edit::Plan {
            devices,
            template: t,
            version,
            name,
            schedule,
        } => {
            if !label(&name, 64) || !authorized(&mut tx, &u.org, &u.user, &devices, true).await? {
                return Err(DENIED);
            }
            let cfg = template(&mut tx, &u, &t, version).await?;
            let when = next(&schedule, Utc::now())?;
            sqlx::query("INSERT INTO ops.patrol_plans(org_id,id,owner,name,devices,template,schedule,next_at,state)
              VALUES($1,$2,$3,$4,$5,$6,$7,$8,'active')").bind(&u.org).bind(&key).bind(&u.user).bind(&name)
              .bind(&devices).bind(cfg).bind(&schedule).bind(when).execute(&mut *tx).await?;
            log = json!({"id":key,"action":"plan","name":name,"count":devices.len(),"schedule":schedule,"template":t,"version":version});
        }
        Edit::Schedule { id, version, mode } => {
            let(devices,cfg,schedule,v,owner):(Vec<String>,Value,String,i64,String)=sqlx::query_as("SELECT devices,template,schedule,version,owner::text FROM ops.patrol_plans WHERE org_id=$1 AND id=$2 FOR UPDATE")
                .bind(&u.org).bind(&id).fetch_one(&mut *tx).await?;
            same(v, version)?;
            if owner != u.user && template_owner(&mut tx, &u).await?.is_some() {
                return Err(DENIED);
            }
            if mode == "run" {
                enqueue(
                    &mut tx,
                    Batch {
                        id: &key,
                        org: &u.org,
                        owner: &u.user,
                        devices: &devices,
                        template: &cfg,
                        source: "manual_plan",
                        plan: Some(&id),
                        slot: None,
                    },
                )
                .await?;
            } else {
                let resume = mode == "resume";
                check(resume || mode == "pause")?;
                if resume && !authorized(&mut tx, &u.org, &owner, &devices, true).await? {
                    return Err(DENIED);
                }
                sqlx::query("UPDATE ops.patrol_plans SET version=version+1,state=$3,next_at=$4 WHERE org_id=$1 AND id=$2")
                  .bind(&u.org).bind(&id).bind(if resume{"active"}else{"paused"}).bind(if resume{Some(next(&schedule,Utc::now())?)}else{None})
                  .execute(&mut *tx).await?;
            }
            log = json!({"id":key,"action":mode,"plan":id});
        }
        Edit::Start {
            devices,
            template: t,
            version,
        } => {
            let cfg = template(&mut tx, &u, &t, version).await?;
            enqueue(
                &mut tx,
                Batch {
                    id: &key,
                    org: &u.org,
                    owner: &u.user,
                    devices: &devices,
                    template: &cfg,
                    source: "manual",
                    plan: None,
                    slot: None,
                },
            )
            .await?;
            log = json!({"id":key,"action":"start","count":devices.len(),"template":t,"version":version});
        }
        Edit::Repeat { id, mode } => {
            check(matches!(mode.as_str(), "all" | "failed" | "issues"))?;
            let cfg = visible_run(&mut tx, &u, &id).await?;
            let ds:Vec<String>=sqlx::query_scalar("SELECT device_id::text FROM ops.patrol_items WHERE org_id=$1 AND run_id=$2
                AND ($3='all' OR ($3='failed' AND status='failed') OR ($3='issues' AND status IN ('abnormal','warning','unknown')))")
                .bind(&u.org).bind(&id).bind(&mode).fetch_all(&mut *tx).await?;
            enqueue(
                &mut tx,
                Batch {
                    id: &key,
                    org: &u.org,
                    owner: &u.user,
                    devices: &ds,
                    template: &cfg["template"],
                    source: "repeat",
                    plan: None,
                    slot: None,
                },
            )
            .await?;
            log = json!({"id":key,"action":"repeat","previous":id,"mode":mode});
        }
        Edit::Finding {
            id,
            version,
            mode,
            note,
            recipient,
        } => {
            check(label(&note, 512))?;
            let dev = worker::finding(&mut tx, &u, &key, &id, version, &mode, recipient.as_deref())
                .await?;
            let evt = json!([{"actor":u.user,"mode":mode,"at":Utc::now(),"note":note,"recipient":recipient,"run":(mode=="recheck").then_some(&key)}]);
            sqlx::query(
                "UPDATE ops.patrol_issues SET events=events||$3::jsonb WHERE org_id=$1 AND id=$2",
            )
            .bind(&u.org)
            .bind(&id)
            .bind(evt)
            .execute(&mut *tx)
            .await?;
            log = json!({"id":key,"action":mode,"issue":id,"note":note,"recipient":recipient});
            device = Some(dev);
        }
    }
    audit(&mut tx, &u, device.as_deref(), "patrol_change", log).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":key})))
}

const READ_RUN:&str="SELECT to_jsonb(r)-'org_id' FROM ops.patrol_runs r WHERE r.org_id=$1 AND NOT EXISTS(
 SELECT FROM ops.patrol_items i JOIN ops.devices d USING(org_id,device_id)
 WHERE i.org_id=r.org_id AND i.run_id=r.id AND NOT ops.allowed(i.org_id,$2,'read',d.group_id,i.device_id))";
async fn visible_run(tx: &mut Tx, u: &User, k: &str) -> Api<Value> {
    Ok(sqlx::query_scalar(&format!("{READ_RUN} AND r.id=$3"))
        .bind(&u.org)
        .bind(&u.user)
        .bind(k)
        .fetch_one(&mut **tx)
        .await?)
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Page {
    before: Option<i64>,
    search: Option<String>,
    issue: Option<String>,
}
pub(super) async fn list(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<Page>,
) -> Api<Json<Value>> {
    check(
        q.before
            .is_none_or(|stamp| (0..=253402300799000000).contains(&stamp)),
    )?;
    let search = q.search.unwrap_or_default();
    check(search.chars().count() <= 128)?;
    let mut conn = a.db.acquire().await?;
    let mut templates = defaults();
    templates.extend(sqlx::query_scalar::<_,Value>("SELECT to_jsonb(t)-'org_id' FROM ops.patrol_templates t WHERE org_id=$1 AND active AND (personal_owner IS NULL OR personal_owner=$2) ORDER BY name")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *conn).await?);
    let plans:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(p)-'org_id' FROM ops.patrol_plans p WHERE p.org_id=$1 AND
      NOT EXISTS(SELECT FROM unnest(p.devices) x WHERE NOT ops.visible_device(p.org_id,$2,x)) ORDER BY p.name")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *conn).await?;
    // Find visible runs in time order before aggregating. Never scan the full
    // item history to draw the latest page on every console refresh.
    let runs:Vec<Value>=sqlx::query_scalar("SELECT (to_jsonb(r)-'org_id') || jsonb_build_object(
      'total',c.total,'done',c.done,'errors',c.errors,'normal',c.normal,
      'assets',c.assets,'stamp',(extract(epoch from r.created)*1000000)::bigint)
      FROM ops.patrol_runs r CROSS JOIN LATERAL (
        SELECT (array_agg(i.asset ORDER BY i.asset))[1:3] assets, bool_or(strpos(lower(concat_ws(' ',i.asset,d.name,d.device_id)),lower($4))>0) hit,
           count(*) total,count(i.checked) done,count(*) FILTER(WHERE i.status='failed') errors,
          count(*) FILTER(WHERE i.status='normal') normal,
          bool_and(ops.allowed(i.org_id,$2,'read',d.group_id,i.device_id)) visible
        FROM ops.patrol_items i JOIN ops.devices d USING(org_id,device_id)
        WHERE i.org_id=r.org_id AND i.run_id=r.id
      ) c WHERE r.org_id=$1 AND c.visible AND ($4='' OR c.hit OR strpos(lower(concat_ws(' ',r.id,r.plan_id,r.template->>'name',r.owner,r.source)),lower($4))>0) AND ($3::bigint IS NULL OR r.created<to_timestamp($3::double precision/1000000))
      ORDER BY r.created DESC,r.id LIMIT 51")
      .bind(&u.org).bind(&u.user).bind(q.before).bind(search).fetch_all(&mut *conn).await?;
    let issues:Vec<Value>=sqlx::query_scalar("SELECT (to_jsonb(f)-'org_id')||jsonb_build_object('name',r.template->>'name','check',i.result->'checks'->f.kind,
       'verified_at',v.checked,'evidence',v.result->'checks'->f.kind,'incident',n.incident_id,'incident_state',n.state,'alert_recovered',a.recovered_at)
      FROM ops.patrol_issues f JOIN ops.devices d USING(org_id,device_id)
      JOIN ops.patrol_items i ON i.org_id=f.org_id AND i.device_id=f.device_id AND i.run_id=f.last_run
      JOIN ops.patrol_runs r ON r.org_id=f.org_id AND r.id=f.last_run
      LEFT JOIN ops.patrol_items v ON v.org_id=f.org_id AND v.run_id=f.verified_run AND v.device_id=f.device_id
      LEFT JOIN ops.incidents n ON n.org_id=f.org_id AND n.alert_id=f.alert_id
      LEFT JOIN ops.alert_instances a ON a.org_id=f.org_id AND a.alert_id=f.alert_id
      WHERE f.org_id=$1 AND ops.allowed(f.org_id,$2,'read',d.group_id,f.device_id)
        AND (f.closed IS NULL OR f.closed>now()-interval '30 days' OR f.id=$3) ORDER BY f.closed IS NOT NULL,f.updated DESC")
      .bind(&u.org).bind(&u.user).bind(q.issue).fetch_all(&mut *conn).await?;
    let latest:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('device_id',d.device_id,'run_id',i.run_id,'status',i.status,'checked',i.checked,'template',r.template->>'name')
      FROM ops.devices d CROSS JOIN LATERAL(SELECT run_id,status,checked FROM ops.patrol_items p
        WHERE p.org_id=d.org_id AND p.device_id=d.device_id AND checked IS NOT NULL ORDER BY checked DESC LIMIT 1)i
      JOIN ops.patrol_runs r ON r.org_id=d.org_id AND r.id=i.run_id
      WHERE d.org_id=$1 AND ops.allowed(d.org_id,$2,'read',d.group_id,d.device_id)")
      .bind(&u.org).bind(&u.user).fetch_all(&mut *conn).await?;
    Ok(Json(
        json!({"templates":templates,"plans":plans,"runs":runs,"issues":issues,"latest":latest}),
    ))
}
async fn results(tx: &mut Tx, u: &User, k: &str) -> Api<Value> {
    let mut data = visible_run(tx, u, k).await?;
    let items:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(i)-'org_id'-'run_id' FROM ops.patrol_items i WHERE org_id=$1 AND run_id=$2 ORDER BY asset,device_id")
        .bind(&u.org).bind(k).fetch_all(&mut **tx).await?;
    data["items"] = json!(items);
    Ok(data)
}
pub(super) async fn report(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(k): Path<String>,
) -> Api<Json<Value>> {
    let mut tx = a.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let data = results(&mut tx, &u, &k).await?;
    tx.commit().await?;
    Ok(Json(data))
}
pub(super) async fn export(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(k): Path<String>,
    h: HeaderMap,
) -> Api<Json<Value>> {
    check(valid_id(&k))?;
    let mut tx = begin(&a, &u).await?;
    let data = results(&mut tx, &u, &k).await?;
    if data["finished"].is_null() {
        return Err(STALE);
    }
    if reserve(&mut tx, &u, &h, &format!("/patrols/{k}/export"), &k, &k)
        .await?
        .is_none()
    {
        audit(&mut tx, &u, None, "patrol_export", json!({"id":k})).await?;
    }
    tx.commit().await?;
    Ok(Json(data))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daily_beijing_and_interval() {
        let at = DateTime::parse_from_rfc3339("2026-12-30T00:30:00Z")
            .unwrap()
            .to_utc();
        assert_eq!(next("08:30,17:30", at).ok(), Some(at + Duration::hours(9)));
        assert_eq!(next("08:30", at).ok(), Some(at + Duration::days(1)));
        assert_eq!(next("every:5", at).ok(), Some(at + Duration::minutes(5)));
        for s in ["", "24:00", "09:00,09:00", "every:0", "every:1441"] {
            assert!(next(s, at).is_err());
        }
    }
    #[test]
    fn fixed_checks() {
        for t in defaults() {
            let mut r: Rules = serde_json::from_value(t["rules"].clone()).unwrap();
            assert!(valid_rules(&r));
            r.checks.push("shell".into());
            assert!(!valid_rules(&r));
        }
    }
}
