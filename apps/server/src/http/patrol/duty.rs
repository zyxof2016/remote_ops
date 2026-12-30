//! A duty log is a scoped monitoring handover, independent of approved on-call routing.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::http) enum Shift {
    Start {
        devices: Vec<String>,
        minutes: u32,
    },
    Finish {
        id: String,
        version: i64,
        note: String,
        recipient: Option<String>,
    },
    Accept {
        id: String,
        version: i64,
        minutes: u32,
    },
    Withdraw {
        id: String,
        version: i64,
    },
    Release {
        id: String,
        version: i64,
    },
}
const BUSY: Problem = Problem(409, "already_on_duty");
const INELIGIBLE: Problem = Problem(409, "duty_ineligible");
const EXPIRED: Problem = Problem(409, "duty_scope_changed");

// A manager can schedule but cannot be assigned work without execution rights.
async fn eligible(tx: &mut Tx, org: &str, user: &str, devices: &[String]) -> Api<bool> {
    if devices.is_empty()
        || devices.len() > 1000
        || !valid_id(user)
        || devices.iter().any(|s| !valid_id(s))
    {
        return Err(INVALID);
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ops.devices d JOIN ops.console_org_state s USING(org_id)
        WHERE d.org_id=$1 AND s.enabled AND d.state='enabled' AND d.device_id=ANY($3)
        AND (ops.allowed(d.org_id,$2,'operator',d.group_id,d.device_id)
          OR ops.allowed(d.org_id,$2,'patrol_operator',d.group_id,d.device_id))",
    )
    .bind(org)
    .bind(user)
    .bind(devices)
    .fetch_one(&mut **tx)
    .await?;
    Ok(count == devices.len() as i64)
}

pub(super) async fn check_recipient(tx: &mut Tx, org: &str, user: &str, dev: &str) -> Api<()> {
    if !eligible(tx, org, user, &[dev.to_owned()]).await? {
        return Err(INELIGIBLE);
    }
    Ok(())
}

// Collect the last *conclusive* result separately from the latest attempt.
// Stale deployments, queued, failed or inconclusive observations never count as coverage.
async fn summary(
    tx: &mut Tx,
    org: &str,
    scope: &[String],
    since: DateTime<Utc>,
    due: DateTime<Utc>,
) -> Api<Value> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('as_of',statement_timestamp(),'overdue',statement_timestamp()>=$4,'devices',
    coalesce(jsonb_agg(jsonb_build_object('device_id',d.device_id,'asset',d.asset_code,'deployment',p.deployment_id,
      'last',last_item.status,'checked',last_item.checked,'run',last_item.run_id,
      'covered',ok.checked,'on_time',ok.checked IS NOT NULL AND ok.checked<=$4,
      'issues',coalesce(f.rows,'[]'::jsonb),'alerts',coalesce(a.rows,'[]'::jsonb))
      ORDER BY d.asset_code),'[]'::jsonb))
    FROM ops.devices d
    LEFT JOIN ops.deployments p ON p.org_id=d.org_id AND p.device_id=d.device_id AND p.ended_at IS NULL
    LEFT JOIN LATERAL (SELECT i.run_id,i.status,i.checked FROM ops.patrol_items i
      WHERE i.org_id=d.org_id AND i.device_id=d.device_id AND i.checked>=$3
      AND coalesce(i.deployment,'')=coalesce(p.deployment_id::text,'') ORDER BY i.checked DESC LIMIT 1) last_item ON true
    LEFT JOIN LATERAL (SELECT i.checked FROM ops.patrol_items i WHERE i.org_id=d.org_id
      AND i.device_id=d.device_id AND i.deployment=p.deployment_id AND i.checked>=$3
      AND i.status IN ('normal','warning','abnormal') AND NOT EXISTS (
        SELECT FROM jsonb_each(i.result->'checks') v WHERE v.value->>'state'='unknown')
      ORDER BY i.checked LIMIT 1) ok ON true
    LEFT JOIN LATERAL (SELECT jsonb_agg(jsonb_build_object('id',i.id,'kind',i.kind,'owner',i.owner,
       'updated',i.updated,'closed',i.closed,'last_note',i.events->-1->>'note','verified',i.verified_run,'alert',i.alert_id)
       ORDER BY i.updated DESC) rows FROM ops.patrol_issues i WHERE i.org_id=d.org_id AND i.device_id=d.device_id
       AND (i.closed IS NULL OR i.closed>=$3)) f ON true
    LEFT JOIN LATERAL (SELECT jsonb_agg(jsonb_build_object('id',e.alert_id,'rule',e.rule_id,
       'recovered',e.recovered_at,'open_ticket',coalesce(i.state<>'closed',false))) rows FROM ops.alert_instances e LEFT JOIN ops.incidents i USING(org_id,alert_id)
       WHERE e.org_id=d.org_id AND e.device_id=d.device_id AND (e.recovered_at IS NULL OR i.state<>'closed' OR i.updated_at>=$3)) a ON true
    WHERE d.org_id=$1 AND d.device_id=ANY($2)")
    .bind(org).bind(scope).bind(since).bind(due).fetch_one(&mut **tx).await?)
}

pub(super) async fn change(tx: &mut Tx, u: &User, key: &str, op: Shift) -> Api<()> {
    let mut previous = None;
    let (devices, minutes) = match op {
        Shift::Start { devices, minutes } => (devices, minutes),
        _ => {
            let (id, version) = match &op {
                Shift::Finish { id, version, .. }
                | Shift::Accept { id, version, .. }
                | Shift::Withdraw { id, version }
                | Shift::Release { id, version } => (id, *version),
                _ => unreachable!(),
            };
            let r=sqlx::query("SELECT owner::text,recipient::text,devices,started,due,ended IS NOT NULL AS ended,version
                FROM ops.patrol_shifts WHERE org_id=$1 AND id=$2 AND accepted IS NULL AND (owner=$3 OR recipient=$3) FOR UPDATE")
                .bind(&u.org).bind(id).bind(&u.user).fetch_one(&mut **tx).await?;
            same(r.try_get("version")?, version)?;
            let devices: Vec<String> = r.try_get("devices")?;
            let owner = r.try_get::<String, _>("owner")? == u.user;
            let ended: bool = r.try_get("ended")?;
            let recipient: Option<String> = r.try_get("recipient")?;
            match op {
                Shift::Accept { minutes, .. }
                    if !owner && ended && recipient.as_ref() == Some(&u.user) =>
                {
                    sqlx::query("UPDATE ops.patrol_shifts SET accepted=statement_timestamp(),version=version+1 WHERE org_id=$1 AND id=$2")
                        .bind(&u.org).bind(id).execute(&mut **tx).await?;
                    previous = Some(id.clone());
                    (devices, minutes)
                }
                Shift::Withdraw { .. } if owner && ended && recipient.is_some() => {
                    sqlx::query("UPDATE ops.patrol_shifts SET recipient=NULL,version=version+1 WHERE org_id=$1 AND id=$2")
                    .bind(&u.org).bind(id).execute(&mut **tx).await?;
                    return Ok(());
                }
                Shift::Finish {
                    ref note,
                    ref recipient,
                    ..
                } if owner && !ended => {
                    if !label(note, 512) {
                        return Err(INVALID);
                    }
                    if !eligible(tx, &u.org, &u.user, &devices).await? {
                        return Err(EXPIRED);
                    }
                    if let Some(target) = recipient {
                        if target == &u.user || !eligible(tx, &u.org, target, &devices).await? {
                            return Err(INELIGIBLE);
                        }
                    }
                    let data = summary(
                        tx,
                        &u.org,
                        &devices,
                        r.try_get("started")?,
                        r.try_get("due")?,
                    )
                    .await?;
                    sqlx::query("UPDATE ops.patrol_shifts SET ended=($5::jsonb->>'as_of')::timestamptz,note=$3,recipient=$4,summary=$5,version=version+1 WHERE org_id=$1 AND id=$2")
                        .bind(&u.org).bind(id).bind(note).bind(recipient).bind(data).execute(&mut **tx).await?;
                    return Ok(());
                }
                Shift::Release { .. }
                    if owner && !ended && !eligible(tx, &u.org, &u.user, &devices).await? =>
                {
                    sqlx::query("UPDATE ops.patrol_shifts SET ended=statement_timestamp(),note='范围或权限发生变化，已中止',summary='{}',version=version+1 WHERE org_id=$1 AND id=$2")
                    .bind(&u.org).bind(id).execute(&mut **tx).await?;
                    return Ok(());
                }
                _ => return Err(STALE),
            }
        }
    };
    if !(1..=1440).contains(&minutes) {
        return Err(INVALID);
    }
    if !eligible(tx, &u.org, &u.user, &devices).await? {
        return Err(DENIED);
    }
    if sqlx::query("INSERT INTO ops.patrol_shifts(org_id,id,owner,devices,started,due,previous)
       VALUES($1,$2,$3,$4,statement_timestamp(),statement_timestamp()+make_interval(mins=>$5),$6) ON CONFLICT DO NOTHING")
       .bind(&u.org).bind(key).bind(&u.user).bind(&devices).bind(minutes as i32).bind(previous)
       .execute(&mut **tx).await?.rows_affected()==0 {return Err(BUSY)}
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(in crate::http) struct Filter {
    device: Option<String>,
    purpose: Option<String>,
    shift: Option<String>,
    issue: Option<String>,
    run: Option<String>,
}
pub(in crate::http) async fn board(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<Filter>,
) -> Api<Json<Value>> {
    let mut tx = a.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    if let Some(dev) = q.device {
        let purpose = q.purpose.as_deref().unwrap_or("patrol");
        if !matches!(purpose, "incident" | "patrol") {
            return Err(INVALID);
        }
        // Only offer recipients allowed to accept the entire current shift.
        let scope: Vec<String> = if let Some(id) = q.shift {
            sqlx::query_scalar("SELECT devices FROM ops.patrol_shifts WHERE org_id=$1 AND owner=$2 AND id=$3 AND ended IS NULL AND $4=ANY(devices)")
            .bind(&u.org).bind(&u.user).bind(id).bind(&dev).fetch_one(&mut *tx).await?
        } else {
            vec![dev.clone()]
        };
        if scope.len() > 1 && !eligible(&mut tx, &u.org, &u.user, &scope).await? {
            return Err(EXPIRED);
        }
        let users:Vec<String>=sqlx::query_scalar("SELECT b.user_id::text FROM ops.devices d JOIN ops.current_bindings b USING(org_id)
           WHERE d.org_id=$1 AND d.device_id=ANY($2) AND d.state='enabled' AND b.user_id<>$3
             AND (ops.allowed(d.org_id,$3,'operator',d.group_id,d.device_id)
                  OR ops.allowed(d.org_id,$3,'monitoring_admin',d.group_id,d.device_id)
                  OR ($4 AND (ops.allowed(d.org_id,$3,'patrol_operator',d.group_id,d.device_id)
                    OR ops.allowed(d.org_id,$3,'patrol_manager',d.group_id,d.device_id))))
             AND (ops.allowed(d.org_id,b.user_id,'operator',d.group_id,d.device_id)
                  OR ($4 AND ops.allowed(d.org_id,b.user_id,'patrol_operator',d.group_id,d.device_id)))
           GROUP BY b.user_id HAVING count(DISTINCT d.device_id)=cardinality($2) ORDER BY 1")
          .bind(&u.org).bind(scope).bind(&u.user).bind(purpose=="patrol").fetch_all(&mut *tx).await?;
        return Ok(Json(json!({"users":users})));
    }
    if let Some(run) = q.run {
        visible_run(&mut tx, &u, &run).await?;
        let links:Vec<String>=sqlx::query_scalar("SELECT f.id::text FROM ops.patrol_issues f
          WHERE f.org_id=$1 AND ($2 IN (f.first_run,f.last_run,f.verified_run)
          OR EXISTS(SELECT FROM ops.patrol_links l WHERE l.org_id=f.org_id AND l.issue_id=f.id AND l.run_id=$2))
          AND ops.visible_device(f.org_id,$3,f.device_id)").bind(&u.org).bind(run).bind(&u.user).fetch_all(&mut *tx).await?;
        return Ok(Json(json!({"links":links})));
    }
    if let Some(issue) = q.issue {
        let row = sqlx::query(
            "SELECT f.device_id::text,f.kind,f.deployment,r.template
          FROM ops.patrol_issues f JOIN ops.patrol_runs r ON f.org_id=r.org_id AND r.id=f.last_run
          WHERE f.org_id=$1 AND f.id=$2 AND ops.visible_device(f.org_id,$3,f.device_id)",
        )
        .bind(&u.org)
        .bind(issue)
        .bind(&u.user)
        .fetch_one(&mut *tx)
        .await?;
        let live = inspect::snapshot(
            &mut tx,
            &u.org,
            row.try_get("device_id")?,
            row.try_get("deployment")?,
            &row.try_get("template")?,
        )
        .await?;
        return Ok(Json(
            json!({"current":live["checks"][row.try_get::<String,_>("kind")?]}),
        ));
    }
    let shifts:Vec<Value>=sqlx::query_scalar("SELECT CASE WHEN scope.ok THEN to_jsonb(s)-'org_id'
       ELSE jsonb_build_object('id',s.id,'owner',s.owner,'version',s.version,'restricted',true,'ended',s.ended,'pending',s.recipient IS NOT NULL AND s.accepted IS NULL) END
       FROM ops.patrol_shifts s CROSS JOIN LATERAL (SELECT NOT EXISTS(
          SELECT FROM unnest(s.devices) d WHERE NOT ops.visible_device(s.org_id,$2,d)) ok) scope
       WHERE s.org_id=$1 AND (s.owner=$2 OR (s.recipient=$2 AND scope.ok))
       ORDER BY s.ended IS NULL DESC,(s.recipient IS NOT NULL AND s.accepted IS NULL) DESC,s.started DESC LIMIT 30")
       .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let mut active = Value::Null;
    if let Some(s) = shifts.iter().find(|s| s["ended"].is_null()) {
        if s["restricted"] == true {
            active = json!({"restricted":true})
        } else {
            let ds: Vec<String> =
                serde_json::from_value(s["devices"].clone()).map_err(|_| INVALID)?;
            if eligible(&mut tx, &u.org, &u.user, &ds).await? {
                active = summary(
                    &mut tx,
                    &u.org,
                    &ds,
                    serde_json::from_value(s["started"].clone()).map_err(|_| INVALID)?,
                    serde_json::from_value(s["due"].clone()).map_err(|_| INVALID)?,
                )
                .await?;
            } else {
                active = json!({"restricted":true})
            }
        }
    }
    let today:Vec<String>=sqlx::query_scalar("SELECT DISTINCT d.device_id::text FROM ops.devices d
        JOIN ops.deployments p ON d.device_id=p.device_id AND d.org_id=p.org_id AND p.ended_at IS NULL
        JOIN ops.patrol_items i ON d.org_id=i.org_id AND d.device_id=i.device_id AND i.deployment=p.deployment_id
        WHERE d.org_id=$1 AND d.state='enabled' AND ops.visible_device(d.org_id,$2,d.device_id)
        AND i.checked>=date_trunc('day',now(),'Asia/Shanghai') AND i.status IN ('normal','warning','abnormal')
        AND NOT EXISTS(SELECT FROM jsonb_each(i.result->'checks') v WHERE v.value->>'state'='unknown')")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let totals: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('total',count(*),'finished',count(*) filter(where ready))
        FROM (SELECT bool_and(i.status NOT IN ('queued','failed')) ready FROM ops.patrol_runs r
        JOIN ops.patrol_items i ON i.org_id=r.org_id AND r.id=i.run_id
        WHERE r.org_id=$1 AND r.created>=date_trunc('day',now(),'Asia/Shanghai')
        GROUP BY r.id HAVING bool_and(ops.visible_device(i.org_id,$2,i.device_id))) runs",
    )
    .bind(&u.org)
    .bind(&u.user)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"shifts":shifts,"active":active,"today":today,"totals":totals,"now":Utc::now()}),
    ))
}
