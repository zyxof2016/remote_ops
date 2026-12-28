use super::{
    manage::{begin, check, device, require, same},
    register::{audit, reserve},
    *,
};
use axum::extract::Path;
use serde::Serialize;
use std::collections::BTreeMap;

pub(super) async fn settings(
    State(a): State<App>,
    Extension(u): Extension<User>,
) -> Api<Json<Value>> {
    let mut tx = a.db.begin().await?;
    let routes:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('group_id',g.group_id,'recipient',r.recipient,'enabled',r.enabled,'version',coalesce(r.version,0),
    'on_call',ops.on_call(g.org_id,g.group_id,0),'webhook',exists(select from ops.notification_routes n where n.org_id=g.org_id and n.group_id=g.group_id and n.active),
    'choices',array(select distinct b.user_id from ops.current_bindings b where b.org_id=g.org_id and b.role='operator' and (b.scope='org' or (b.scope='group' and b.group_id=g.group_id)) order by b.user_id))
    from ops.device_groups g left join ops.inbox_routes r using(org_id,group_id)
    where g.org_id=$1 and ops.allowed(g.org_id,$2,'monitoring_admin',g.group_id,null) order by g.group_id")
 .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let inbox:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('alert_id',n.alert_id,'version',n.version,'kind',n.kind,'device_id',e.device_id,'rule',e.rule_id,'at',n.at,'read',n.read_at)
    from ops.inbox_events n join ops.alert_instances e using(org_id,alert_id) join ops.devices d using(org_id,device_id)
    where n.org_id=$1 and n.recipient=$2 and ops.allowed(n.org_id,$2,'operator',d.group_id,d.device_id)
    order by (n.read_at is null) desc,n.at desc limit 200")
 .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let probes:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('device_id',p.device_id,'version',p.version,'checks',p.checks,'updated',p.updated_at)
    from ops.probe_plans p join ops.devices d using(org_id,device_id) where p.org_id=$1 and ops.allowed(d.org_id,$2,'monitoring_admin',d.group_id,d.device_id)")
 .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let artifacts:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('target',p.target,'version',p.package_version,'recovery_only',b.target is not null and (x.target is null or x.archived))
 from ops.packages p left join ops.package_assets x using(org_id,target,package_version) left join ops.rollback_assets b using(org_id,target,package_version)
 where p.org_id=$1 and (ops.allowed(p.org_id,$2,'release_manager',null,null) or ops.allowed(p.org_id,$2,'approver',null,null))
 and ((x.target is not null and not x.archived) or b.target is not null)")
 .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let checks:Vec<Value>=sqlx::query_scalar("select jsonb_build_object('rollout',r.rollout_id,'device',t.device_id,'authorized_until',a.authorized_until,
        'handed_off',h.created_at,'same_source',d.version=t.source_version and t.source_deployment=p.deployment_id,
        'source',t.source_deployment,'credential',exists(select from ops.device_credentials c where c.org_id=d.org_id and c.device_id=d.device_id and c.state='active' and c.expires_at>now()),
        'permitted',a.state='approved' and a.authorized_until>now() and ops.allowed(a.org_id,a.applicant,'release_manager',null,null) and ops.allowed(a.org_id,a.reviewer,'approver',null,null))
        from ops.rollouts r join ops.rollout_targets t using(org_id,rollout_id) join ops.devices d using(org_id,device_id)
        join ops.approvals a using(org_id,approval_id) left join ops.deployment_handoffs h using(org_id,rollout_id,device_id)
        left join ops.deployments p on p.org_id=d.org_id and p.device_id=d.device_id and p.ended_at is null
        where r.org_id=$1 and ops.allowed(r.org_id,$2,'release_manager',null,null) and r.state in ('running','paused')")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let updaters:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('device_id',c.device_id,'updater',c.updater,
        'digest',c.digest,'deployment',c.deployment_id,'seen_at',c.seen_at,'free_mib',c.free_bytes/1048576,
        'current',c.seen_at>now()-interval '5 minutes','matches',coalesce(p.sha256=c.digest AND l.snapshot->>'deployment_id'=c.deployment_id,false))
        FROM ops.update_clients c JOIN ops.devices d USING(org_id,device_id) JOIN ops.device_latest l USING(org_id,device_id)
        LEFT JOIN ops.packages p ON p.org_id=d.org_id AND p.target=d.target AND p.package_version=l.snapshot->>'agent_version'
        WHERE c.org_id=$1 AND ops.allowed(d.org_id,$2,'read',d.group_id,d.device_id)
        AND (ops.allowed(c.org_id,$2,'release_manager',NULL,NULL) OR ops.allowed(c.org_id,$2,'approver',NULL,NULL))")
        .bind(&u.org).bind(&u.user).fetch_all(&mut *tx).await?;
    let observation = crate::release::observation_secs()
        .map_err(|_| Problem(503, "invalid_state"))?
        .to_string();
    tx.commit().await?;
    Ok(Json(
        json!({"updaters":updaters,"routes":routes,"inbox":inbox,"probes":probes,"artifacts":artifacts,"checks":checks,"observation_secs":observation}),
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Route {
    recipient: String,
    enabled: bool,
    version: i64,
}
pub(super) async fn route(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Path(group): Path<String>,
    Json(b): Json<Route>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "monitoring_admin", Some(&group), None).await?;
    check(valid_id(&group) && valid_id(&b.recipient))?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/workflow/routes/{group}"),
        &b,
        &group,
    )
    .await?
    .is_none()
    {
        if b.enabled {
            check(
                sqlx::query_scalar("select ops.allowed($1,$2,'operator',$3,null)")
                    .bind(&u.org)
                    .bind(&b.recipient)
                    .bind(&group)
                    .fetch_one(&mut *tx)
                    .await?,
            )?;
        }
        let old: Option<i64> = sqlx::query_scalar(
            "select version::bigint from ops.inbox_routes where org_id=$1 and group_id=$2",
        )
        .bind(&u.org)
        .bind(&group)
        .fetch_optional(&mut *tx)
        .await?;
        same(old.unwrap_or_default(), b.version)?;
        sqlx::query("insert into ops.inbox_routes(org_id,group_id,recipient,enabled) values($1,$2,$3,$4) on conflict(org_id,group_id) do update set recipient=excluded.recipient,enabled=excluded.enabled,version=ops.inbox_routes.version+1")
     .bind(&u.org).bind(&group).bind(&b.recipient).bind(b.enabled).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            None,
            "inbox_route",
            json!({"group":group,"setting":b}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"enabled":b.enabled})))
}
pub(super) async fn read(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((id, v)): Path<(String, i64)>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    let n=sqlx::query("update ops.inbox_events n set read_at=coalesce(read_at,now()) from ops.alert_instances e join ops.devices d using(org_id,device_id)
 where n.org_id=$1 and n.alert_id=$2 and n.version=$3 and n.recipient=$4 and n.org_id=e.org_id and n.alert_id=e.alert_id and ops.allowed(d.org_id,$4,'operator',d.group_id,d.device_id)")
 .bind(&u.org).bind(&id).bind(v).bind(&u.user).execute(&mut *tx).await?;
    if n.rows_affected() == 0 {
        return Err(Problem(404, "not_found"));
    }
    tx.commit().await?;
    Ok(Json(json!({"read":true})))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checks {
    checks: BTreeMap<String, String>,
    version: i64,
}
pub(super) async fn probes(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Path(dev): Path<String>,
    Json(b): Json<Checks>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    device(&mut tx, &u, &dev, "monitoring_admin").await?;
    check(b.checks.len() <= 32)?;
    for (k, s) in &b.checks {
        let url = reqwest::Url::parse(s).map_err(|_| Problem(422, "invalid_probe"))?;
        if !(valid_id(k)
            && s.len() <= 256
            && s.starts_with("http://127.0.0.1:")
            && s.strip_prefix("http://127.0.0.1:")
                .and_then(|raw| raw.split('/').next())
                .is_some_and(|n| n.parse::<u16>().is_ok_and(|v| v != 0))
            && url.host_str() == Some("127.0.0.1")
            && url.username().is_empty()
            && url.password().is_none()
            && url.port_or_known_default() != Some(0)
            && url.query().is_none()
            && url.fragment().is_none()
            && !s.contains(['\n', '\r', '\'', '"', '\\']))
        {
            return Err(Problem(422, "invalid_probe"));
        }
    }
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/workflow/probes/{dev}"),
        &b,
        &dev,
    )
    .await?
    .is_none()
    {
        let old: Option<i64> = sqlx::query_scalar(
            "select version::bigint from ops.probe_plans where org_id=$1 and device_id=$2",
        )
        .bind(&u.org)
        .bind(&dev)
        .fetch_optional(&mut *tx)
        .await?;
        same(old.unwrap_or_default(), b.version)?;
        sqlx::query("insert into ops.probe_plans(org_id,device_id,checks) values($1,$2,$3) on conflict(org_id,device_id) do update set checks=excluded.checks,version=ops.probe_plans.version+1,updated_at=now()")
     .bind(&u.org).bind(&dev).bind(json!(b.checks)).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            Some(&dev),
            "probe_plan",
            json!({"services":b.checks.keys().collect::<Vec<_>>()}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"checks":b.checks})))
}
