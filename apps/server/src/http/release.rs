use super::manage::{begin, check, device, require, response, same, version, Reason, Tx};
use super::register::{audit, label, reserve};
use super::*;
use axum::extract::{Path, Query};
use serde::Serialize;

const ROLE: &str = "release_manager";
const CONFIG:&str="SELECT definition || jsonb_build_object('version',version) FROM ops.config_revisions WHERE org_id=$1";
const PACKAGES: &str =
    "SELECT jsonb_build_object('target',target,'package_version',package_version,'sha256',sha256,
 'registered_at',ops.utc_stamp(registered_at)) FROM ops.packages p WHERE org_id=$1 AND NOT EXISTS (SELECT FROM ops.package_assets x WHERE (x.org_id,x.target,x.package_version)=(p.org_id,p.target,p.package_version) AND x.archived AND NOT EXISTS (SELECT FROM ops.rollback_assets b WHERE (b.org_id,b.target,b.package_version)=(p.org_id,p.target,p.package_version)))";
const RELEASES:&str="SELECT jsonb_strip_nulls(jsonb_build_object('rollout_id',r.rollout_id,'version',r.version,'state',r.state,
 'approval_id',r.approval_id,'rollback_of',r.rollback_of,'created_at',ops.utc_stamp(r.created_at),'max_parallel',r.max_parallel,
 'package_version',r.package_version,'config_id',r.config_id,'config_version',r.config_version,
 'automatic',EXISTS(SELECT 1 FROM ops.auto_updates z WHERE z.org_id=r.org_id AND z.rollout_id=r.rollout_id),
 'targets',(SELECT jsonb_agg(jsonb_build_object('device_id',t.device_id,'state',t.state,'operation_id',t.operation_id,
    'deployment_id',t.deployment_id,'evidence',t.evidence,'observed_since',ops.utc_stamp(t.observed_since),
    'deadline',ops.utc_stamp(t.deadline),'update',(SELECT jsonb_build_object('phase',z.phase,'reason',z.reason,'at',ops.utc_stamp(z.touched_at),'recovery',z.recovery) FROM ops.auto_updates z WHERE (z.org_id,z.rollout_id,z.device_id)=(t.org_id,t.rollout_id,t.device_id))) ORDER BY ordinal)
 FROM ops.rollout_targets t WHERE t.org_id=r.org_id AND t.rollout_id=r.rollout_id))) FROM ops.rollouts r WHERE org_id=$1";
async fn page(
    a: App,
    u: User,
    q: read::Filters,
    scope: &str,
    sql: &str,
    order: &str,
) -> Api<Json<Value>> {
    let mut tx = a.db.begin().await?;
    if scope == "rollouts"
        || !sqlx::query_scalar::<_, bool>("SELECT ops.allowed($1,$2,'approver',NULL,NULL)")
            .bind(&u.org)
            .bind(&u.user)
            .fetch_one(&mut *tx)
            .await?
    {
        require(&mut tx, &u, ROLE, None, None).await?;
    }
    let p = q.page(&u, scope)?;
    let rows = sqlx::query_scalar(&format!("{sql} ORDER BY {order} LIMIT $2 OFFSET $3"))
        .bind(&u.org)
        .bind(p.limit + 1)
        .bind(p.offset)
        .fetch_all(&mut *tx)
        .await?;
    Ok(p.result(rows))
}
pub(super) async fn packages(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    page(
        a,
        u,
        q,
        "packages",
        PACKAGES,
        "registered_at DESC,target,package_version",
    )
    .await
}
pub(super) async fn configs(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    page(a, u, q, "configs", CONFIG, "version DESC").await
}
pub(super) async fn list(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    page(a, u, q, "rollouts", RELEASES, "created_at DESC,rollout_id").await
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    config_id: String,
    target: String,
    probe_interval_secs: i32,
}
pub(super) async fn configure(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<Config>,
) -> Api<Response> {
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, ROLE, None, None).await?;
    check(
        valid_id(&b.config_id)
            && matches!(
                b.target.as_str(),
                "linux_x86_64" | "linux_arm64" | "windows_x86_64"
            )
            && (5..=30).contains(&b.probe_interval_secs),
    )?;
    let n: i64 = sqlx::query_scalar("SELECT nextval('ops.config_version_seq')")
        .fetch_one(&mut *tx)
        .await?;
    let old = reserve(&mut tx, &u, &h, "/config-revisions", &b, &n.to_string()).await?;
    let fresh = old.is_none();
    let v: i64 = if let Some(old) = old {
        old.parse().map_err(|_| Problem(409, "invalid_state"))?
    } else {
        sqlx::query("INSERT INTO ops.config_revisions(org_id,config_id,target,version,definition) VALUES($1,$2,$3,$4,$5)")
            .bind(&u.org).bind(&b.config_id).bind(&b.target).bind(n).bind(json!(b)).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            None,
            "create_config",
            json!({"config_id":b.config_id,"version":n}),
        )
        .await?;
        n
    };
    let row = sqlx::query_scalar(&format!("{CONFIG} AND version=$2"))
        .bind(&u.org)
        .bind(v)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(response(fresh, row))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    config_id: String,
    version: i64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    #[serde(skip_serializing_if = "Option::is_none")]
    automatic: Option<bool>,
    device_ids: Vec<String>,
    max_parallel: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    package_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<Revision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rollback_of: Option<String>,
}
pub(super) async fn validate(
    tx: &mut Tx,
    u: &User,
    params: Value,
    targets: &[approvals::Target],
) -> Api<Value> {
    require(tx, u, ROLE, None, None).await?;
    let b: Plan = serde_json::from_value(params).map_err(|_| Problem(422, "invalid_scope"))?;
    check(
        (1..=500).contains(&targets.len())
            && targets.len() == b.device_ids.len()
            && (1..=100).contains(&b.max_parallel)
            && (b.config.is_some() || b.package_version.is_some()),
    )?;
    let mut seen = std::collections::HashSet::new();
    let mut platform = None;
    for (dev, t) in b.device_ids.iter().zip(targets) {
        check(dev == &t.device_id && seen.insert(dev) && t.deployment_id.is_some())?;
        let (v, state, _) = device(tx, u, dev, ROLE).await?;
        same(v, t.device_version)?;
        check(state == "enabled")?;
        let target:String=sqlx::query_scalar("SELECT target::text FROM ops.deployments WHERE org_id=$1 AND device_id=$2 AND deployment_id=$3 AND ended_at IS NULL")
           .bind(&u.org).bind(dev).bind(&t.deployment_id).fetch_one(&mut **tx).await?;
        check(platform.as_ref().is_none_or(|p| p == &target))?;
        if b.automatic == Some(true) {
            let release = b
                .package_version
                .as_deref()
                .ok_or(Problem(422, "package_required"))?;
            let previous:Option<String>=sqlx::query_scalar("SELECT l.snapshot->>'agent_version'
             FROM ops.update_clients c JOIN ops.device_latest l USING(org_id,device_id)
             JOIN ops.packages p ON p.org_id=c.org_id AND p.target=$4 AND p.package_version=l.snapshot->>'agent_version' AND p.sha256=c.digest
             WHERE c.org_id=$1 AND c.device_id=$2 AND c.deployment_id=$3 AND l.snapshot->>'deployment_id'=c.deployment_id
             AND c.free_bytes>=134217728 AND c.seen_at>now()-interval '5 minutes' AND NOT l.closed AND l.heartbeat_at>now()-interval '60 seconds'
             AND NOT EXISTS(SELECT FROM ops.auto_updates z WHERE z.org_id=c.org_id AND z.device_id=c.device_id AND z.phase NOT IN ('committed','restored','failed','cancelled'))")
             .bind(&u.org).bind(dev).bind(&t.deployment_id).bind(&target).fetch_optional(&mut **tx).await?;
            let previous = previous.ok_or(Problem(409, "updater_not_ready"))?;
            if b.rollback_of.is_none() {
                check(
                    crate::release::version(release)
                        .map_err(|_| Problem(422, "invalid_version"))?
                        > crate::release::version(&previous)
                            .map_err(|_| Problem(422, "invalid_version"))?,
                )?;
            }
            for (v, recovery) in [
                (previous.as_str(), true),
                (release, b.rollback_of.is_some()),
            ] {
                let present:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND (NOT archived OR $4) UNION ALL SELECT FROM ops.rollback_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND $4)")
                  .bind(&u.org).bind(&target).bind(v).bind(recovery).fetch_one(&mut **tx).await?;
                if !present {
                    return Err(Problem(409, "signed_package_required"));
                }
            }
        }
        platform = Some(target);
    }
    if let Some(source) = &b.rollback_of {
        check(
            valid_id(source)
                && b.max_parallel == 1
                && targets.len() == 1
                && b.package_version.is_some(),
        )?;
        let t = &targets[0];
        let matched:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.rollout_targets t JOIN ops.rollouts r USING(org_id,rollout_id)
            WHERE t.org_id=$1 AND t.rollout_id=$2 AND t.device_id=$3 AND t.deployment_id=$4
            AND r.rollback_of IS NULL AND r.state IN ('paused','completed','failed') AND t.state IN ('verified','verifying','unconfirmed')
            AND t.evidence->>'previous_agent'=$5 AND (t.evidence->>'previous_config')::bigint=$6)")
            .bind(&u.org).bind(source).bind(&t.device_id).bind(&t.deployment_id)
            .bind(&b.package_version).bind(b.config.as_ref().map_or(1,|c|c.version)).fetch_one(&mut **tx).await?;
        if !matched {
            return Err(Problem(409, "recovery_mismatch"));
        }
    }
    if let Some(c) = &b.config {
        sqlx::query("SELECT 1 FROM ops.config_revisions WHERE org_id=$1 AND target=$2 AND config_id=$3 AND version=$4")
            .bind(&u.org).bind(&platform).bind(&c.config_id).bind(c.version).fetch_one(&mut **tx).await?;
    }
    if let Some(v) = &b.package_version {
        check(crate::release::supports_profile(v))?;
        sqlx::query(
            "SELECT 1 FROM ops.packages p WHERE org_id=$1 AND target=$2 AND package_version=$3 AND ($4 OR (NOT EXISTS(SELECT FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND archived)
             AND (NOT EXISTS(SELECT FROM ops.rollback_assets WHERE org_id=$1 AND target=$2 AND package_version=$3) OR EXISTS(SELECT FROM ops.package_assets WHERE org_id=$1 AND target=$2 AND package_version=$3 AND NOT archived))))",
        )
        .bind(&u.org)
        .bind(&platform)
        .bind(v).bind(b.rollback_of.is_some())
        .fetch_one(&mut **tx)
        .await?;
    }
    Ok(json!(b))
}
async fn view(tx: &mut Tx, u: &User, key: &str, accepted: bool) -> Api<Response> {
    let row: Value = sqlx::query_scalar(&format!("{RELEASES} AND r.rollout_id=$2"))
        .bind(&u.org)
        .bind(key)
        .fetch_one(&mut **tx)
        .await?;
    let headers = [
        ("etag", format!("\"{}\"", row["version"])),
        ("location", format!("/api/v1/rollouts/{key}")),
    ];
    Ok((
        if accepted {
            StatusCode::ACCEPTED
        } else {
            StatusCode::OK
        },
        headers,
        Json(row),
    )
        .into_response())
}
pub(super) async fn detail(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
) -> Api<Response> {
    let mut tx = a.db.begin().await?;
    require(&mut tx, &u, ROLE, None, None).await?;
    view(&mut tx, &u, &key, false).await
}
pub(super) async fn create(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Api<Response> {
    let (approval, b) = approvals::approved::<Plan>(body)?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, ROLE, None, None).await?;
    let key = id();
    if let Some(old) = reserve(&mut tx, &u, &h, "/rollouts", (&approval, &b), &key).await? {
        return view(&mut tx, &u, &old, false).await;
    }
    check(b.automatic != Some(true))?;
    enqueue(&mut tx, &u, &approval, &key, b).await?;
    let out = view(&mut tx, &u, &key, true).await?;
    tx.commit().await?;
    Ok(out)
}
pub(super) async fn on_approval(
    tx: &mut Tx,
    reviewer: &User,
    current: &Value,
    approval: &str,
) -> Api<()> {
    if current["action"] == "rollout" && current["parameters"]["automatic"] == true {
        let mut u = reviewer.clone();
        u.user = current["applicant"]
            .as_str()
            .ok_or(Problem(422, "invalid_scope"))?
            .to_owned();
        let b = serde_json::from_value(current["parameters"].clone())
            .map_err(|_| Problem(422, "invalid_scope"))?;
        enqueue(tx, &u, approval, &id(), b).await?;
    }
    Ok(())
}
async fn enqueue(tx: &mut Tx, u: &User, approval: &str, key: &str, b: Plan) -> Api<()> {
    let approved = approvals::get(tx, u, approval).await?;
    approvals::consume(tx, u, approval, "rollout", None, json!(b), key).await?;
    let targets: Vec<approvals::Target> = serde_json::from_value(approved["targets"].clone())
        .map_err(|_| Problem(422, "invalid_scope"))?;
    validate(tx, u, json!(b), &targets).await?;
    sqlx::query("INSERT INTO ops.rollouts(org_id,rollout_id,approval_id,config_id,config_version,package_version,state,max_parallel,rollback_of)
      VALUES($1,$2,$3,$4,$5,$6,'running',$7,$8)").bind(&u.org).bind(key).bind(approval)
      .bind(b.config.as_ref().map(|c|&c.config_id)).bind(b.config.as_ref().map(|c|c.version)).bind(&b.package_version).bind(b.max_parallel).bind(&b.rollback_of).execute(&mut **tx).await?;
    for (n, t) in targets.iter().enumerate() {
        sqlx::query("INSERT INTO ops.rollout_targets(org_id,rollout_id,device_id,ordinal,source_version,source_deployment,state)
          VALUES($1,$2,$3,$4,$5,$6,$7)").bind(&u.org).bind(key).bind(&t.device_id).bind(n as i32)
          .bind(t.device_version).bind(&t.deployment_id).bind(if n==0{"ready"}else{"waiting"}).execute(&mut **tx).await?;
        if b.automatic == Some(true) {
            sqlx::query("INSERT INTO ops.auto_updates(org_id,rollout_id,device_id,source_hash,recovery)
               SELECT org_id,$2,device_id,digest,$4 FROM ops.update_clients WHERE org_id=$1 AND device_id=$3")
              .bind(&u.org).bind(key).bind(&t.device_id).bind(id()).execute(&mut **tx).await?;
        }
    }
    audit(
        tx,
        u,
        None,
        if b.rollback_of.is_some() {
            "create_rollback"
        } else {
            "create_rollout"
        },
        json!({"rollout_id":key,"approval_id":approval,"rollback_of":b.rollback_of}),
    )
    .await?;
    Ok(())
}
pub(super) async fn control(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path((key, action)): Path<(String, String)>,
    h: HeaderMap,
    Json(b): Json<Reason>,
) -> Api<Response> {
    let expected = version(&h, true)?;
    check(
        label(&b.reason, 512)
            && matches!(action.as_str(), "pause" | "resume" | "advance" | "cancel"),
    )?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, ROLE, None, None).await?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/rollouts/{key}/{action}"),
        (&b, expected),
        &key,
    )
    .await?
    .is_none()
    {
        let (v,state,cap,valid):(i64,String,i32,bool)=sqlx::query_as("SELECT r.version::bigint,r.state,r.max_parallel,
           a.authorized_until>now() AND ops.allowed(a.org_id,a.applicant,'release_manager',NULL,NULL) AND ops.allowed(a.org_id,a.reviewer,'approver',NULL,NULL)
           FROM ops.rollouts r JOIN ops.approvals a USING(org_id,approval_id) WHERE r.org_id=$1 AND r.rollout_id=$2 FOR UPDATE OF r")
            .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
        same(v, expected)?;
        let busy:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state IN ('verifying','unconfirmed'))")
            .bind(&u.org).bind(&key).fetch_one(&mut *tx).await?;
        let automatic: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM ops.auto_updates WHERE org_id=$1 AND rollout_id=$2)",
        )
        .bind(&u.org)
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
        if automatic && action == "advance" {
            return Err(Problem(409, "automatic_wave"));
        }
        if automatic && action=="resume" && sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM ops.auto_updates WHERE org_id=$1 AND rollout_id=$2 AND phase IN ('restored','failed','blocked'))").bind(&u.org).bind(&key).fetch_one(&mut *tx).await? {return Err(Problem(409,"new_approval_required"));}
        let next = match (action.as_str(), state.as_str()) {
            ("pause", "running") => "paused",
            ("resume", "paused") if valid && !busy => "running",
            ("cancel", "paused" | "running") if !busy => {
                sqlx::query("UPDATE ops.rollout_targets SET state='cancelled' WHERE org_id=$1 AND rollout_id=$2 AND state IN ('ready','waiting')")
                .bind(&u.org).bind(&key).execute(&mut *tx).await?;
                sqlx::query("UPDATE ops.auto_updates SET phase='cancelled',touched_at=now() WHERE org_id=$1 AND rollout_id=$2 AND phase IN ('queued','downloading')").bind(&u.org).bind(&key).execute(&mut *tx).await?;
                "failed"
            }
            ("advance", "running") if valid && !busy => {
                let n=sqlx::query("UPDATE ops.rollout_targets SET state='ready' WHERE org_id=$1 AND rollout_id=$2 AND ordinal IN
                  (SELECT ordinal FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state='waiting' ORDER BY ordinal LIMIT $3)
                  AND NOT EXISTS(SELECT 1 FROM ops.rollout_targets WHERE org_id=$1 AND rollout_id=$2 AND state='ready')")
                  .bind(&u.org).bind(&key).bind(cap).execute(&mut *tx).await?;
                if n.rows_affected() == 0 {
                    return Err(Problem(409, "wave_pending"));
                }
                "running"
            }
            _ => return Err(Problem(409, "invalid_state")),
        };
        sqlx::query(
            "UPDATE ops.rollouts SET version=version+1,state=$3 WHERE org_id=$1 AND rollout_id=$2",
        )
        .bind(&u.org)
        .bind(&key)
        .bind(next)
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            &u,
            None,
            &format!("rollout_{action}"),
            json!({"rollout_id":key,"reason":b.reason}),
        )
        .await?;
    }
    let out = view(&mut tx, &u, &key, false).await?;
    tx.commit().await?;
    Ok(out)
}
