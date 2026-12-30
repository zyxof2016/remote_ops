use super::register::{audit, label, reserve};
use super::*;
use axum::extract::{Path, Query};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{Postgres, Transaction};

pub(super) type Tx = Transaction<'static, Postgres>;
pub(super) async fn begin(a: &App, u: &User) -> Api<Tx> {
    let mut tx = a.db.begin().await?;
    // Serialize short administrative writes against ACL changes, never telemetry or HTTP delivery.
    let v: i64 = sqlx::query_scalar(
        "SELECT policy_version::bigint FROM ops.organizations WHERE org_id=$1 FOR UPDATE",
    )
    .bind(&u.org)
    .fetch_one(&mut *tx)
    .await?;
    if v != u.policy {
        return Err(Problem(409, "policy_changed"));
    }
    if let Some(key) = &u.session {
        sqlx::query("SELECT 1 FROM ops.web_sessions WHERE digest=$1 AND idle_until>now() AND expires_at>now() FOR SHARE")
            .bind(key).fetch_optional(&mut *tx).await?.ok_or(Problem(401,"login_required"))?;
    }
    Ok(tx)
}
pub(super) async fn require(
    tx: &mut Tx,
    u: &User,
    role: &str,
    group: Option<&str>,
    dev: Option<&str>,
) -> Api<()> {
    let allowed: bool = sqlx::query_scalar("SELECT ops.allowed($1,$2,$3,$4,$5)")
        .bind(&u.org)
        .bind(&u.user)
        .bind(role)
        .bind(group)
        .bind(dev)
        .fetch_one(&mut **tx)
        .await?;
    if allowed {
        Ok(())
    } else {
        Err(Problem(403, "forbidden"))
    }
}
pub(super) async fn device(
    tx: &mut Tx,
    u: &User,
    dev: &str,
    role: &str,
) -> Api<(i64, String, String)> {
    let (v,state,g):(i64,String,String)=sqlx::query_as("SELECT version::bigint,state,group_id::text FROM ops.devices
        WHERE org_id=$1 AND device_id=$2 AND ops.allowed(org_id,$3,'read',group_id,device_id) FOR UPDATE")
        .bind(&u.org).bind(dev).bind(&u.user).fetch_one(&mut **tx).await?;
    require(tx, u, role, Some(&g), Some(dev)).await?;
    Ok((v, state, g))
}
pub(super) fn version(h: &HeaderMap, etag: bool) -> Api<i64> {
    let raw = header(
        h,
        if etag {
            "if-match"
        } else {
            "if-device-version"
        },
    )
    .map_err(|_| Problem(428, "precondition_required"))?;
    let v = if etag {
        raw.strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or(Problem(400, "invalid_version"))?
    } else {
        raw
    };
    v.parse()
        .ok()
        .filter(|n: &i64| *n > 0)
        .ok_or(Problem(400, "invalid_version"))
}
pub(super) fn check(b: bool) -> Api<()> {
    if b {
        Ok(())
    } else {
        Err(Problem(422, "invalid_scope"))
    }
}
pub(super) fn same(v: i64, expected: i64) -> Api<()> {
    if v == expected {
        Ok(())
    } else {
        Err(Problem(412, "version_conflict"))
    }
}
pub(super) fn response(fresh: bool, body: Value) -> Response {
    (
        if fresh {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(body),
    )
        .into_response()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    group_id: String,
    name: String,
}
pub(super) async fn create_group(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(b): Json<Group>,
) -> Api<Response> {
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "device_admin", None, None).await?;
    check(valid_id(&b.group_id) && label(&b.name, 128))?;
    let fresh = reserve(&mut tx, &u, &h, "/device-groups", &b, &b.group_id)
        .await?
        .is_none();
    if fresh {
        sqlx::query("INSERT INTO ops.device_groups VALUES($1,$2,$3)")
            .bind(&u.org)
            .bind(&b.group_id)
            .bind(&b.name)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            &u,
            None,
            "create_group",
            json!({"group_id":b.group_id}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(response(fresh, json!(b)))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Patch {
    name: Option<String>,
    owner_id: Option<String>,
    site: Option<String>,
    tags: Option<Vec<String>>,
}
pub(super) async fn edit(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    h: HeaderMap,
    Json(b): Json<Patch>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    let (v, _, _) = device(&mut tx, &u, &dev, "device_admin").await?;
    let expected = version(&h, false)?;
    check(
        (b.name.is_some() || b.owner_id.is_some() || b.site.is_some() || b.tags.is_some())
            && b.name.as_ref().is_none_or(|n| label(n, 128))
            && b.site.as_ref().is_none_or(|n| label(n, 64))
            && b.owner_id.as_deref().is_none_or(valid_id)
            && b.tags
                .as_ref()
                .is_none_or(|tags| tags.len() <= 32 && tags.iter().all(|t| label(t, 64))),
    )?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/devices/{dev}"),
        (&b, expected),
        &dev,
    )
    .await?
    .is_none()
    {
        same(v, expected)?;
        sqlx::query("UPDATE ops.devices SET version=version+1,name=coalesce($3,name),owner_id=coalesce($4,owner_id),
            site=coalesce($5,site),tags=coalesce($6,tags) WHERE org_id=$1 AND device_id=$2")
            .bind(&u.org).bind(&dev).bind(&b.name).bind(&b.owner_id).bind(&b.site).bind(&b.tags).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            Some(&dev),
            "edit_device",
            json!({"from_version":v,"patch":b}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(read::get_device(&a, &u, &dev).await?))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ack {
    note: String,
}
pub(super) async fn ack(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(alert): Path<String>,
    h: HeaderMap,
    Json(b): Json<Ack>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    let dev: String = sqlx::query_scalar(
        "SELECT device_id::text FROM ops.alert_instances WHERE org_id=$1 AND alert_id=$2",
    )
    .bind(&u.org)
    .bind(&alert)
    .fetch_one(&mut *tx)
    .await?;
    device(&mut tx, &u, &dev, "operator").await?;
    let expected = version(&h, true)?;
    check(label(&b.note, 512))?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/alerts/{alert}/ack"),
        (&b, expected),
        &alert,
    )
    .await?
    .is_none()
    {
        let (v,done):(i64,bool)=sqlx::query_as("SELECT version::bigint,ack_at IS NOT NULL OR recovered_at IS NOT NULL FROM ops.alert_instances
            WHERE org_id=$1 AND alert_id=$2 FOR UPDATE").bind(&u.org).bind(&alert).fetch_one(&mut *tx).await?;
        same(v, expected)?;
        if done {
            return Err(Problem(409, "invalid_state"));
        }
        sqlx::query("UPDATE ops.alert_instances SET version=version+1,ack_by=$3,ack_at=now() WHERE org_id=$1 AND alert_id=$2")
            .bind(&u.org).bind(&alert).bind(&u.user).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO ops.alert_events VALUES($1,$2,$3,'acknowledged',now(),$4)")
            .bind(&u.org)
            .bind(&alert)
            .bind(v + 1)
            .bind(json!({"note":b.note,"actor":u.user}))
            .execute(&mut *tx)
            .await?;
        incidents::open(&mut tx, &u, &dev, &alert, &b.note).await?;
        audit(
            &mut tx,
            &u,
            Some(&dev),
            "acknowledge",
            json!({"alert_id":alert,"note":b.note}),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(read::get_alert(&a, &u, &alert).await?))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reason {
    pub reason: String,
}
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Window {
    pub device_id: String,
    pub rule_ids: Vec<String>,
    pub starts_at: DateTime<Utc>,
    pub ends_at: DateTime<Utc>,
    pub reason: String,
}
impl Window {
    pub(super) async fn rules(&self, tx: &mut Tx, u: &User) -> Api<()> {
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM ops.alert_rules WHERE org_id=$1 AND rule_id=ANY($2) AND status='active'")
            .bind(&u.org).bind(&self.rule_ids).fetch_one(&mut **tx).await?;
        check(count as usize == self.rule_ids.len())
    }
    pub(super) fn validate(&self) -> Api<()> {
        check(
            valid_id(&self.device_id)
                && label(&self.reason, 512)
                && self.ends_at > Utc::now()
                && self.ends_at > self.starts_at
                && self.ends_at - self.starts_at <= chrono::Duration::days(7)
                && self.starts_at > Utc::now() - chrono::Duration::hours(1)
                && matches!(self.rule_ids.len(), 1 | 2)
                && self.rule_ids.first() != self.rule_ids.get(1)
                && self.rule_ids.iter().all(|r| {
                    matches!(r.as_str(), "cpu_high" | "service_down")
                        || (r.starts_with("custom_") && valid_id(r))
                }),
        )
    }
}
const WINDOWS:&str="SELECT jsonb_strip_nulls(jsonb_build_object('window_id',window_id,'device_id',device_id,
    'rule_ids',rule_ids,'reason',reason,'owner_id',owner_id,'starts_at',ops.utc_stamp(starts_at),'ends_at',ops.utc_stamp(ends_at),
    'cancelled_at',ops.utc_stamp(cancelled_at))) FROM ops.maintenance_windows WHERE org_id=$1 AND ops.visible_device(org_id,$2,device_id)";
pub(super) async fn windows(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "windows")?;
    let rows=sqlx::query_scalar(&format!("{WINDOWS} AND ($3::text IS NULL OR device_id=$3) ORDER BY starts_at DESC,window_id LIMIT $4 OFFSET $5"))
        .bind(&u.org).bind(&u.user).bind(q.device_id).bind(p.limit+1).bind(p.offset).fetch_all(&a.db).await?;
    Ok(p.result(rows))
}
pub(super) async fn window(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Api<Response> {
    let (approval, b) = approvals::approved::<Window>(body)?;
    let mut tx = begin(&a, &u).await?;
    let (v, state, _) = device(&mut tx, &u, &b.device_id, "monitoring_admin").await?;
    let mut key = id();
    let old = reserve(
        &mut tx,
        &u,
        &h,
        "/maintenance-windows",
        (&approval, &b),
        &key,
    )
    .await?;
    let fresh = old.is_none();
    if let Some(old) = old {
        key = old
    } else {
        b.validate()?;
        b.rules(&mut tx, &u).await?;
        check(state == "enabled")?;
        approvals::consume(
            &mut tx,
            &u,
            &approval,
            "maintenance_window",
            Some((&b.device_id, v)),
            json!(b),
            &key,
        )
        .await?;
        sqlx::query("INSERT INTO ops.maintenance_windows(org_id,window_id,device_id,starts_at,ends_at,reason,rule_ids,owner_id)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8)").bind(&u.org).bind(&key).bind(&b.device_id).bind(b.starts_at).bind(b.ends_at)
            .bind(&b.reason).bind(json!(b.rule_ids)).bind(&u.user).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            Some(&b.device_id),
            "maintenance_window",
            json!({"window_id":key,"approval_id":approval}),
        )
        .await?;
    }
    let result = sqlx::query_scalar(&format!("{WINDOWS} AND window_id=$3"))
        .bind(&u.org)
        .bind(&u.user)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(response(fresh, result))
}
pub(super) async fn cancel(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(b): Json<Reason>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    let dev: String = sqlx::query_scalar(
        "SELECT device_id::text FROM ops.maintenance_windows WHERE org_id=$1 AND window_id=$2",
    )
    .bind(&u.org)
    .bind(&key)
    .fetch_one(&mut *tx)
    .await?;
    device(&mut tx, &u, &dev, "monitoring_admin").await?;
    check(label(&b.reason, 512))?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/maintenance-windows/{key}/cancel"),
        &b,
        &key,
    )
    .await?
    .is_none()
    {
        let changed=sqlx::query("UPDATE ops.maintenance_windows SET cancelled_at=now() WHERE org_id=$1 AND window_id=$2 AND ends_at>now() AND cancelled_at IS NULL")
            .bind(&u.org).bind(&key).execute(&mut *tx).await?;
        if changed.rows_affected() != 1 {
            return Err(Problem(409, "invalid_state"));
        }
        sqlx::query("UPDATE ops.notification_deliveries n SET next_at=now() FROM ops.alert_instances a,ops.maintenance_windows w
          WHERE w.org_id=$1 AND w.window_id=$2 AND a.org_id=w.org_id AND a.device_id=w.device_id AND w.rule_ids ? a.rule_id::text
          AND n.org_id=a.org_id AND n.alert_id=a.alert_id AND n.status='queued' AND n.next_at=w.ends_at AND n.attempts=0")
          .bind(&u.org).bind(&key).execute(&mut *tx).await?;
        audit(
            &mut tx,
            &u,
            Some(&dev),
            "cancel_window",
            json!({"window_id":key,"reason":b.reason}),
        )
        .await?;
    }
    let v = sqlx::query_scalar(&format!("{WINDOWS} AND window_id=$3"))
        .bind(&u.org)
        .bind(&u.user)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(v))
}
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub user_id: String,
    pub role: String,
    pub scope: Scope,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
}
#[derive(Deserialize, Serialize, Clone)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Scope {
    Org {},
    Group { group_id: String },
    Device { device_id: String },
}
impl Binding {
    pub(super) fn validate(&self, u: &User) -> Api<()> {
        check(
            valid_id(&self.user_id)
                && self.user_id != u.user
                && self.valid_from < self.valid_until
                && self.valid_until > Utc::now()
                && self.valid_until <= Utc::now() + chrono::Duration::days(366)
                && matches!(
                    self.role.as_str(),
                    "device_admin"
                        | "viewer"
                        | "monitoring_admin"
                        | "patrol_operator"
                        | "patrol_manager"
                        | "operator"
                        | "release_manager"
                        | "auditor"
                        | "approver"
                        | "security_admin"
                )
                && match &self.scope {
                    Scope::Org {} => true,
                    Scope::Group { group_id } => valid_id(group_id),
                    Scope::Device { device_id } => valid_id(device_id),
                },
        )
    }
}
const BINDINGS:&str="SELECT jsonb_strip_nulls(jsonb_build_object('binding_id',binding_id,'user_id',user_id,'role',role,'version',version,
   'scope',jsonb_build_object('scope',scope,'group_id',group_id,'device_id',device_id),'valid_from',ops.utc_stamp(valid_from),
   'valid_until',ops.utc_stamp(valid_until),'revoked_at',ops.utc_stamp(revoked_at))) FROM ops.role_bindings WHERE org_id=$1";
pub(super) async fn bindings(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Query(q): Query<read::Filters>,
) -> Api<Json<Value>> {
    let p = q.page(&u, "bindings")?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "security_admin", None, None).await?;
    let rows = sqlx::query_scalar(&format!(
        "{BINDINGS} ORDER BY valid_from DESC,binding_id LIMIT $2 OFFSET $3"
    ))
    .bind(&u.org)
    .bind(p.limit + 1)
    .bind(p.offset)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(p.result(rows))
}
pub(super) async fn bind(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Api<Response> {
    let (approval, b) = approvals::approved::<Binding>(body)?;
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "security_admin", None, None).await?;
    let mut key = id();
    let old = reserve(&mut tx, &u, &h, "/role-bindings", (&approval, &b), &key).await?;
    let fresh = old.is_none();
    if let Some(old) = old {
        key = old
    } else {
        b.validate(&u)?;
        approvals::consume(&mut tx, &u, &approval, "bind_role", None, json!(b), &key).await?;
        let (scope, g, d) = match &b.scope {
            Scope::Org {} => ("org", None, None),
            Scope::Group { group_id } => ("group", Some(group_id), None),
            Scope::Device { device_id } => ("device", None, Some(device_id)),
        };
        let result=sqlx::query("INSERT INTO ops.role_bindings(org_id,binding_id,user_id,role,scope,group_id,device_id,granted_by,valid_from,valid_until)
            SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10 FROM ops.members WHERE org_id=$1 AND user_id=$3 AND active")
            .bind(&u.org).bind(&key).bind(&b.user_id).bind(&b.role).bind(scope).bind(g).bind(d).bind(&u.user)
            .bind(b.valid_from).bind(b.valid_until).execute(&mut *tx).await?;
        check(result.rows_affected() == 1)?;
        audit(
            &mut tx,
            &u,
            None,
            "bind_role",
            json!({"binding_id":key,"approval_id":approval,"binding":b}),
        )
        .await?;
    }
    let v = sqlx::query_scalar(&format!("{BINDINGS} AND binding_id=$2"))
        .bind(&u.org)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(response(fresh, v))
}
pub(super) async fn revoke(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    h: HeaderMap,
    Json(b): Json<Reason>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    require(&mut tx, &u, "security_admin", None, None).await?;
    check(label(&b.reason, 512))?;
    if reserve(
        &mut tx,
        &u,
        &h,
        &format!("/role-bindings/{key}/revoke"),
        &b,
        &key,
    )
    .await?
    .is_none()
    {
        super::accounts::protect(&mut tx, &u, None, Some(&key)).await?;
        let who: String = sqlx::query_scalar(
            "UPDATE ops.role_bindings SET revoked_at=now(),version=version+1
            WHERE org_id=$1 AND binding_id=$2 AND revoked_at IS NULL RETURNING user_id::text",
        )
        .bind(&u.org)
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM ops.web_sessions WHERE org_id=$1 AND user_id=$2")
            .bind(&u.org)
            .bind(&who)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            &u,
            None,
            "revoke_binding",
            json!({"binding_id":key,"reason":b.reason}),
        )
        .await?;
    }
    let v = sqlx::query_scalar(&format!("{BINDINGS} AND binding_id=$2"))
        .bind(&u.org)
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(v))
}

pub(super) async fn credentials(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
) -> Api<Json<Value>> {
    let data:Value=sqlx::query_scalar("SELECT jsonb_build_object('items',COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
        'epoch',identity_epoch,'serial',issuer_serial,'state',CASE WHEN c.state NOT IN ('revoked','expired') AND c.expires_at<=now() THEN 'expired' ELSE c.state END,
        'expires_at',ops.utc_stamp(expires_at),'broker_confirmed_at',ops.utc_stamp(broker_confirmed_at),
        'revoked_at',ops.utc_stamp(revoked_at),'removal_confirmed_at',ops.utc_stamp(removal_confirmed_at))) ORDER BY identity_epoch DESC)
        FROM ops.device_credentials c WHERE c.org_id=d.org_id AND c.device_id=d.device_id),'[]'),
        'pending_change',(SELECT change_id FROM ops.device_changes x WHERE x.org_id=d.org_id AND x.device_id=d.device_id AND x.state='pending' LIMIT 1))
        FROM ops.devices d WHERE org_id=$1 AND device_id=$2 AND
        (ops.allowed(org_id,$3,'device_admin',group_id,device_id) OR ops.allowed(org_id,$3,'security_admin',group_id,device_id))")
        .bind(&u.org).bind(&dev).bind(&u.user).fetch_one(&a.db).await?;
    Ok(Json(data))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    action: String,
    reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_id: Option<String>,
}
pub(super) async fn transition(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    h: HeaderMap,
    Json(b): Json<Change>,
) -> Api<Response> {
    check(matches!(
        b.action.as_str(),
        "enroll" | "move_group" | "quarantine" | "disable"
    ))?;
    change(a, u, dev, h, b).await
}
pub(super) async fn rotate(
    State(a): State<App>,
    Extension(u): Extension<User>,
    Path(dev): Path<String>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Api<Response> {
    let (key, r) = approvals::approved::<Reason>(body)?;
    change(
        a,
        u,
        dev,
        h,
        Change {
            action: "rotate".into(),
            reason: r.reason,
            group_id: None,
            approval_id: Some(key),
        },
    )
    .await
}
async fn change(a: App, u: User, dev: String, h: HeaderMap, b: Change) -> Api<Response> {
    let mut tx = begin(&a, &u).await?;
    let emergency = matches!(b.action.as_str(), "disable" | "quarantine");
    let role = if emergency {
        "security_admin"
    } else {
        "device_admin"
    };
    let (v, state, group) = device(&mut tx, &u, &dev, role).await?;
    let expected = if emergency {
        None
    } else {
        Some(version(&h, false)?)
    };
    check(
        label(&b.reason, 512)
            && (b.action == "move_group") == b.group_id.is_some()
            && matches!(b.action.as_str(), "move_group" | "rotate") == b.approval_id.is_some(),
    )?;
    let key = id();
    let path = if b.action == "rotate" {
        "rotations"
    } else {
        "transitions"
    };
    if let Some(old) = reserve(
        &mut tx,
        &u,
        &h,
        &format!("/devices/{dev}/{path}"),
        (&b, expected),
        &key,
    )
    .await?
    {
        tx.commit().await?;
        return Ok(Json(read::get_change(&a, &u, &old).await?).into_response());
    }
    if let Some(n) = expected {
        same(v, n)?
    }
    let mut info = json!({"reason":b.reason,"approval_id":b.approval_id,"previous_group":group});
    let mut pending = false;
    match b.action.as_str() {
        "enroll" => {
            if state != "pending" {
                return Err(Problem(409, "invalid_state"));
            }
            let n=sqlx::query("UPDATE ops.device_credentials SET state='active' WHERE org_id=$1 AND device_id=$2
                AND identity_epoch=1 AND state='staged' AND expires_at>now() AND broker_confirmed_at IS NOT NULL")
                .bind(&u.org).bind(&dev).execute(&mut *tx).await?;
            if n.rows_affected() != 1 {
                return Err(Problem(409, "provisioning_required"));
            }
        }
        "move_group" => {
            let occupied:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ops.device_operations WHERE org_id=$1 AND device_id=$2 AND released_at IS NULL)")
                .bind(&u.org).bind(&dev).fetch_one(&mut *tx).await?;
            if occupied {
                return Err(Problem(409, "device_busy"));
            }
            let target = b.group_id.as_deref().unwrap();
            check(
                valid_id(target)
                    && target != group
                    && matches!(state.as_str(), "enabled" | "pending"),
            )?;
            require(&mut tx, &u, "device_admin", Some(target), None).await?;
            approvals::consume(
                &mut tx,
                &u,
                b.approval_id.as_ref().unwrap(),
                "move_group",
                Some((&dev, v)),
                json!({"group_id":target,"reason":b.reason}),
                &key,
            )
            .await?;
            info["group_id"] = json!(target);
        }
        _ => {
            check(state != "retired")?;
            if !emergency {
                check(state == "enabled")?;
                approvals::consume(
                    &mut tx,
                    &u,
                    b.approval_id.as_ref().unwrap(),
                    "rotate",
                    Some((&dev, v)),
                    json!({"reason":b.reason}),
                    &key,
                )
                .await?;
                let new:i64=sqlx::query_scalar("SELECT identity_epoch::bigint FROM ops.device_credentials WHERE org_id=$1 AND device_id=$2 AND state='staged' AND expires_at>now()
                 AND NOT EXISTS (SELECT 1 FROM ops.device_operations WHERE org_id=$1 AND device_id=$2 AND released_at IS NULL)")
                    .bind(&u.org).bind(&dev).fetch_optional(&mut *tx).await?.ok_or(Problem(409,"provisioning_required"))?;
                info["new_epoch"] = json!(new);
            } else {
                sqlx::query("UPDATE ops.device_changes SET state='failed',version=version+1 WHERE org_id=$1 AND device_id=$2 AND state='pending'")
                    .bind(&u.org).bind(&dev).execute(&mut *tx).await?;
            }
            sqlx::query("UPDATE ops.device_credentials SET state='revoked',revoked_at=now() WHERE org_id=$1 AND device_id=$2 AND (state='active' OR ($3 AND state='staged'))")
                .bind(&u.org).bind(&dev).bind(emergency).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM ops.alert_progress WHERE org_id=$1 AND device_id=$2")
                .bind(&u.org)
                .bind(&dev)
                .execute(&mut *tx)
                .await?;
            pending = true;
        }
    }
    let new_state = match b.action.as_str() {
        "enroll" => "enabled",
        "move_group" => &state,
        "disable" => "disabled",
        _ => "quarantined",
    };
    sqlx::query("UPDATE ops.devices SET state=$3,group_id=coalesce($4,group_id),version=version+1 WHERE org_id=$1 AND device_id=$2")
        .bind(&u.org).bind(&dev).bind(new_state).bind(&b.group_id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO ops.device_changes(org_id,change_id,device_id,kind,state,details) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(&u.org).bind(&key).bind(&dev).bind(&b.action).bind(if pending{"pending"}else{"confirmed"}).bind(&info).execute(&mut *tx).await?;
    info["change_id"] = json!(key);
    audit(&mut tx, &u, Some(&dev), &b.action, info).await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        [("location", format!("/api/v1/device-changes/{key}"))],
        Json(read::get_change(&a, &u, &key).await?),
    )
        .into_response())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strong_versions_are_required_for_review_and_ack() {
        let mut h = HeaderMap::new();
        assert!(version(&h, true).is_err());
        for value in ["7", "*", "W/\"7\"", "\"0\"", "\"1\",\"7\""] {
            h.insert("if-match", value.parse().unwrap());
            assert!(version(&h, true).is_err());
        }
        h.insert("if-match", "\"7\"".parse().unwrap());
        assert_eq!(version(&h, true).ok(), Some(7));
        assert!(version(&h, false).is_err());
    }
    #[test]
    fn role_scope_cannot_mix_a_device_and_a_group() {
        for v in [
            json!({"scope":"org","device_id":"d"}),
            json!({"scope":"group","group_id":"g","device_id":"d"}),
            json!({"scope":"device","group_id":"g"}),
        ] {
            assert!(serde_json::from_value::<Scope>(v).is_err());
        }
    }
    #[test]
    fn maintenance_only_suppresses_business_rules_for_a_bounded_period() {
        let now = Utc::now();
        let mut w = Window {
            device_id: "dev".into(),
            rule_ids: vec!["service_down".into()],
            starts_at: now,
            ends_at: now + chrono::Duration::hours(2),
            reason: "planned".into(),
        };
        assert!(w.validate().is_ok());
        for rules in [
            vec![],
            vec!["security"],
            vec!["service_down", "service_down"],
        ] {
            w.rule_ids = rules.into_iter().map(String::from).collect();
            assert!(w.validate().is_err());
        }
        w.rule_ids = vec!["cpu_high".into()];
        w.ends_at = now + chrono::Duration::days(8);
        assert!(w.validate().is_err());
    }
}
