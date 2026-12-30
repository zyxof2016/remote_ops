//! Organization-scoped message center. Only delivery workers open channel credentials.
mod delivery;
use super::{
    manage::{begin, check, require, same, Tx},
    register::{audit, label, reserve},
    *,
};
use serde::Serialize;
use sqlx::Row;
use std::time::Duration;

pub(super) struct Settings {
    key: Option<Arc<mfa::Key>>,
    smtp: Vec<String>,
    http: reqwest::Client,
    #[cfg(debug_assertions)]
    fixture: Option<(u16, u16)>,
    origin: String,
}
pub(super) async fn start(db: &PgPool, origin: &str) -> anyhow::Result<Arc<Settings>> {
    sqlx::query("SELECT c.sealed,n.status,e.phase,m.read_at FROM ops.notice_channels c,ops.notice_jobs n,ops.notice_events e,ops.notice_mail m LIMIT 0")
        .execute(db).await.map_err(|_|anyhow::anyhow!("apply console-notifications.sql"))?;
    let key = mfa::Key::from_file("OPS_NOTICE_KEY_FILE")?;
    if let (Some(n), Some(t)) = (
        std::env::var_os("OPS_NOTICE_KEY_FILE"),
        std::env::var_os("OPS_TOTP_KEY_FILE"),
    ) {
        anyhow::ensure!(
            std::fs::canonicalize(n)? != std::fs::canonicalize(t)?,
            "use a dedicated notification key"
        );
    }
    let hosts=std::env::var("OPS_SMTP_HOSTS").unwrap_or_else(|_|"smtp.exmail.qq.com,smtp.qq.com,smtp.163.com,smtp.office365.com,smtp.gmail.com,smtp.feishu.cn,smtp.qiye.aliyun.com".into());
    let smtp = hosts
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    anyhow::ensure!(
        smtp.iter().all(|v| v.len() <= 253
            && v.contains('.')
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))),
        "invalid OPS_SMTP_HOSTS"
    );
    let fixture = std::env::var("OPS_NOTICE_FIXTURE_PORTS").ok();
    anyhow::ensure!(
        fixture.is_none() || (cfg!(debug_assertions) && origin.starts_with("http://127.0.0.1:")),
        "notification fixture requires a loopback debug build"
    );
    let cfg = Arc::new(Settings {
        #[cfg(debug_assertions)]
        fixture: fixture.map(|s| serde_json::from_str(&s)).transpose()?,
        key,
        smtp,
        origin: origin.into(),
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(7))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?,
    });
    let delivery_db = db.clone();
    let db = db.clone();
    let settings = cfg.clone();
    tokio::spawn(async move {
        loop {
            if sqlx::query("SELECT ops.notice_tick()")
                .execute(&db)
                .await
                .is_err()
            {
                eprintln!("message queue unavailable");
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
    if cfg.key.is_some() {
        delivery::start(settings, delivery_db);
    }
    Ok(cfg)
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Destination {
    Wecom {
        url: String,
    },
    Dingtalk {
        url: String,
        secret: Option<String>,
    },
    Email {
        host: String,
        port: u16,
        user: String,
        password: String,
        from: String,
        to: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Edit {
    Channel {
        name: String,
        id: Option<String>,
        version: Option<i64>,
        destination: Destination,
    },
    Policy {
        id: String,
        version: i64,
        enabled: bool,
        topics: Vec<String>,
        group_id: Option<String>,
        critical_only: bool,
        quiet_from: Option<i16>,
        quiet_until: Option<i16>,
    },
    Archive {
        id: String,
        version: i64,
    },
    Test {
        id: String,
        version: i64,
    },
    Retry {
        id: String,
    },
    Read {
        id: String,
    },
}

const PERSONAL: &str =
    " FROM ops.notice_mail m JOIN ops.notice_events e ON e.org_id=m.org_id AND e.id=m.event_id
 WHERE m.org_id=$1 AND m.recipient=$2 AND ops.notice_live(e)
 AND (e.phase NOT IN ('pending','second') OR ops.allowed(m.org_id,$2,'approver',NULL,NULL))
 AND (e.topic<>'approval' OR EXISTS(SELECT FROM ops.approvals a WHERE a.org_id=m.org_id AND a.approval_id=e.ref
   AND (a.action IN ('bind_role','schedule','rule_change') OR NOT EXISTS(
     SELECT FROM jsonb_array_elements(a.scope->'targets') t WHERE NOT ops.visible_device(a.org_id,$2,t->>'device_id')))))";

pub(super) async fn list(State(a): State<App>, Extension(u): Extension<User>) -> Api<Json<Value>> {
    let mail:Vec<Value>=sqlx::query_scalar(&format!("SELECT jsonb_build_object('message',e.id,'topic',e.topic,'phase',e.phase,'ref',e.ref,
      'device_id',e.device_id,'group_id',e.group_id,'amount',e.amount,'deadline',e.deadline,'at',e.at,'read',m.read_at)
      {PERSONAL} ORDER BY m.read_at IS NULL DESC,e.at DESC LIMIT 200"))
      .bind(&u.org).bind(&u.user).fetch_all(&a.db).await?;
    let admin: bool = sqlx::query_scalar("SELECT ops.allowed($1,$2,'monitoring_admin',NULL,NULL)")
        .bind(&u.org)
        .bind(&u.user)
        .fetch_one(&a.db)
        .await?;
    if !admin {
        return Ok(Json(json!({"mail":mail})));
    }
    let channels:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'kind',kind,'name',name,'verified',verified,'version',version,
       'enabled',enabled,'topics',topics,'group_id',group_id,'critical_only',critical_only,'quiet_from',quiet_from,'quiet_until',quiet_until,
       'changed',changed) FROM ops.notice_channels WHERE org_id=$1 AND NOT archived ORDER BY name")
       .bind(&u.org).fetch_all(&a.db).await?;
    let jobs:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',j.id,'channel',c.name,'kind',c.kind,'topic',e.topic,'phase',e.phase,
      'status',j.status,'reason',j.reason,'attempts',j.attempts,'next',j.next_at,'at',e.at,'updated',j.updated,
      'retry',j.status IN ('failed','unknown') AND j.version=c.version AND NOT c.archived AND (c.enabled OR e.topic='test') AND e.at>now()-interval '24 hours' AND ops.notice_live(e))
      FROM ops.notice_jobs j JOIN ops.notice_events e ON j.org_id=e.org_id AND j.event_id=e.id
      JOIN ops.notice_channels c ON c.org_id=j.org_id AND c.id=j.channel_id
      WHERE j.org_id=$1 ORDER BY j.updated DESC LIMIT 100")
      .bind(&u.org).fetch_all(&a.db).await?;
    Ok(Json(
        json!({"mail":mail,"ready":a.notices.key.is_some(),"hosts":a.notices.smtp,"channels":channels,"jobs":jobs}),
    ))
}

const MISSING: Problem = Problem(503, "notice_key_missing");
const STALE: Problem = Problem(409, "notice_not_current");

async fn cancel(tx: &mut Tx, org: &str, id: &str) -> Api<()> {
    sqlx::query(
        "UPDATE ops.notice_jobs SET status='cancelled',reason='changed',updated=clock_timestamp()
      WHERE org_id=$1 AND channel_id=$2 AND status='queued'",
    )
    .bind(org)
    .bind(id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn change(
    State(a): State<App>,
    Extension(u): Extension<User>,
    h: HeaderMap,
    Json(body): Json<Edit>,
) -> Api<Json<Value>> {
    let mut tx = begin(&a, &u).await?;
    if !matches!(&body, Edit::Read { .. }) {
        require(&mut tx, &u, "monitoring_admin", None, None).await?;
    }
    let key = id();
    if let Some(prior) = reserve(&mut tx, &u, &h, "/messages", &body, &key).await? {
        return Ok(Json(json!({"id":prior,"replayed":true})));
    }
    let details = match body {
        Edit::Read { id } => {
            let ok: bool =
                sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 {PERSONAL} AND e.id=$3)"))
                    .bind(&u.org)
                    .bind(&u.user)
                    .bind(&id)
                    .fetch_one(&mut *tx)
                    .await?;
            if !ok {
                return Err(Problem(404, "not_found"));
            }
            sqlx::query("UPDATE ops.notice_mail SET read_at=coalesce(read_at,now()) WHERE org_id=$1 AND event_id=$2 AND recipient=$3")
               .bind(&u.org).bind(&id).bind(&u.user).execute(&mut *tx).await?;
            json!({"action":"read","id":id})
        }
        Edit::Channel {
            name,
            id,
            version,
            destination,
        } => {
            check(
                label(&name, 48)
                    && name == name.trim()
                    && !name.chars().any(char::is_control)
                    && id.is_some() == version.is_some(),
            )?;
            let kind = destination.validate(&a.notices)?;
            let channel = id.as_deref().unwrap_or(&key);
            let bytes =
                serde_json::to_vec(&destination).map_err(|_| Problem(422, "invalid_channel"))?;
            let sealed = a
                .notices
                .key
                .as_ref()
                .ok_or(MISSING)?
                .seal(&format!("notify:{}:{channel}:{kind}", u.org), &bytes)
                .map_err(|_| MISSING)?;
            if let Some(expected) = version {
                let n=sqlx::query("UPDATE ops.notice_channels SET name=$3,sealed=$4,version=version+1,verified=NULL,enabled=false,changed=clock_timestamp()
                   WHERE org_id=$1 AND id=$2 AND NOT archived AND kind=$5 AND version=$6")
                   .bind(&u.org).bind(channel).bind(name).bind(sealed).bind(kind).bind(expected).execute(&mut *tx).await?;
                if n.rows_affected() != 1 {
                    return Err(STALE);
                }
                cancel(&mut tx, &u.org, channel).await?;
            } else {
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM ops.notice_channels WHERE org_id=$1 AND NOT archived",
                )
                .bind(&u.org)
                .fetch_one(&mut *tx)
                .await?;
                check(count < 32)?;
                sqlx::query("INSERT INTO ops.notice_channels(org_id,id,name,kind,sealed) VALUES($1,$2,$3,$4,$5)")
                 .bind(&u.org).bind(channel).bind(name).bind(kind).bind(sealed).execute(&mut *tx).await?;
            }
            json!({"action":"channel","id":channel,"kind":kind,"replaced":version.is_some()})
        }
        Edit::Policy {
            id,
            version,
            topics,
            group_id,
            critical_only,
            enabled,
            quiet_from,
            quiet_until,
        } => {
            check(
                topics.len() <= 5
                    && (!enabled || !topics.is_empty())
                    && topics.iter().enumerate().all(|(i, t)| {
                        !topics[..i].contains(t)
                            && match t.as_str() {
                                "alert" | "transfer" | "missed" => true,
                                "approval" | "handover" => group_id.is_none(),
                                _ => false,
                            }
                    }),
            )?;
            check(
                matches!(
                    (quiet_from, quiet_until),
                    (None, None) | (Some(0..=1439), Some(0..=1439))
                ) && (quiet_from.is_none() || quiet_from != quiet_until),
            )?;
            if enabled && a.notices.key.is_none() {
                return Err(MISSING);
            }
            let r=sqlx::query("SELECT version,verified IS NOT NULL AS verified FROM ops.notice_channels WHERE org_id=$1 AND id=$2 AND NOT archived FOR UPDATE")
             .bind(&u.org).bind(&id).fetch_one(&mut *tx).await?;
            same(r.try_get("version")?, version)?;
            if enabled && !r.try_get::<bool, _>("verified")? {
                return Err(Problem(409, "notice_test_required"));
            }
            sqlx::query("UPDATE ops.notice_channels SET topics=$3,group_id=$4,critical_only=$5,enabled=$6,quiet_from=$7,quiet_until=$8,
               changed=clock_timestamp(),version=version+1 WHERE org_id=$1 AND id=$2")
             .bind(&u.org).bind(&id).bind(&topics).bind(&group_id).bind(critical_only).bind(enabled)
             .bind(quiet_from).bind(quiet_until).execute(&mut *tx).await?;
            cancel(&mut tx, &u.org, &id).await?;
            json!({"action":"policy","id":id,"topics":topics,"group_id":group_id,"enabled":enabled,"critical_only":critical_only,"quiet_from":quiet_from,"quiet_until":quiet_until})
        }
        Edit::Archive { id, version } => {
            let n=sqlx::query("UPDATE ops.notice_channels SET enabled=false,archived=true,version=version+1,sealed=''::bytea,changed=clock_timestamp()
               WHERE org_id=$1 AND id=$2 AND version=$3 AND NOT archived")
              .bind(&u.org).bind(&id).bind(version).execute(&mut *tx).await?;
            if n.rows_affected() != 1 {
                return Err(STALE);
            }
            cancel(&mut tx, &u.org, &id).await?;
            json!({"action":"archive","id":id})
        }
        Edit::Test { id, version } => {
            if a.notices.key.is_none() {
                return Err(MISSING);
            }
            let n=sqlx::query("INSERT INTO ops.notice_events(org_id,id,topic,phase,ref,rev,processed)
              SELECT org_id,$4,'test','test',id,version,true FROM ops.notice_channels c WHERE org_id=$1 AND id=$2 AND version=$3 AND NOT archived
              AND NOT EXISTS(SELECT FROM ops.notice_jobs j WHERE j.org_id=c.org_id AND j.channel_id=c.id AND j.updated>now()-interval '10 seconds')")
             .bind(&u.org).bind(&id).bind(version).bind(&key).execute(&mut *tx).await?;
            if n.rows_affected() != 1 {
                return Err(Problem(409, "notice_test_busy"));
            }
            sqlx::query("INSERT INTO ops.notice_jobs(org_id,id,channel_id,version,event_id) VALUES($1,$2,$3,$4,$2)")
             .bind(&u.org).bind(&key).bind(&id).bind(version).execute(&mut *tx).await?;
            json!({"action":"test","id":id,"job":key})
        }
        Edit::Retry { id } => {
            if a.notices.key.is_none() {
                return Err(MISSING);
            }
            let n=sqlx::query("UPDATE ops.notice_jobs j SET next_at=now(),status='queued',attempts=0,reason=NULL,updated=clock_timestamp()
               FROM ops.notice_events e,ops.notice_channels c WHERE j.org_id=$1 AND j.id=$2 AND j.status IN ('failed','unknown')
               AND e.org_id=j.org_id AND e.id=j.event_id AND c.org_id=j.org_id AND c.id=j.channel_id AND j.version=c.version
               AND NOT c.archived AND (c.enabled OR e.topic='test') AND e.at>now()-interval '24 hours' AND ops.notice_live(e)")
              .bind(&u.org).bind(&id).execute(&mut *tx).await?;
            if n.rows_affected() != 1 {
                return Err(STALE);
            }
            json!({"action":"retry","id":id})
        }
    };
    audit(&mut tx, &u, None, "notice_change", details).await?;
    tx.commit().await?;
    Ok(Json(json!({"id":key,"replayed":false})))
}
