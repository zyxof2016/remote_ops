use super::*;
use chrono::{FixedOffset, Timelike, Utc};
use data_encoding::BASE64;
use lettre::{
    transport::smtp::authentication::Credentials, Address, AsyncSmtpTransport, AsyncTransport,
    Message, Tokio1Executor,
};
use ring::hmac;

const INVALID: Problem = Problem(422, "invalid_channel");
const WECOM: &str = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=";
const DING: &str = "https://oapi.dingtalk.com/robot/send?access_token=";
fn token(s: &str) -> bool {
    (8..=256).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
impl Destination {
    pub(super) fn validate(&self, s: &Settings) -> Api<&'static str> {
        match self {
            Self::Wecom { url } if url.strip_prefix(WECOM).is_some_and(token) => Ok("wecom"),
            Self::Dingtalk { url, secret }
                if url.strip_prefix(DING).is_some_and(token)
                    && secret.as_deref().is_none_or(token) =>
            {
                Ok("dingtalk")
            }
            Self::Email {
                host,
                port,
                user,
                password,
                from,
                to,
            } if s.smtp.contains(host)
                && matches!(port, 465 | 587)
                && [user, password, from, to].iter().all(|x| {
                    !x.is_empty() && x.len() <= 512 && !x.chars().any(char::is_control)
                })
                && from.parse::<Address>().is_ok()
                && to.parse::<Address>().is_ok() =>
            {
                Ok("email")
            }
            _ => Err(INVALID),
        }
    }
}

fn signed(raw: &str, secret: Option<&str>, ms: i64) -> Option<reqwest::Url> {
    let mut url = reqwest::Url::parse(raw).ok()?;
    if let Some(key) = secret {
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()),
            format!("{ms}\n{key}").as_bytes(),
        );
        url.query_pairs_mut()
            .append_pair("timestamp", &ms.to_string())
            .append_pair("sign", &BASE64.encode(tag.as_ref()));
    }
    Some(url)
}

#[derive(PartialEq, Debug)]
enum ResultCode {
    Accepted,
    Temporary(&'static str),
    Failed(&'static str),
    Unknown,
}
impl ResultCode {
    fn result(self, count: i32) -> (&'static str, Option<&'static str>, i32) {
        match self {
            Self::Accepted => ("submitted", None, 0),
            Self::Temporary(k) if (1..=3).contains(&count) => {
                ("queued", Some(k), [30, 120, 300][count as usize - 1])
            }
            Self::Temporary(k) | Self::Failed(k) => ("failed", Some(k), 0),
            Self::Unknown => ("unknown", Some("ambiguous"), 0),
        }
    }
}

async fn robot(client: &reqwest::Client, url: reqwest::Url, id: &str, text: &str) -> ResultCode {
    let mut response = match client
        .post(url)
        .header("Idempotency-Key", id)
        .json(&json!({"msgtype":"text","text":{"content":text}}))
        .send()
        .await
    {
        Ok(v) => v,
        Err(e) if e.is_connect() => return ResultCode::Temporary("connect"),
        Err(_) => return ResultCode::Unknown,
    };
    match response.status().as_u16() {
        429 => return ResultCode::Temporary("limit"),
        500..=599 => return ResultCode::Temporary("unavailable"),
        200..=299 => {}
        _ => return ResultCode::Failed("rejected"),
    }
    let mut raw = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(b)) if raw.len() + b.len() <= 16384 => raw.extend_from_slice(&b),
            Ok(None) => break,
            _ => return ResultCode::Unknown,
        }
    }
    match serde_json::from_slice::<Value>(&raw)
        .ok()
        .and_then(|v| v["errcode"].as_i64())
    {
        Some(0) => ResultCode::Accepted,
        Some(45009 | 130101 | 130103 | -1) => ResultCode::Temporary("limit"),
        Some(_) => ResultCode::Failed("provider"),
        None => ResultCode::Unknown,
    }
}

fn mail(from: &str, to: &str, id: &str, text: &str) -> Option<Message> {
    Message::builder()
        .from(from.parse::<Address>().ok()?.into())
        .to(to.parse::<Address>().ok()?.into())
        .subject(text.lines().next()?)
        .message_id(Some(format!("<{id}@remote-ops.invalid>")))
        .header(lettre::message::header::ContentType::TEXT_PLAIN)
        .body(text.to_owned())
        .ok()
}
async fn push(cfg: &Settings, dest: Destination, id: &str, text: &str) -> ResultCode {
    #[cfg(debug_assertions)]
    if let Some((http, smtp)) = cfg.fixture {
        return preview(&cfg.http, http, smtp, dest, id, text).await;
    }
    match dest {
        Destination::Email {
            host,
            port,
            user,
            password,
            from,
            to,
        } => {
            let Some(msg) = mail(&from, &to, id, text) else {
                return ResultCode::Failed("invalid");
            };
            let sender = if port == 465 {
                AsyncSmtpTransport::<Tokio1Executor>::relay(&host)
            } else {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
            };
            let Ok(builder) = sender else {
                return ResultCode::Failed("smtp_tls");
            };
            let smtp = builder
                .port(port)
                .timeout(Some(Duration::from_secs(8)))
                .credentials(Credentials::new(user, password))
                .build();
            smtp_send(&smtp, msg).await
        }
        Destination::Wecom { url } | Destination::Dingtalk { url, secret: None } => {
            match signed(&url, None, 0) {
                Some(url) => robot(&cfg.http, url, id, text).await,
                None => ResultCode::Failed("invalid"),
            }
        }
        Destination::Dingtalk { url, secret } => {
            match signed(&url, secret.as_deref(), Utc::now().timestamp_millis()) {
                Some(url) => robot(&cfg.http, url, id, text).await,
                None => ResultCode::Failed("invalid"),
            }
        }
    }
}
async fn smtp_send(sender: &AsyncSmtpTransport<Tokio1Executor>, msg: Message) -> ResultCode {
    match sender.send(msg).await {
        Ok(_) => ResultCode::Accepted,
        Err(e) if e.is_transient() => ResultCode::Temporary("smtp_busy"),
        Err(e) if e.is_tls() => ResultCode::Failed("smtp_tls"),
        Err(e) if e.is_permanent() => ResultCode::Failed("smtp_rejected"),
        Err(_) => ResultCode::Unknown,
    }
}

// Do not send descriptions, URLs from user data, approval scopes, passwords or recordings.
fn text(origin: &str, e: &Value) -> String {
    let r = e["ref"].as_str().unwrap_or_default();
    let phase = e["phase"].as_str().unwrap_or_default();
    let (title, route) = match (e["topic"].as_str().unwrap_or_default(), phase) {
        ("alert", "fired") => ("设备告警", "alerts"),
        ("alert", _) => ("告警恢复", "alerts"),
        ("missed", _) => ("本班漏巡", "duty"),
        ("transfer", "patrol") => ("巡视工单转派", "findings"),
        ("transfer", _) => ("故障工单转派", "incidents"),
        ("approval", "pending") => ("待独立审批", "approvals"),
        ("approval", "second") => ("待第二人复核", "approvals"),
        ("approval", "approved") => ("审批通过", "approvals"),
        ("approval", "denied") => ("审批未通过", "approvals"),
        ("approval", "revoked") => ("审批已撤销", "approvals"),
        ("approval", _) => ("审批已过期", "approvals"),
        ("handover", "offered") => ("交班待签收", "duty"),
        ("handover", "accepted") => ("接班已签收", "duty"),
        ("handover", _) => ("交接已撤回", "duty"),
        _ => return "【Remote Ops】渠道测试\n收到此消息表示测试投递已到达。无需回复。".into(),
    };
    let suffix = if route != "desk" {
        format!("/{r}")
    } else {
        String::new()
    };
    let org = e["org_id"].as_str().unwrap_or_default();
    let mut body = format!("【Remote Ops】{title}\n组织 {org} · 编号 {r}");
    if let Some(user) = e["target"].as_str() {
        let label = if route == "approvals" {
            "申请人"
        } else {
            "接收人"
        };
        body.push_str(&format!("\n{label} {user}"));
    }
    if let Some(n) = e["amount"].as_i64() {
        body.push_str(&format!("\n到期未巡 {n} 台，请登录核对剩余设备"));
    }
    for (field, label) in [
        ("group_id", "设备组"),
        ("device_id", "设备"),
        ("severity", "级别"),
        ("rule", "告警规则"),
        ("deadline_cn", "审批截止"),
        ("at_cn", "事件时间"),
    ] {
        if let Some(v) = e[field].as_str() {
            body.push_str(&format!("\n{label} {v}"));
        }
    }
    format!("{body}\n{origin}/console#{route}{suffix}")
}

fn quiet(now: i16, start: Option<i16>, end: Option<i16>) -> i32 {
    if let (Some(a), Some(b)) = (start, end) {
        if (now - a).rem_euclid(1440) < (b - a).rem_euclid(1440) {
            return i32::from((b - now).rem_euclid(1440)) * 60;
        }
    }
    0
}
pub(super) fn start(cfg: Arc<Settings>, db: PgPool) {
    for _ in 0..2 {
        let settings = cfg.clone();
        let pool = db.clone();
        tokio::spawn(async move {
            loop {
                let delay = match once(&settings, &pool).await {
                    Ok(true) => 150,
                    Ok(false) => 1500,
                    Err(_) => {
                        eprintln!("message delivery unavailable");
                        5000
                    }
                };
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        });
    }
}

// Acquire channel and job in that order. Network I/O never holds a database lock.
// A crash after sending must not unconditionally repeat an ambiguous delivery.
async fn once(cfg: &Settings, db: &PgPool) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let row=sqlx::query("SELECT j.org_id::text,j.id,j.channel_id::text,j.version,j.attempts,j.status,c.kind,c.sealed,c.quiet_from,c.quiet_until,
      c.version=j.version AND NOT c.archived AND (e.topic='test' OR c.enabled) AND ops.notice_live(e)
        AND e.at>now()-interval '24 hours' AS eligible,
      to_jsonb(e)||jsonb_build_object('rule',(select rule_id from ops.alert_instances a WHERE e.topic='alert' AND a.org_id=e.org_id AND a.alert_id=e.ref),
        'at_cn',to_char(e.at at time zone 'Asia/Shanghai','YYYY-MM-DD HH24:MI:SS')||' 北京时间',
        'deadline_cn',CASE WHEN e.phase IN ('pending','second') THEN to_char(e.deadline at time zone 'Asia/Shanghai','YYYY-MM-DD HH24:MI:SS')||' 北京时间' END) AS event
      FROM ops.notice_jobs j JOIN ops.notice_channels c ON c.org_id=j.org_id AND c.id=j.channel_id
      JOIN ops.notice_events e ON e.org_id=j.org_id AND e.id=j.event_id
      WHERE j.status IN ('queued','sending') AND j.next_at<=now()
        AND (c.last_attempt IS NULL OR c.last_attempt<=now()-interval '4 seconds')
      ORDER BY j.next_at,e.at LIMIT 1 FOR UPDATE OF c,j SKIP LOCKED").fetch_optional(&mut *tx).await?;
    let Some(row) = row else { return Ok(false) };
    let org: String = row.try_get("org_id")?;
    let job: String = row.try_get("id")?;
    let channel: String = row.try_get("channel_id")?;
    let version: i64 = row.try_get("version")?;
    let kind: String = row.try_get("kind")?;
    let event: Value = row.try_get("event")?;
    let now = Utc::now().with_timezone(&FixedOffset::east_opt(28800).unwrap());
    let minutes = (now.hour() * 60 + now.minute()) as i16;
    let quiet_for = quiet(
        minutes,
        row.try_get("quiet_from")?,
        row.try_get("quiet_until")?,
    );
    let (state, why, delay) = if row.try_get::<String, _>("status")? == "sending" {
        ("unknown", "ambiguous", 0)
    } else if row.try_get::<Option<bool>, _>("eligible")? != Some(true) {
        ("cancelled", "expired", 0)
    } else if event["topic"] != "test" && event["severity"] != "critical" && quiet_for > 0 {
        ("queued", "quiet", quiet_for - now.second() as i32)
    } else {
        ("sending", "sending", 45)
    };
    if state == "sending" {
        sqlx::query("UPDATE ops.notice_channels SET last_attempt=now() WHERE org_id=$1 AND id=$2")
            .bind(&org)
            .bind(&channel)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("UPDATE ops.notice_jobs SET status=$3,reason=$4,attempts=attempts+CASE WHEN $3='sending' THEN 1 ELSE 0 END,
        next_at=now()+make_interval(secs=>$5),updated=clock_timestamp() WHERE org_id=$1 AND id=$2")
       .bind(&org).bind(&job).bind(state).bind(why).bind(f64::from(delay)).execute(&mut *tx).await?;
    tx.commit().await?;
    if state != "sending" {
        return Ok(true);
    }
    let mut data: Vec<u8> = row.try_get("sealed")?;
    let attempts = row.try_get::<i32, _>("attempts")? + 1;
    let dest = cfg
        .key
        .as_ref()
        .and_then(|k| {
            k.open(&format!("notify:{org}:{channel}:{kind}"), &mut data)
                .ok()
        })
        .and_then(|v| serde_json::from_slice::<Destination>(v).ok())
        .filter(|v| v.validate(cfg).ok() == Some(kind.as_str()));
    let result = match dest {
        Some(d) => tokio::time::timeout(
            Duration::from_secs(20),
            push(cfg, d, &job, &text(&cfg.origin, &event)),
        )
        .await
        .unwrap_or(ResultCode::Unknown),
        None => ResultCode::Failed("config"),
    };
    let (status, reason, delay) = result.result(attempts);
    let mut tx = db.begin().await?;
    if event["topic"] == "test" && status == "submitted" {
        sqlx::query("UPDATE ops.notice_channels SET verified=clock_timestamp() WHERE org_id=$1 AND id=$2 AND version=$3 AND NOT archived")
          .bind(&org).bind(&channel).bind(version).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE ops.notice_jobs SET status=$3,reason=$4,next_at=now()+make_interval(secs=>$5),updated=clock_timestamp()
        WHERE org_id=$1 AND id=$2 AND status='sending' AND attempts=$6")
        .bind(org).bind(job).bind(status).bind(reason).bind(f64::from(delay)).bind(attempts).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(true)
}

// The disposable preview can only use dummy credentials, with no DNS or provider fallback.
#[cfg(debug_assertions)]
async fn preview(
    client: &reqwest::Client,
    http: u16,
    smtp: u16,
    dest: Destination,
    id: &str,
    text: &str,
) -> ResultCode {
    let (url, key) = match dest {
        Destination::Email {
            from, to, password, ..
        } if password == "demo-mail-only" => {
            let Some(message) = mail(&from, &to, id, text) else {
                return ResultCode::Failed("invalid");
            };
            let test = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
                .port(smtp)
                .build();
            return smtp_send(&test, message).await;
        }
        Destination::Wecom { url } if url == format!("{WECOM}demo-wecom-only") => (url, None),
        Destination::Dingtalk { url, secret }
            if url == format!("{DING}demo-ding-only")
                && secret.as_deref() == Some("SECdemo-only") =>
        {
            (url, secret)
        }
        _ => return ResultCode::Failed("config"),
    };
    let Some(url) = signed(&url, key.as_deref(), Utc::now().timestamp_millis()) else {
        return ResultCode::Failed("invalid");
    };
    let Ok(target) = reqwest::Url::parse(&format!(
        "http://127.0.0.1:{http}{}?{}",
        url.path(),
        url.query().unwrap_or_default()
    )) else {
        return ResultCode::Failed("invalid");
    };
    robot(client, target, id, text).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overnight_quiet() {
        assert_eq!(quiet(1410, Some(1320), Some(420)), 27000);
        assert_eq!(quiet(390, Some(1320), Some(420)), 1800);
        assert_eq!(quiet(420, Some(1320), Some(420)), 0);
        assert_eq!(quiet(720, Some(1320), Some(420)), 0);
    }
    #[test]
    fn do_not_retry_unknown() {
        assert_eq!(ResultCode::Unknown.result(1).0, "unknown");
        assert_eq!(ResultCode::Temporary("limit").result(3).2, 300);
        assert_eq!(ResultCode::Temporary("limit").result(4).0, "failed");
        assert!(!token("abcdefgh&extra=1234"));
    }
}
