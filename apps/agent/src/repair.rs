//! Per-device opt-in. A local application may implement a single authenticated,
//! fixed restart endpoint on its health listener. No command interpreter.
use super::native;
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ops_protocol::{repair::*, valid_id};
use reqwest::{redirect::Policy, Client, StatusCode, Url};
use rusqlite::{Connection, OptionalExtension};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

struct Local {
    device: String,
    deployment: String,
    pin: Vec<u8>,
    probes: BTreeMap<String, Url>,
    tokens: BTreeMap<String, String>,
    native: native::Registry,
    client: Client,
}
impl Local {
    fn load(device: &str, deployment: &str) -> Result<Self> {
        let pin = B64.decode(env::var("OPS_REPAIR_PIN")?)?;
        ensure!(pin.len() == 32);
        let probes = super::probes::configured()?;
        let native = native::load()?;
        ensure!(
            native
                .keys()
                .chain(probes.keys())
                .collect::<BTreeSet<_>>()
                .len()
                <= 32
        );
        let tokens: BTreeMap<String, String> =
            serde_json::from_str(&env::var("OPS_RESTART_TOKENS").unwrap_or_else(|_| "{}".into()))?;
        ensure!(tokens.iter().all(|(k, v)| probes.contains_key(k)
            && !native.contains_key(k)
            && v.len() == 64
            && v.bytes().all(|x| x.is_ascii_hexdigit())));
        Ok(Self {
            device: device.into(),
            deployment: deployment.into(),
            pin,
            probes,
            tokens,
            native,
            client: Client::builder()
                .no_proxy()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(3))
                .build()?,
        })
    }
    fn verify(&self, signed: Signed, nonce: &str) -> Result<Reply> {
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &self.pin)
            .verify(signed.payload.as_bytes(), &B64.decode(signed.signature)?)
            .map_err(|_| anyhow::anyhow!("invalid signature"))?;
        let r: Reply = serde_json::from_str(&signed.payload)?;
        ensure!(
            r.protocol == "ops-repair/1"
                && r.nonce == nonce
                && r.device == self.device
                && r.deployment == self.deployment
                && r.issued.abs_diff(chrono::Utc::now().timestamp()) <= 20
        );
        if let Some(j) = &r.job {
            ensure!(
                valid_id(&j.id)
                    && valid_id(&j.probe)
                    && j.until > chrono::Utc::now().timestamp()
                    && j.until <= r.issued + 30
            );
            if j.action.native() {
                ensure!(self.native.get(&j.probe).is_some_and(|v| v.matches(j)));
            } else {
                ensure!(j.service.is_none() && self.probes.contains_key(&j.probe));
                ensure!(j.action != Action::Restart || self.tokens.contains_key(&j.probe));
            }
        }
        Ok(r)
    }
    async fn execute(&self, j: &Job) -> Report {
        let t = Instant::now();
        let url = &self.probes[&j.probe];
        let status = self
            .client
            .get(url.clone())
            .send()
            .await
            .ok()
            .map(|r| r.status());
        let outcome = if status.is_some_and(|s| s.is_success()) {
            Outcome::Healthy
        } else if j.action != Action::Restart {
            Outcome::Unhealthy
        } else if status.is_none() || j.until <= chrono::Utc::now().timestamp() {
            Outcome::Refused
        } else {
            let mut restart = url.clone();
            restart.set_path("/.well-known/remote-ops/restart");
            match self
                .client
                .post(restart)
                .bearer_auth(&self.tokens[&j.probe])
                .header("Idempotency-Key", &j.id)
                .send()
                .await
            {
                Ok(r) if r.status() == StatusCode::ACCEPTED => Outcome::Accepted,
                Ok(_) => Outcome::Refused,
                Err(_) => Outcome::Unknown,
            }
        };
        Report {
            id: j.id.clone(),
            native: None,
            outcome,
            http: if j.action == Action::Diagnose {
                status.map(|s| s.as_u16())
            } else {
                None
            },
            elapsed_ms: t.elapsed().as_millis().min(60000) as u32,
        }
    }
}

fn exchange(q: Poll) -> Result<Signed> {
    let mut tls = super::renewal::repair_channel()?;
    writeln!(tls, "{}", serde_json::to_string(&q)?)?;
    tls.flush()?;
    let mut line = String::new();
    BufReader::new(tls.take(16384)).read_line(&mut line)?;
    ensure!(line.ends_with('\n'));
    Ok(serde_json::from_str(&line)?)
}
fn init(db: &Connection) -> Result<()> {
    db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS service_budget(service TEXT PRIMARY KEY,used INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS receipts(id TEXT PRIMARY KEY,body TEXT);")?;
    Ok(())
}
fn reserve(db: &Connection, id: &str) -> Result<bool> {
    let unknown = Report {
        id: id.into(),
        native: None,
        outcome: Outcome::Unknown,
        http: None,
        elapsed_ms: 0,
    };
    Ok(db.execute(
        "INSERT OR IGNORE INTO receipts VALUES(?1,?2)",
        [id, &serde_json::to_string(&unknown)?],
    )? == 1)
}
fn pending(db: &Connection) -> Result<Option<Report>> {
    let body: Option<String> = db
        .query_row(
            "SELECT body FROM receipts WHERE body IS NOT NULL ORDER BY rowid LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(body.map(|b| serde_json::from_str(&b)).transpose()?)
}
async fn tick(local: &Local, db: &mut Connection) -> Result<bool> {
    let report = pending(db)?;
    let expected = report.as_ref().map(|r| r.id.clone());
    let nonce = ops_mqtt::id();
    let q = Poll {
        nonce: nonce.clone(),
        native: native::capabilities(&local.native, &local.probes).await,
        deployment: local.deployment.clone(),
        version: env!("CARGO_PKG_VERSION").into(),
        probes: local
            .probes
            .keys()
            .map(|k| (k.clone(), local.tokens.contains_key(k)))
            .collect(),
        report,
    };
    let r = local.verify(
        tokio::task::spawn_blocking(move || exchange(q)).await??,
        &nonce,
    )?;
    ensure!(r.ack == expected);
    if let Some(id) = r.ack {
        db.execute("UPDATE receipts SET body=NULL WHERE id=?1", [id])?;
    }
    if let Some(j) = r.job {
        if reserve(db, &j.id)? {
            let result = if j.action.native() {
                let http_ok = match local.probes.get(&j.probe) {
                    Some(url) => Some(
                        local
                            .client
                            .get(url.clone())
                            .send()
                            .await
                            .is_ok_and(|r| r.status().is_success()),
                    ),
                    None => None,
                };
                native::execute(db, &local.native[&j.probe], &j, http_ok).await?
            } else {
                local.execute(&j).await
            };
            db.execute(
                "UPDATE receipts SET body=?1 WHERE id=?2",
                [serde_json::to_string(&result)?, j.id],
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}
pub fn start(dir: &Path, device: &str, deployment: &str) -> Option<tokio::task::JoinHandle<()>> {
    env::var_os("OPS_REPAIR_PIN")?;
    let build = || -> Result<_> {
        let local = Local::load(device, deployment)?;
        let db = Connection::open(dir.join("repair.sqlite")).context("open journal")?;
        init(&db)?;
        Ok((local, db))
    };
    let Ok((local, mut db)) = build() else {
        eprintln!("automatic remediation disabled: check local settings and journal");
        return None;
    };
    Some(tokio::spawn(async move {
        loop {
            let delay = match tick(&local, &mut db).await {
                Ok(true) => continue,
                Ok(false) => 12,
                Err(_) => {
                    eprintln!("remediation channel unavailable, will retry");
                    30
                }
            };
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserve_before_effect_and_never_replay() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        assert!(reserve(&db, "one").unwrap());
        init(&db).unwrap();
        assert_eq!(pending(&db).unwrap().unwrap().outcome, Outcome::Unknown);
        assert!(!reserve(&db, "one").unwrap());
        db.execute("UPDATE receipts SET body=NULL", []).unwrap();
        assert!(pending(&db).unwrap().is_none());
        assert!(!reserve(&db, "one").unwrap());
    }

    fn fixture() -> Local {
        Local {
            device: "dev".into(),
            deployment: "deploy".into(),
            probes: BTreeMap::from([(
                "api".into(),
                Url::parse("http://127.0.0.1/health").unwrap(),
            )]),
            tokens: BTreeMap::new(),
            native: BTreeMap::new(),
            pin: vec![],
            client: Client::builder()
                .no_proxy()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
        }
    }

    fn request(action: Action) -> Job {
        Job {
            id: "task_1".into(),
            service: None,
            probe: "api".into(),
            action,
            until: chrono::Utc::now().timestamp() + 15,
        }
    }

    #[test]
    fn only_valid_short_lived_permits_for_this_device_and_local_action() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let mut local = fixture();
        let key = Ed25519KeyPair::from_seed_unchecked(&[123; 32]).unwrap();
        local.pin = key.public_key().as_ref().to_vec();
        let mut r = Reply {
            protocol: "ops-repair/1".into(),
            device: local.device.clone(),
            deployment: local.deployment.clone(),
            nonce: "fresh".into(),
            issued: chrono::Utc::now().timestamp(),
            job: Some(request(Action::Recheck)),
            ack: None,
        };
        let sign = |r: &Reply| {
            let payload = serde_json::to_string(r).unwrap();
            Signed {
                signature: B64.encode(key.sign(payload.as_bytes()).as_ref()),
                payload,
            }
        };
        assert!(local.verify(sign(&r), "fresh").is_ok());
        assert!(local.verify(sign(&r), "other").is_err());
        let mut tampered = sign(&r);
        tampered.payload.push(' ');
        assert!(local.verify(tampered, "fresh").is_err());
        r.device = "other".into();
        assert!(local.verify(sign(&r), "fresh").is_err());
        r.device = local.device.clone();
        r.deployment = "old".into();
        assert!(local.verify(sign(&r), "fresh").is_err());
        r.deployment = local.deployment.clone();
        r.job = Some(request(Action::Restart));
        assert!(local.verify(sign(&r), "fresh").is_err());
        local.tokens.insert("api".into(), "test-only".into());
        assert!(local.verify(sign(&r), "fresh").is_ok());
        r.job.as_mut().unwrap().until = r.issued - 2;
        assert!(local.verify(sign(&r), "fresh").is_err());
        r.job.as_mut().unwrap().until = r.issued + 3600;
        assert!(local.verify(sign(&r), "fresh").is_err());
    }

    #[tokio::test]
    async fn skip_healthy_restart_and_send_only_one_fixed_request_on_fault() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut local = fixture();
        local
            .probes
            .get_mut("api")
            .unwrap()
            .set_port(Some(listener.local_addr().unwrap().port()))
            .unwrap();
        local.tokens.insert("api".into(), "test-only".into());
        let server = std::thread::spawn(move || {
            for (i, code) in [200, 503, 503, 202].into_iter().enumerate() {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut headers = Vec::new();
                for line in BufReader::new(&stream).lines() {
                    let line = line.unwrap().to_lowercase();
                    if line.is_empty() {
                        break;
                    }
                    headers.push(line);
                }
                if i == 3 {
                    assert_eq!(headers[0], "post /.well-known/remote-ops/restart http/1.1");
                    assert!(headers
                        .iter()
                        .any(|s| s == "authorization: bearer test-only"));
                    assert!(headers.iter().any(|s| s == "idempotency-key: task_1"));
                } else {
                    assert_eq!(headers[0], "get /health http/1.1");
                    assert!(headers.iter().all(|s| !s.starts_with("authorization:")));
                }
                write!(
                    stream,
                    "HTTP/1.1 {code} test\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                )
                .unwrap();
            }
        });
        let job = request(Action::Restart);
        assert_eq!(local.execute(&job).await.outcome, Outcome::Healthy);
        let diag = local.execute(&request(Action::Diagnose)).await;
        assert_eq!(diag.outcome, Outcome::Unhealthy);
        assert_eq!(diag.http, Some(503));
        assert_eq!(local.execute(&job).await.outcome, Outcome::Accepted);
        server.join().unwrap();
        assert_eq!(local.execute(&job).await.outcome, Outcome::Refused);
    }
}
