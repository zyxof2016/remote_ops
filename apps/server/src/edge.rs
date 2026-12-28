//! mTLS boundary for the dedicated first-enrollment broker. Private Mosquitto
//! socket accepts only the validated MQTT v5 client ID, used for its %c ACL.
mod drain;
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use ops_mqtt::required;
use rustls::{
    client::danger::HandshakeSignatureValid,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        WebPkiClientVerifier,
    },
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
    SignatureScheme,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixStream},
    sync::{watch, Semaphore},
    time::timeout,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
const PROTOCOL: &[u8] = b"ops-renew/1";
type Identity = (String, String);
fn identity(der: &CertificateDer<'_>) -> Result<Identity> {
    let (_, x) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid leaf"))?;
    let dev = x
        .subject()
        .iter_common_name()
        .next()
        .context("missing CN")?
        .as_str()?;
    ensure!(
        dev.len() == 36
            && dev.starts_with("dev_")
            && dev[4..].bytes().all(|b| b.is_ascii_hexdigit())
    );
    Ok((
        dev.into(),
        x.raw_serial()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>()
            .trim_start_matches('0')
            .to_owned(),
    ))
}
#[derive(Debug)]
struct Policy {
    // true = active, false = proof of possession only
    grants: HashMap<Identity, (bool, i64)>,
    at: Instant,
}
impl Policy {
    fn lookup(&self, key: &Identity) -> Option<bool> {
        let (active, end) = self.grants.get(key)?;
        (self.at.elapsed() < Duration::from_secs(12) && *end > Utc::now().timestamp())
            .then_some(*active)
    }
}
async fn snapshot(db: &PgPool) -> Result<Policy> {
    let at = Instant::now();
    let data:Vec<(String,String,bool,DateTime<Utc>)>=sqlx::query_as(
      "WITH active AS (SELECT c.device_id::text AS device,c.issuer_serial AS serial,c.expires_at AS until_ts
       FROM ops.device_credentials c JOIN ops.devices d USING(org_id,device_id)
       WHERE d.state='enabled' AND c.state='active' AND c.identity_epoch=1 AND c.expires_at>now()
       AND c.broker_confirmed_at IS NOT NULL AND NOT (SELECT frozen FROM ops.ingest_lease)
       AND EXISTS (SELECT 1 FROM ops.device_changes h WHERE h.device_id=d.device_id AND h.kind='enroll' AND h.details->>'source'='activation'))
       SELECT device,serial,true,until_ts FROM active
       UNION ALL SELECT a.device,r.new_serial,false,least(r.staged_at+interval '24 hours',r.expires_at)
       FROM active a JOIN ops.device_renewals r ON a.serial=r.old_serial AND a.device=r.device_id
       WHERE r.abandoned_at IS NULL AND r.committed_at IS NULL AND r.staged_at>now()-interval '24 hours'")
       .fetch_all(db).await?;
    Ok(Policy {
        at,
        grants: data
            .into_iter()
            .map(|(d, s, a, t)| ((d, s), (a, t.timestamp())))
            .collect(),
    })
}
#[derive(Debug)]
struct LiveVerifier {
    base: Arc<dyn ClientCertVerifier>,
    policy: watch::Receiver<Policy>,
}
impl ClientCertVerifier for LiveVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.base.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self.base.verify_client_cert(leaf, chain, now)?;
        let id =
            identity(leaf).map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if self.policy.borrow().lookup(&id).is_none() {
            return Err(Error::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.base.verify_tls12_signature(m, c, s)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        s: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.base.verify_tls13_signature(m, c, s)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.base.supported_verify_schemes()
    }
}
struct Edge {
    active: drain::Active,
    proof: Option<ring::signature::Ed25519KeyPair>,
    legacy: Option<PathBuf>,
    db: PgPool,
    broker: PathBuf,
    issuer: PathBuf,
    tls: TlsAcceptor,
    policy: watch::Sender<Policy>,
    updates: Semaphore,
    update_key: Option<ring::signature::Ed25519KeyPair>,
    signing: Semaphore,
    refresh: tokio::sync::Mutex<()>,
}
impl Edge {
    async fn refresh(&self) -> Result<()> {
        let _lock = self.refresh.lock().await;
        let current = timeout(Duration::from_secs(4), snapshot(&self.db)).await??;
        self.policy.send_replace(current);
        Ok(())
    }
    async fn exchange(&self, key: &Identity, request: Value) -> Result<Value> {
        let (dev, serial) = key;
        let _permit = self.signing.try_acquire()?;
        let mut tx = self.db.begin().await?;
        let (org,old,expires):(String,String,DateTime<Utc>)=sqlx::query_as(
            "SELECT d.org_id::text,c.issuer_serial,c.expires_at FROM ops.devices d JOIN ops.device_credentials c USING(org_id,device_id)
             WHERE d.device_id=$1 AND d.state='enabled' AND c.identity_epoch=1 AND c.state='active' AND c.expires_at>clock_timestamp()
             AND NOT (SELECT frozen FROM ops.ingest_lease) FOR UPDATE OF d,c").bind(dev).fetch_one(&mut *tx).await?;
        let pending:Option<(String,Vec<u8>,String,DateTime<Utc>)>=sqlx::query_as(
            "SELECT new_serial,request_hash,certificate,expires_at FROM ops.device_renewals WHERE old_serial=$1 AND device_id=$2 AND committed_at IS NULL AND abandoned_at IS NULL AND staged_at>clock_timestamp()-interval '24 hours' FOR UPDATE")
            .bind(&old).bind(dev).fetch_optional(&mut *tx).await?;
        if request == json!({"status":true}) {
            ensure!(*serial == old);
            return Ok(json!({"active":true,"staged":pending.is_some()}));
        }
        ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM ops.auto_updates WHERE org_id=$1 AND device_id=$2 AND phase IN ('trial','accept') UNION ALL SELECT FROM ops.remediation_jobs WHERE org_id=$1 AND device_id=$2 AND ended_at IS NULL)").bind(&org).bind(dev).fetch_one(&mut *tx).await?,"trial in progress");
        let (reply, action, new) = if request == json!({"commit":true}) {
            if *serial == old {
                return Ok(json!({"committed":true}));
            }
            let (expected, _, _, end) = pending.context("no staged leaf")?;
            ensure!(*serial == expected && end > expires);
            let n=sqlx::query("UPDATE ops.device_credentials SET issuer_serial=$1,expires_at=$2,broker_confirmed_at=now() WHERE device_id=$3 AND issuer_serial=$4 AND state='active' AND expires_at>clock_timestamp()")
             .bind(serial).bind(end).bind(dev).bind(&old).execute(&mut *tx).await?;
            ensure!(n.rows_affected() == 1);
            sqlx::query("UPDATE ops.device_renewals SET committed_at=now() WHERE new_serial=$1")
                .bind(serial)
                .execute(&mut *tx)
                .await?;
            (
                json!({"committed":true}),
                "renew_certificate",
                serial.clone(),
            )
        } else {
            ensure!(*serial == old && expires <= Utc::now() + chrono::Duration::days(30));
            let csr = request["csr"].as_str().context("missing csr")?;
            ensure!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----") && csr.len() <= 4096);
            // ECDSA requests may be re-signed on retry. Bind idempotency to the new SPKI.
            let (_, pem) = x509_parser::pem::parse_x509_pem(csr.as_bytes())
                .map_err(|_| anyhow::anyhow!("CSR PEM"))?;
            use x509_parser::prelude::FromDer;
            let (_, x) = x509_parser::certification_request::X509CertificationRequest::from_der(
                &pem.contents,
            )
            .map_err(|_| anyhow::anyhow!("CSR DER"))?;
            let hash = Sha256::digest(x.certification_request_info.subject_pki.raw).to_vec();
            if let Some((_, saved, cert, _)) = pending {
                ensure!(saved == hash);
                return Ok(json!({"certificate":cert}));
            }
            sqlx::query("UPDATE ops.device_renewals SET abandoned_at=now() WHERE old_serial=$1 AND committed_at IS NULL AND abandoned_at IS NULL").bind(&old).execute(&mut *tx).await?;
            let leaf = crate::http::enrollment::renewal(&self.issuer, dev, csr).await?;
            ensure!(leaf.expires_at > expires);
            sqlx::query("INSERT INTO ops.device_renewals(org_id,device_id,identity_epoch,old_serial,new_serial,request_hash,certificate,expires_at) VALUES($1,$2,1,$3,$4,$5,$6,$7)")
                .bind(&org).bind(dev).bind(&old).bind(&leaf.serial).bind(hash).bind(&leaf.certificate).bind(leaf.expires_at).execute(&mut *tx).await?;
            (
                json!({"certificate":leaf.certificate}),
                "stage_certificate",
                leaf.serial,
            )
        };
        sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details) VALUES($1,gen_random_uuid()::text,'device_pki',$2,$3,'ok',gen_random_uuid()::text,$4)")
            .bind(&org).bind(dev).bind(action).bind(json!({"old_serial":old,"new_serial":new,"epoch":1})).execute(&mut *tx).await?;
        tx.commit().await?;
        self.refresh().await?;
        Ok(reply)
    }
    async fn handle(&self, socket: TcpStream) -> Result<()> {
        let mut tls = timeout(Duration::from_secs(8), self.tls.accept(socket)).await??;
        let conn = tls.get_ref().1;
        let key = identity(
            conn.peer_certificates()
                .and_then(|v| v.first())
                .context("no leaf")?,
        )?;
        let _guard = self.active.track(&key.0);
        if conn.alpn_protocol() == Some(ops_protocol::repair::ALPN) {
            ensure!(self.policy.borrow().lookup(&key) == Some(true));
            return timeout(Duration::from_secs(9),async {
                use base64::{engine::general_purpose::STANDARD as B64,Engine};
                let signer=self.update_key.as_ref().context("no permit signer")?;
                let mut line=String::new();
                BufReader::new((&mut tls).take(16384)).read_line(&mut line).await?;
                ensure!(line.ends_with('\n'));
                let q=serde_json::from_str(&line)?;
                let result=crate::http::repair::exchange(&self.db,&key,q).await?;
                ensure!(self.policy.borrow().lookup(&key)==Some(true));
                let payload=serde_json::to_string(&result)?;
                let signed=json!({"signature":B64.encode(signer.sign(payload.as_bytes()).as_ref()),"payload":payload});
                tls.write_all(format!("{signed}\n").as_bytes()).await?;
                tls.shutdown().await?;
                Ok(())
            }).await?;
        }
        if conn.alpn_protocol() == Some(b"ops-update/1") {
            ensure!(self.policy.borrow().lookup(&key) == Some(true));
            return timeout(Duration::from_secs(55),async {
                use base64::{engine::general_purpose::STANDARD as B64,Engine};
                let _guard=self.updates.try_acquire()?;
                let signer=self.update_key.as_ref().context("automatic updates disabled")?;
                let mut line=String::new();
                BufReader::new((&mut tls).take(4096)).read_line(&mut line).await?;
                ensure!(line.ends_with('\n'));
                let q:crate::update::Request=serde_json::from_str(&line)?;
                let (result,bytes)=crate::update::exchange(&self.db,&key,&q).await?;
                let payload=json!({"nonce":q.nonce,"action":q.action,"job":q.job,"device":key.0,"issued":Utc::now().timestamp(),"size":bytes.len(),"result":result}).to_string();
                let envelope=json!({"signature":B64.encode(signer.sign(payload.as_bytes()).as_ref()),"payload":payload});
                tls.write_all(format!("{envelope}\n").as_bytes()).await?;
                for chunk in bytes.chunks(65536){
                    ensure!(self.policy.borrow().lookup(&key)==Some(true));
                    tls.write_all(chunk).await?;
                }
                tls.shutdown().await?;
                Ok(())
            }).await?;
        }
        if conn.alpn_protocol() == Some(PROTOCOL) {
            return timeout(Duration::from_secs(10), async {
                let mut line = String::new();
                BufReader::new((&mut tls).take(8192))
                    .read_line(&mut line)
                    .await?;
                ensure!(line.ends_with('\n'));
                let reply = self.exchange(&key, serde_json::from_str(&line)?).await?;
                tls.write_all(format!("{reply}\n").as_bytes()).await?;
                tls.shutdown().await?;
                Ok(())
            })
            .await?;
        }
        let mut policy = self.policy.subscribe();
        ensure!(policy.borrow().lookup(&key) == Some(true));
        let header = timeout(Duration::from_secs(6), connect_header(&mut tls, &key.0)).await??;
        ensure!(policy.borrow().lookup(&key) == Some(true));
        let mut broker = UnixStream::connect(&self.broker).await?;
        broker.write_all(&header).await?;
        let forwarding = tokio::io::copy_bidirectional(&mut tls, &mut broker);
        tokio::pin!(forwarding);
        loop {
            tokio::select! {
                _=&mut forwarding=>return Ok(()),
                state=policy.changed()=>{state?;},
                _=tokio::time::sleep(Duration::from_secs(2))=>{}
            }
            if policy.borrow().lookup(&key) != Some(true) {
                println!("credential no longer active, closing MQTT for {}", key.0);
                return Ok(());
            }
        }
    }
}
fn matches_connect(packet: &[u8], dev: &str) -> bool {
    if packet.len() < 13 || &packet[..7] != b"\0\x04MQTT\x05" || packet[7] & 0xc3 != 2 {
        return false;
    }
    let mut end = 10;
    let mut len = 0usize;
    for shift in [0, 7, 14, 21] {
        let Some(&b) = packet.get(end) else {
            return false;
        };
        len += usize::from(b & 127) << shift;
        end += 1;
        if b & 128 == 0 {
            end += len;
            return packet.get(end..end + 2) == Some(&(dev.len() as u16).to_be_bytes())
                && packet.get(end + 2..end + 2 + dev.len()) == Some(dev.as_bytes());
        }
    }
    false
}
async fn connect_header(tls: &mut TlsStream<TcpStream>, dev: &str) -> Result<Vec<u8>> {
    let mut header = vec![tls.read_u8().await?];
    ensure!(header[0] == 0x10);
    let mut size = 0usize;
    for shift in [0, 7] {
        let b = tls.read_u8().await?;
        header.push(b);
        size += usize::from(b & 127) << shift;
        if b & 128 == 0 {
            ensure!((13..=8192).contains(&size));
            let start = header.len();
            header.resize(start + size, 0);
            tls.read_exact(&mut header[start..]).await?;
            ensure!(matches_connect(&header[start..], dev));
            return Ok(header);
        }
    }
    anyhow::bail!("invalid CONNECT")
}
#[allow(deprecated)] // Match the workspace TLS provider used by MQTT.
pub async fn run(db: PgPool) -> Result<()> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(required("OPS_DEVICE_CA")?)?)?;
    let (policy, rx) = watch::channel(snapshot(&db).await?);
    let gate = LiveVerifier {
        base: WebPkiClientVerifier::builder_with_provider(
            roots.into(),
            rustls::crypto::ring::default_provider().into(),
        )
        .build()?,
        policy: rx,
    };
    let mut cfg =
        ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(Arc::new(gate))
            .with_single_cert(
                vec![CertificateDer::from_pem_file(required("OPS_EDGE_CERT")?)?],
                PrivateKeyDer::from_pem_file(required("OPS_EDGE_KEY")?)?,
            )?;
    cfg.alpn_protocols = vec![PROTOCOL.to_vec(), b"mqtt".to_vec()];
    let update_key = std::env::var_os("OPS_UPDATE_SIGNER")
        .map(|path| -> Result<_> {
            required("OPS_RELEASE_PUBLIC_KEY")?;
            ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&std::fs::read(path)?)
                .map_err(|_| anyhow::anyhow!("bad update key"))
        })
        .transpose()?;
    if update_key.is_some() {
        cfg.alpn_protocols.insert(0, b"ops-update/1".to_vec());
        cfg.alpn_protocols.push(ops_protocol::repair::ALPN.to_vec());
    }
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let edge = Arc::new(Edge {
        active: Default::default(),
        proof: drain::signer()?,
        legacy: std::env::var_os("OPS_EDGE_LEGACY").map(PathBuf::from),
        db,
        broker: required("OPS_EDGE_SOCKET")?.into(),
        issuer: required("OPS_ISSUER_SOCKET")?.into(),
        tls: TlsAcceptor::from(Arc::new(cfg)),
        policy,
        updates: Semaphore::new(2),
        update_key,
        signing: Semaphore::new(3),
        refresh: Default::default(),
    });
    let addr = required("OPS_EDGE_LISTEN")?.parse::<std::net::SocketAddr>()?;
    ensure!(addr.ip().is_loopback());
    let listener = TcpListener::bind(addr).await?;
    let worker = edge.clone();
    let permits = Arc::new(Semaphore::new(160));
    let updater = async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if worker.refresh().await.is_err() {
                eprintln!("device policy refresh failed");
            } else if !matches!(
                timeout(Duration::from_secs(2), worker.confirm_drained()).await,
                Ok(Ok(()))
            ) {
                eprintln!("broker evidence pending");
            }
        }
    };
    let serve = async move {
        loop {
            let (stream, _) = listener.accept().await?;
            if let Ok(p) = permits.clone().try_acquire_owned() {
                let e = edge.clone();
                tokio::spawn(async move {
                    let _p = p;
                    let _ = e.handle(stream).await;
                });
            }
        }
    };
    tokio::select! {r=serve=>r,_=updater=>anyhow::bail!("policy loop stopped")}
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bind_mqtt_to_cert() {
        let packet = b"\0\x04MQTT\x05\x02\0\x0f\x00\x00\x03abc";
        assert!(matches_connect(packet, "abc"));
        assert!(!matches_connect(packet, "abd"));
        for n in 0..packet.len() {
            assert!(!matches_connect(&packet[..n], "abc"));
        }
        let mut bad = *packet;
        bad[7] = 0x82;
        assert!(!matches_connect(&bad, "abc"));
    }
}
