//! Leaf renewal over the existing mTLS port. No trusted clock override or force-renew option.
use anyhow::{bail, ensure, Context, Result};
use ops_mqtt::{required, Broker};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    time::Duration,
};

const PROTOCOL: &[u8] = b"ops-renew/1";
const LEAD: i64 = 30 * 86400;
pub fn enabled() -> bool {
    std::env::var("OPS_AUTO_RENEW").as_deref() == Ok("1")
}
fn directory() -> Result<PathBuf> {
    let device = required("OPS_DEVICE_ID")?;
    ensure!(ops_protocol::valid_id(&device) && required("OPS_IDENTITY_EPOCH")? == "1");
    Ok(PathBuf::from(required("OPS_STATE_DIR")?)
        .join(device)
        .join("renewals"))
}
struct Pair {
    cert: Vec<u8>,
    key: Vec<u8>,
    expires: i64,
}
impl Pair {
    fn read(cert: Vec<u8>, key: Vec<u8>) -> Result<Self> {
        let (_, pem) = x509_parser::pem::parse_x509_pem(&cert)
            .map_err(|_| anyhow::anyhow!("bad certificate encoding"))?;
        let x = pem.parse_x509()?;
        let device = required("OPS_DEVICE_ID")?;
        ensure!(
            x.subject()
                .iter_common_name()
                .next()
                .and_then(|n| n.as_str().ok())
                == Some(device.as_str()),
            "unexpected identity"
        );
        let expires = x.validity().not_after.timestamp();
        let parsed = KeyPair::from_pem(std::str::from_utf8(&key)?)?;
        ensure!(
            x.public_key().raw == parsed.public_key_der(),
            "identity mismatch"
        );
        Ok(Self { cert, key, expires })
    }
    fn load(path: &Path) -> Result<Self> {
        ensure!(!path.is_symlink() && path.metadata()?.len() < 16384);
        let (cert, key): (Vec<u8>, Vec<u8>) = serde_json::from_slice(&fs::read(path)?)?;
        Self::read(cert, key)
    }
    #[allow(deprecated)] // Use the workspace ring provider on all supported targets.
    fn connect(&self, protocol: &[u8]) -> Result<StreamOwned<ClientConnection, TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(required("MQTT_CA")?)?)?;
        let mut cfg =
            ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(&self.cert)?],
                    PrivateKeyDer::from_pem_slice(&self.key)?,
                )?;
        cfg.alpn_protocols = vec![protocol.to_vec()];
        let host = required("MQTT_HOST")?;
        let port = required("MQTT_PORT")?.parse::<u16>()?;
        let timeout = Duration::from_secs(10);
        let socket = (host.as_str(), port)
            .to_socket_addrs()?
            .take(4)
            .find_map(|a| TcpStream::connect_timeout(&a, timeout).ok())
            .context("cannot reach credential service")?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        let mut tls =
            StreamOwned::new(ClientConnection::new(cfg.into(), host.try_into()?)?, socket);
        tls.conn.complete_io(&mut tls.sock)?;
        ensure!(tls.conn.alpn_protocol() == Some(protocol), "wrong endpoint");
        Ok(tls)
    }
    fn call(&self, body: &serde_json::Value) -> Result<serde_json::Value> {
        let mut tls = self.connect(PROTOCOL)?;
        writeln!(tls, "{body}")?;
        tls.flush()?;
        let mut data = String::new();
        BufReader::new(tls.take(8192)).read_line(&mut data)?;
        ensure!(data.ends_with('\n'));
        Ok(serde_json::from_str(&data)?)
    }
}
fn active(dir: &Path) -> Result<Pair> {
    let mut pair = Pair::read(
        fs::read(required("MQTT_CERT")?)?,
        fs::read(required("MQTT_KEY")?)?,
    )?;
    if dir.exists() {
        for file in fs::read_dir(dir)? {
            let p = file?.path();
            if p.extension().and_then(|s| s.to_str()) == Some("active") {
                let prev = Pair::load(&p)?;
                if prev.expires > pair.expires {
                    pair = prev;
                }
            }
        }
    }
    Ok(pair)
}
pub fn broker() -> Result<Broker> {
    if !enabled() {
        return Broker::load();
    }
    let p = active(&directory()?)?;
    Broker::with_identity(p.cert, p.key)
}
fn store(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{}.tmp", ops_mqtt::id()));
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, dir.join(name))?;
    sync(dir)
}
fn sync(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
pub fn check() -> Result<bool> {
    ensure!(enabled(), "automatic renewal not configured");
    let dir = directory()?;
    let old = active(&dir)?;
    let next = dir.join("staged");
    let now = chrono::Utc::now().timestamp();
    if old.expires - now > LEAD && !next.exists() {
        return Ok(false);
    }
    fs::create_dir_all(&dir)?;
    ensure!(!dir.is_symlink());
    let key_file = dir.join("next.key");
    if !next.exists() {
        if !key_file.exists() {
            store(
                &dir,
                "next.key",
                KeyPair::generate()?.serialize_pem().as_bytes(),
            )?;
        }
        ensure!(!key_file.is_symlink());
        let key = fs::read(&key_file)?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name = DistinguishedName::new();
        let csr = params
            .serialize_request(&KeyPair::from_pem(std::str::from_utf8(&key)?)?)?
            .pem()?;
        let reply = old.call(&serde_json::json!({"csr":csr}))?;
        let cert = reply["certificate"]
            .as_str()
            .context("renewal refused")?
            .as_bytes()
            .to_vec();
        let p = Pair::read(cert, key)?;
        ensure!(p.expires > old.expires && p.expires > now + LEAD);
        store(&dir, "staged", &serde_json::to_vec(&(p.cert, p.key))?)?;
    }
    let candidate = Pair::load(&next)?;
    ensure!(candidate.expires > old.expires);
    // The durable staged file also survives a lost response to commit. Never discard
    // it solely because the network is down, since the old serial may be retired.
    let ack = candidate.call(&serde_json::json!({"commit":true}));
    if !matches!(&ack,Ok(v) if v["committed"]==true) {
        if next.metadata()?.modified()?.elapsed().unwrap_or_default() > Duration::from_secs(86400)
            && old
                .call(&serde_json::json!({"status":true}))
                .is_ok_and(|v| v["active"] == true && v["staged"] == false)
        {
            fs::remove_file(next)?;
        }
        bail!("awaiting confirmation of staged identity")
    }
    fs::rename(next, dir.join(format!("{}.active", candidate.expires)))?;
    sync(&dir)?;
    let _ = fs::remove_file(key_file);
    println!("device certificate renewed");
    Ok(true)
}

pub fn signal_host() -> Result<()> {
    let state = PathBuf::from(required("OPS_STATE_DIR")?);
    let expires = active(&directory()?)?.expires.to_string();
    store(&state, "host-renewal.ready", expires.as_bytes())
}

pub(super) fn update_channel() -> Result<StreamOwned<ClientConnection, TcpStream>> {
    active(&directory()?)?.connect(b"ops-update/1")
}

pub(super) fn repair_channel() -> Result<StreamOwned<ClientConnection, TcpStream>> {
    active(&directory()?)?.connect(ops_protocol::repair::ALPN)
}
