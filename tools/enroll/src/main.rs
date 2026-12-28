//! One-shot, local enrollment. Only ops-agent runs as a service.
use anyhow::{bail, ensure, Context, Result};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct Request {
    csr: String,
    recovery: String,
    target: String,
}
#[derive(Deserialize)]
struct Credentials {
    device_id: String,
    deployment_id: String,
    target: String,
    version: String,
    mqtt_host: String,
    mqtt_port: u16,
    certificate: String,
    ca: String,
}

fn target() -> Result<&'static str> {
    Ok(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux_x86_64",
        ("linux", "aarch64") => "linux_arm64",
        ("windows", "x86_64") => "windows_x86_64",
        _ => bail!("unsupported platform"),
    })
}
fn write(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(path)?;
    f.write_all(contents)?;
    f.sync_all()?;
    Ok(())
}
fn save(dir: &Path, name: &str, contents: &[u8]) -> Result<()> {
    let dest = dir.join(name);
    if dest.exists() {
        ensure!(
            fs::read(dest)? == contents,
            "refusing to overwrite existing {name}"
        );
    } else {
        let tmp = dir.join(Uuid::new_v4().simple().to_string());
        write(&tmp, contents)?;
        fs::rename(tmp, dest)?;
    }
    Ok(())
}
fn pending(dir: &Path) -> Result<(KeyPair, Request, bool)> {
    let keyfile = dir.join("client.key");
    let path = dir.join("pending.json");
    let key = if keyfile.exists() {
        KeyPair::from_pem(&fs::read_to_string(&keyfile)?)?
    } else {
        ensure!(
            !path.exists(),
            "pending activation is missing its private key"
        );
        let key = KeyPair::generate()?;
        save(dir, "client.key", key.serialize_pem().as_bytes())?;
        key
    };
    if path.exists() {
        let request: Request = serde_json::from_slice(&fs::read(path)?)?;
        ensure!(request.target == target()?, "wrong platform");
        return Ok((key, request, true));
    }
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    let request = Request {
        csr: params.serialize_request(&key)?.pem()?,
        recovery: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        target: target()?.to_string(),
    };
    save(dir, "pending.json", &serde_json::to_vec(&request)?)?;
    Ok((key, request, false))
}
async fn post(
    client: &Client,
    origin: &str,
    request: &Request,
    code: Option<&str>,
) -> Result<Option<Credentials>> {
    let base = format!("{origin}/api/v1/enrollment");
    let req = match code {
        Some(code) => client
            .post(format!("{base}/redeem"))
            .json(&serde_json::json!({"code":code,"request":request})),
        None => client.post(format!("{base}/recover")).json(request),
    };
    let resp=req.send().await.context("HTTPS failed. Check network, clock and server certificate. Re-run this installer to resume.")?;
    match resp.status() {
        StatusCode::OK => Ok(Some(resp.json().await?)),
        StatusCode::UNAUTHORIZED if code.is_none() => Ok(None),
        StatusCode::UNAUTHORIZED => bail!(
            "Invalid, expired or used code, changed device or wrong platform. Check the console."
        ),
        StatusCode::TOO_MANY_REQUESTS => bail!("Rate limited. Wait a minute and retry."),
        status => bail!("Activation returned {status}. Keep the installation directory and retry."),
    }
}
fn normalize(code: &str) -> Result<String> {
    let s = code.trim().replace(['-', ' '], "").to_ascii_lowercase();
    ensure!(
        s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid activation code format"
    );
    Ok(s)
}
fn install(dir: &Path, key: &KeyPair, c: Credentials, version: &str) -> Result<()> {
    let id = c.device_id.strip_prefix("dev_").unwrap_or("");
    ensure!(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    ensure!(
        c.target == target()? && c.version == version,
        "installer version or platform mismatch"
    );
    ensure!(
        c.deployment_id.len() <= 64
            && !c.deployment_id.is_empty()
            && c.deployment_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    );
    ensure!(
        c.mqtt_port > 0
            && !c.mqtt_host.is_empty()
            && c.mqtt_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    );
    let (_, pem) = x509_parser::pem::parse_x509_pem(c.certificate.as_bytes())?;
    let cert = pem.parse_x509()?;
    ensure!(
        cert.public_key().raw == key.public_key_der() && cert.validity().is_valid(),
        "certificate mismatch or invalid clock"
    );
    ensure!(
        cert.subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            == Some(c.device_id.as_str())
    );
    let (_, ca) = x509_parser::pem::parse_x509_pem(c.ca.as_bytes())?;
    ensure!(ca.parse_x509()?.is_ca());
    save(dir, "ca.crt", c.ca.as_bytes())?;
    save(dir, "client.crt", c.certificate.as_bytes())?;
    let env=format!("OPS_DEVICE_ID={}\nOPS_DEPLOYMENT_ID={}\nOPS_IDENTITY_EPOCH=1\nMQTT_HOST={}\nMQTT_PORT={}\nOPS_STATE_DIR={}\nMQTT_CA={}\nMQTT_CERT={}\nMQTT_KEY={}\nOPS_PROBE_INTERVAL_SECS=30\nOPS_AUTO_RENEW=1\n",
        c.device_id,c.deployment_id,c.mqtt_host,c.mqtt_port,dir.join("state").display(),dir.join("ca.crt").display(),dir.join("client.crt").display(),dir.join("client.key").display());
    save(dir, "agent.env", env.as_bytes())?;
    fs::remove_file(dir.join("pending.json"))?;
    println!(
        "Enrolled {}. Broker {}:{}",
        c.device_id, c.mqtt_host, c.mqtt_port
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--verify" {
        return verify_files();
    }
    ensure!(
        args.len() == 4,
        "usage: ops-enroll HTTPS_ORIGIN PRIVATE_DIR AGENT_VERSION (activation code on stdin)"
    );
    let origin = &args[1];
    let url = reqwest::Url::parse(origin)?;
    ensure!(
        url.scheme() == "https" && url.origin().ascii_serialization() == *origin,
        "HTTPS origin required"
    );
    let dir = PathBuf::from(&args[2]);
    ensure!(
        dir.is_absolute() && dir.is_dir() && !dir.is_symlink() && !dir.join("agent.env").exists(),
        "Choose an empty, private installation directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            dir.metadata()?.permissions().mode() & 0o077 == 0
                && args[2]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_/.".contains(&b)),
            "Expected a private 0700 path without spaces"
        );
    }
    let (key, request, retry) = pending(&dir)?;
    let client = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(18))
        .build()?;
    if retry {
        if let Some(c) = post(&client, origin, &request, None).await? {
            return install(&dir, &key, c, &args[3]);
        }
    }
    let mut raw = String::new();
    io::stdin().read_line(&mut raw)?;
    let code = normalize(&raw)?;
    let c = post(&client, origin, &request, Some(&code))
        .await?
        .context("activation failed")?;
    install(&dir, &key, c, &args[3])
}
fn verify_files() -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    use sha2::{Digest, Sha256};
    let pin = include_bytes!("../../../deploy/trust/installer.der");
    let data = fs::read("contents.json")?;
    ensure!(data.len() < 4096);
    UnparsedPublicKey::new(&ED25519, &pin[12..])
        .verify(&data, &fs::read("contents.sig")?)
        .map_err(|_| anyhow::anyhow!("invalid installer signature"))?;
    let contents: serde_json::Value = serde_json::from_slice(&data)?;
    ensure!(contents["target"] == target()?);
    let hashes = contents["sha256"]
        .as_object()
        .context("missing signed hashes")?;
    let names: &[&str] = if cfg!(windows) {
        &[
            "ops-agent.exe",
            "ops-enroll.exe",
            "install.cmd",
            "install.ps1",
            "README.txt",
        ]
    } else {
        &["ops-agent", "ops-enroll", "install.sh", "README.txt"]
    };
    ensure!(hashes.len() == names.len());
    for name in names {
        let p = Path::new(name);
        ensure!(!p.is_symlink() && p.is_file() && p.metadata()?.len() < 64 * 1024 * 1024);
        let actual = format!("{:x}", Sha256::digest(fs::read(p)?));
        ensure!(
            hashes.get(*name).and_then(|v| v.as_str()) == Some(&actual),
            "invalid signed file {name}"
        );
    }
    println!("Ed25519 installer verified");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_input() {
        assert!(normalize(" A2345678-90ABCDEF-12345678-90abcdef\n").is_ok());
        assert!(normalize("x2345678-90abcDef-12345678-90abcdef").is_err());
        assert!(normalize("1234").is_err());
    }
}
