//! One-shot maintenance process. The protected copy of this binary is never
//! replaced by a rollout. No service name, path or program argument is on the wire.
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use ops_mqtt::{id, required};
use ops_protocol::{valid_id, DeploymentProfile};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::Command,
    thread::sleep,
    time::{Duration, Instant},
};

const MAX: u64 = 32 * 1024 * 1024;
const PUBLIC: &[u8] = include_bytes!("../../../deploy/trust/installer.der");
const STATE: &str = "update/status.json";
#[cfg(unix)]
const BIN: &str = "ops-agent";
#[cfg(windows)]
const BIN: &str = "ops-agent.exe";
fn target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux_x86_64",
        ("linux", "aarch64") => "linux_arm64",
        ("windows", "x86_64") => "windows_x86_64",
        _ => "unsupported",
    }
}
#[derive(Deserialize, Serialize)]
struct Artifact {
    version: String,
    hash: String,
    signature: String,
}
#[derive(Deserialize, Serialize)]
struct Stage {
    job: String,
    source: String,
    old: Artifact,
    new: Artifact,
}
#[derive(Deserialize, Serialize)]
struct Permit {
    profile: DeploymentProfile,
    restore: DeploymentProfile,
    until: i64,
    hash: String,
}
#[derive(Deserialize, Serialize)]
struct State {
    phase: String,
    stage: Stage,
    permit: Option<Permit>,
}
impl State {
    fn save(&mut self, phase: &str) -> Result<()> {
        self.phase = phase.into();
        replace(STATE, &serde_json::to_vec(self)?, false)
    }
    fn permit(&self) -> Result<&Permit> {
        self.permit.as_ref().context("missing permit")
    }
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn verify(der: &[u8], message: &[u8], sig: &str) -> Result<()> {
    ensure!(der.len() == 44 && der[..12] == PUBLIC[..12]);
    UnparsedPublicKey::new(&ED25519, &der[12..])
        .verify(message, &B64.decode(sig)?)
        .map_err(|_| anyhow::anyhow!("invalid update signature"))
}
impl Artifact {
    fn verify(&self, b: &[u8]) -> Result<()> {
        ensure!(!b.is_empty() && b.len() as u64 <= MAX && digest(b) == self.hash);
        ensure!(
            self.version.split('.').count() == 3
                && self
                    .version
                    .split('.')
                    .all(|v| v.parse::<u32>().is_ok_and(|n| n.to_string() == v))
        );
        verify(
            PUBLIC,
            format!(
                "remote-ops-v1\n{}\n{}\n{}\n",
                target(),
                self.version,
                self.hash
            )
            .as_bytes(),
            &self.signature,
        )
    }
    fn read(&self, path: &str) -> Result<Vec<u8>> {
        let bytes = read(path, MAX)?;
        self.verify(&bytes)?;
        Ok(bytes)
    }
}
fn read(path: &str, max: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file() && meta.len() <= max);
    Ok(fs::read(path)?)
}
fn sync(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(windows)]
    let _ = dir;
    Ok(())
}
fn replace(path: &str, data: &[u8], executable: bool) -> Result<()> {
    let tmp = "update/writing";
    let mut f = File::create(tmp)?;
    f.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(if executable {
            0o755
        } else {
            0o644
        }))?;
    }
    #[cfg(windows)]
    let _ = executable;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)?;
    sync(Path::new("update"))?;
    sync(Path::new("."))
}
pub fn journal() -> Result<String> {
    let device = required("OPS_DEVICE_ID")?;
    ensure!(valid_id(&device));
    let p = Path::new(&required("OPS_STATE_DIR")?)
        .join(&device)
        .join("1/telemetry.sqlite3");
    ensure!(fs::symlink_metadata(&p)?.is_file());
    let db = rusqlite::Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.pragma_update(None, "trusted_schema", false)?;
    let current: String = db.query_row(
        "SELECT deployment FROM state WHERE singleton=1 AND device=?1",
        [device],
        |r| r.get(0),
    )?;
    ensure!(valid_id(&current));
    Ok(current)
}
#[cfg(unix)]
fn local() -> Result<String> {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    let state = fs::metadata(required("OPS_STATE_DIR")?)?;
    ensure!(state.uid() != 0);
    let out = Command::new(std::env::current_exe()?)
        .arg("--local-deployment")
        .gid(state.gid())
        .uid(state.uid())
        .output()?;
    ensure!(out.status.success(), "cannot read local journal");
    let d = String::from_utf8(out.stdout)?.trim().to_string();
    ensure!(valid_id(&d));
    Ok(d)
}
#[cfg(windows)]
fn local() -> Result<String> {
    journal()
}
#[cfg(unix)]
fn service(start: bool) -> Result<()> {
    let mut c = Command::new("systemctl");
    c.args([
        if start { "start" } else { "stop" },
        "remote-ops-agent.service",
    ]);
    ensure!(c.status()?.success(), "service transition failed");
    Ok(())
}
#[cfg(windows)]
fn service(start: bool) -> Result<()> {
    let command = if start {
        r#"$p='HKLM:\SYSTEM\CurrentControlSet\Services\RemoteOpsAgent';$e=@((Get-ItemProperty $p).Environment|Where-Object {$_ -notlike 'OPS_PROFILE_FILE=*'});$e+='OPS_PROFILE_FILE='+[IO.Path]::GetFullPath('update\profile.json');Set-ItemProperty $p Environment $e;Start-Service RemoteOpsAgent"#
    } else {
        "Stop-Service RemoteOpsAgent; (Get-Service RemoteOpsAgent).WaitForStatus('Stopped',[timespan]::FromSeconds(25))"
    };
    ensure!(
        Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("$ErrorActionPreference='Stop';{command}")
            ])
            .status()?
            .success()
    );
    Ok(())
}
fn switch(profile: &DeploymentProfile, bytes: &[u8]) -> Result<()> {
    replace("update/profile.json", &serde_json::to_vec(profile)?, false)?;
    #[cfg(unix)]
    replace(
        "update/managed.env",
        b"OPS_PROFILE_FILE=update/profile.json\n",
        false,
    )?;
    replace(BIN, bytes, true)
}
fn call(action: &str, job: &str, source: &str, hash: &str) -> Result<(Value, Vec<u8>)> {
    let device = required("OPS_DEVICE_ID")?;
    let nonce = id();
    let body = json!({"nonce":nonce,"action":action,"job":job,"source":source,"hash":hash,"updater":env!("CARGO_PKG_VERSION"),"target":target(),"free":if action=="poll"{available()?}else{0}});
    let mut tls = super::renewal::update_channel()?;
    writeln!(tls, "{body}")?;
    tls.flush()?;
    let mut input = BufReader::new(tls);
    let mut line = String::new();
    (&mut input).take(16384).read_line(&mut line)?;
    ensure!(line.ends_with('\n'));
    let envelope: Value = serde_json::from_str(&line)?;
    let payload = envelope["payload"].as_str().context("no signed response")?;
    verify(
        &read("update/permit.der", 44)?,
        payload.as_bytes(),
        envelope["signature"].as_str().context("no signature")?,
    )?;
    let msg: Value = serde_json::from_str(payload)?;
    ensure!(
        msg["device"] == device
            && msg["nonce"] == nonce
            && msg["action"] == action
            && msg["job"] == job
            && msg["issued"]
                .as_i64()
                .is_some_and(|t| t.abs_diff(Utc::now().timestamp()) <= 60),
        "expired or unrelated reply"
    );
    let size = msg["size"].as_u64().context("no size")?;
    ensure!(size <= MAX);
    let mut bytes = vec![0; size as usize];
    input.read_exact(&mut bytes)?;
    Ok((msg["result"].clone(), bytes))
}
fn available() -> Result<u64> {
    let here = std::env::current_dir()?;
    Ok(sysinfo::Disks::new_with_refreshed_list()
        .iter()
        .filter(|disk| here.starts_with(disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())
        .map_or(0, |disk| disk.available_space()))
}
fn poll() -> Result<Option<State>> {
    let source = local()?;
    let old = read(BIN, MAX)?;
    let hash = digest(&old);
    let (reply, bytes) = call("poll", "", &source, &hash)?;
    if reply["status"] == "idle" {
        return Ok(None);
    }
    let stage: Stage = serde_json::from_value(reply["stage"].clone())?;
    ensure!(valid_id(&stage.job) && stage.source == source && stage.old.hash == hash);
    let mut st = State {
        phase: String::new(),
        stage,
        permit: None,
    };
    let prepare = || -> Result<()> {
        ensure!(
            available()? > 2 * (old.len() + bytes.len()) as u64 + 16 * 1024 * 1024,
            "insufficient free space"
        );
        st.stage.old.verify(&old)?;
        st.stage.new.verify(&bytes)?;
        replace("update/previous", &old, false)?;
        replace("update/candidate", &bytes, false)?;
        st.stage.new.read("update/candidate")?;
        st.stage.old.read("update/previous")?;
        Ok(())
    };
    if let Err(e) = prepare() {
        st.save("rejected")?;
        let _ = report(&st);
        return Err(e);
    }
    st.save("armed")?;
    Ok(Some(st))
}
fn report(st: &State) -> Result<()> {
    let (source, artifact) = match st.phase.as_str() {
        "committed" => (&st.permit()?.profile.deployment_id, &st.stage.new),
        "restored" => (&st.permit()?.restore.deployment_id, &st.stage.old),
        _ => (&st.stage.source, &st.stage.old),
    };
    ensure!(digest(&read(BIN, MAX)?) == artifact.hash);
    let (r, _) = call(&st.phase, &st.stage.job, source, &artifact.hash)?;
    ensure!(r["status"] == "ack", "report not confirmed");
    clear()
}
fn clear() -> Result<()> {
    fs::remove_file(STATE)?;
    sync(Path::new("update"))
}
// A legacy collector can only hand off closed windows. Keep it running through
// its first post-boundary five-second tick. In the opposite direction stop just
// after the boundary so the new collector seals both series on SIGTERM/SCM stop.
// Wait *before* asking for a permit: the server rechecks the maintenance window
// and all authorizations, and recovery never waits for a sampling boundary.
fn transition_delay(from: &str, to: &str, now_ms: i64) -> Duration {
    let checkpoint = |v: &str| {
        let mut parts = v.split('.').map(|s| s.parse::<u32>().unwrap_or(0));
        std::array::from_fn::<_, 3, _>(|_| parts.next().unwrap_or(0)) >= [0, 2, 5]
    };
    let offset = match (checkpoint(from), checkpoint(to)) {
        (false, true) => 5500,
        (true, false) => 0,
        _ => return Duration::ZERO,
    };
    Duration::from_millis((offset - now_ms.rem_euclid(60000)).rem_euclid(60000) as u64)
}
fn arm(st: &mut State) -> Result<()> {
    let s = &st.stage;
    s.old.read(BIN)?;
    s.old.read("update/previous")?;
    s.new.read("update/candidate")?;
    sleep(transition_delay(
        &s.old.version,
        &s.new.version,
        Utc::now().timestamp_millis(),
    ));
    ensure!(local()? == s.source);
    ensure!(
        available()? > MAX + 16 * 1024 * 1024,
        "insufficient free space"
    );
    let (reply, _) = call("ready", &s.job, &s.source, &s.old.hash)?;
    if reply["status"] == "cancel" {
        return clear();
    }
    if reply["status"] == "wait" {
        return Ok(());
    }
    let p: Permit = serde_json::from_value(reply["permit"].clone())?;
    let dev = required("OPS_DEVICE_ID")?;
    p.profile.validate(&dev, target(), &s.new.version)?;
    p.restore.validate(&dev, target(), &s.old.version)?;
    ensure!(
        p.hash == s.new.hash
            && p.profile.previous_deployment == s.source
            && p.restore.previous_deployment == p.profile.deployment_id
            && p.restore.operation_id == p.profile.operation_id
            && p.restore.deployment_id != s.source
    );
    st.permit = Some(p);
    st.save("trial")?;
    if reply["status"] == "start" && trial(st).is_ok() {
        st.save("committed")?;
        return report(st);
    }
    let outcome = restore(st, false);
    if outcome.is_err() && st.phase == "restoring" {
        let _ = call("blocked", &st.stage.job, "", "");
    }
    outcome
}
fn trial(st: &State) -> Result<()> {
    let p = st.permit()?;
    let now = Utc::now().timestamp();
    ensure!(p.until > now + 20 && p.until <= now + 1860);
    let end = Instant::now() + Duration::from_secs((p.until - now) as u64);
    service(false)?;
    ensure!(local()? == st.stage.source);
    switch(&p.profile, &st.stage.new.read("update/candidate")?)?;
    service(true)?;
    while Instant::now() < end && Utc::now().timestamp() < p.until {
        sleep(Duration::from_secs(4));
        if let Ok((r, _)) = call(
            "health",
            &st.stage.job,
            &p.profile.deployment_id,
            &st.stage.new.hash,
        ) {
            if r["status"] == "accept" {
                ensure!(
                    Instant::now() < end
                        && Utc::now().timestamp() < p.until
                        && local()? == p.profile.deployment_id
                );
                st.stage.new.read(BIN)?;
                return Ok(());
            }
            if r["status"] == "revert" {
                break;
            }
        }
    }
    bail!("trial not accepted")
}
fn restore(st: &mut State, boot: bool) -> Result<()> {
    st.save("restoring")?;
    let old = st.stage.old.read("update/previous")?;
    if !boot {
        service(false)?;
    }
    let actual = local()?;
    let mut p: Permit = serde_json::from_value(json!(st.permit()?))?;
    if actual == st.stage.source {
        p.restore.previous_deployment = actual.clone();
    } else {
        ensure!(
            actual == p.profile.deployment_id || actual == p.restore.deployment_id,
            "unknown predecessor"
        );
    }
    if actual != p.restore.deployment_id {
        switch(&p.restore, &old)?;
    } else {
        st.stage.old.read(BIN)?;
    }
    if !boot {
        service(true)?;
    }
    st.save("restored")?;
    if boot {
        Ok(())
    } else {
        report(st)
    }
}
pub fn run(boot: bool) -> Result<()> {
    ensure!(target() != "unsupported" && required("OPS_IDENTITY_EPOCH")? == "1");
    ensure!(fs::symlink_metadata("update")?.is_dir());
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open("update/lock")?;
    lock.try_lock()?;
    let mut st: State = if Path::new(STATE).try_exists()? {
        serde_json::from_slice(&read(STATE, 16384)?)?
    } else if boot {
        return Ok(());
    } else if let Some(st) = poll()? {
        st
    } else {
        return Ok(());
    };
    match st.phase.as_str() {
        "trial" | "restoring" => {
            if let Err(e) = restore(&mut st, boot) {
                if !boot && st.phase == "restoring" {
                    let _ = call("blocked", &st.stage.job, "", "");
                }
                return Err(e);
            }
            Ok(())
        }
        _ if boot => Ok(()),
        "armed" => arm(&mut st),
        "restored" | "committed" | "rejected" => report(&st),
        _ => bail!("unknown maintenance phase"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    fn legacy_handoff_waits_only_before_a_planned_switch() {
        assert_eq!(
            transition_delay("0.2.4", "0.2.5", 59000),
            Duration::from_millis(6500)
        );
        assert_eq!(
            transition_delay("0.2.10", "0.2.4", 59000),
            Duration::from_secs(1)
        );
        assert_eq!(transition_delay("0.2.5", "0.2.6", 1234), Duration::ZERO);
        assert_eq!(transition_delay("0.2.4", "0.2.2", 1234), Duration::ZERO);
    }
    #[test]
    fn wrong_signers_and_changed_payloads_are_rejected() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
        let mut der = PUBLIC[..12].to_vec();
        der.extend_from_slice(key.public_key().as_ref());
        let message = b"approved-device-A";
        let sig = B64.encode(key.sign(message).as_ref());
        assert!(verify(&der, message, &sig).is_ok());
        assert!(verify(PUBLIC, message, &sig).is_err());
        assert!(verify(&der, b"approved-device-B", &sig).is_err());
        assert!(verify(&der[..43], message, &sig).is_err());
        let bad = Artifact {
            version: "0.2.4".into(),
            hash: digest(message),
            signature: sig,
        };
        assert!(bad.verify(message).is_err());
        assert!(bad.verify(b"altered").is_err());
    }
}
