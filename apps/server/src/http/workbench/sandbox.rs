//! Optional, single-site terminal pilot. Only connects to the isolated ttyd Unix
//! socket installed by the operator. No TCP dialer, host credentials or PTY here.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
    time::Duration,
};
use tokio::{
    fs,
    io::AsyncWriteExt,
    net::UnixStream,
    sync::{mpsc, oneshot, Mutex},
    time::{timeout, Instant},
};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{client::IntoClientRequest, protocol::WebSocketConfig, Message},
    WebSocketStream,
};

const LIMIT: usize = 2 * 1024 * 1024;
const MAX_FRAMES: usize = 8192;
const COLS: u16 = 84;
const ROWS: u16 = 22;
type Socket = WebSocketStream<UnixStream>;
fn offline() -> Problem {
    Problem(409, "terminal_offline")
}
fn io<T>(_: T) -> Problem {
    offline()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::http) struct Settings {
    pub(super) actor: String,
    // Digest of an independently provisioned high-entropy gateway credential.
    key_sha256: String,
    root: PathBuf,
    #[serde(skip)]
    live: Mutex<Option<Connection>>,
}
struct Connection {
    approval: String,
    login: String,
    recording: String,
    requests: mpsc::Sender<Request>,
}
struct Request {
    action: Action,
    reply: oneshot::Sender<Api<Json<Value>>>,
}
impl Settings {
    pub(super) fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            valid_id(&self.actor)
                && self.root.is_absolute()
                && self.key_sha256.len() == 64
                && self.key_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid sandbox binding"
        );
        Ok(())
    }
    pub(super) async fn playback(&self, rec: &str, sha: &str) -> Api<Json<Value>> {
        check(rec.len() == 32 && rec.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let path = self.root.join("records").join(rec);
        let meta = fs::symlink_metadata(&path).await.map_err(io)?;
        check(meta.is_file() && meta.len() <= (LIMIT + 2048) as u64)?;
        let body = fs::read_to_string(path).await.map_err(io)?;
        if auth::digest(&body) != sha {
            return Err(Problem(409, "recording_changed"));
        }
        let lines = body
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<Value>, _>>()
            .map_err(io)?;
        let (header, rest) = lines.split_first().ok_or_else(offline)?;
        let (end, frames) = rest.split_last().ok_or_else(offline)?;
        Ok(Json(
            json!({"header":header,"frames":frames,"end":end,"sha256":sha}),
        ))
    }
}
fn settings(app: &App) -> Api<&Settings> {
    app.providers
        .legacy
        .as_ref()
        .and_then(|g| g.sandbox.as_ref())
        .ok_or_else(offline)
}
pub(in crate::http) async fn asset(
    State(app): State<App>,
    Path(asset): Path<String>,
) -> Api<Response> {
    let (mime, sha) = match asset.as_str() {
        "xterm.js" => (
            "text/javascript",
            "14903579ff54664cd72f8e8699e6961a6272c21863ec1c3b118cdc8af5d4a972",
        ),
        "xterm.css" => (
            "text/css",
            "854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6",
        ),
        _ => return Err(Problem(404, "not_found")),
    };
    let contents = fs::read_to_string(settings(&app)?.root.join("assets").join(asset))
        .await
        .map_err(io)?;
    if auth::digest(&contents) != sha {
        return Err(offline());
    }
    Ok(([("content-type", mime)], contents).into_response())
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::http) enum Action {
    Start {
        token: String,
        credential: String,
    },
    Step {
        recording: String,
        offset: usize,
        sequence: u64,
        input: String,
    },
    Close {
        recording: String,
    },
}
pub(in crate::http) async fn operate(
    State(app): State<App>,
    Extension(u): Extension<User>,
    Path(key): Path<String>,
    Json(action): Json<Action>,
) -> Api<Json<Value>> {
    let cfg = settings(&app)?;
    let gw = app.providers.legacy.as_ref().ok_or_else(offline)?;
    let digest = login(&u)?;
    if u.user != cfg.actor || u.org != gw.org_id {
        return Err(Problem(403, "forbidden"));
    }
    let mut slot = cfg.live.try_lock().map_err(|_| Problem(409, "room_busy"))?;
    let recording = match &action {
        Action::Start { credential, token } => {
            if credential.len() != 64 || !matches_secret(&auth::digest(credential), &cfg.key_sha256)
            {
                return Err(Problem(403, "gateway_login_failed"));
            }
            if slot.as_ref().is_some_and(|s| !s.requests.is_closed()) {
                return Err(Problem(409, "room_busy"));
            }
            let mut tx = begin(&app, &u).await?;
            let a = remote::access(&mut tx, &u, &key).await?;
            let t = &a["targets"][0];
            let p = parse(a["parameters"].clone())?;
            p.require("terminal")?;
            if a["state"] != "approved"
                || a["applicant"] != u.user
                || t["device_id"] != gw.device_id
                || p.provider.is_some()
                || p.gateway != Some(gw.binding())
            {
                return Err(unavailable());
            }
            lease(&mut tx, &u, &a).await?;
            let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM ops.work_tickets WHERE org_id=$1 AND approval_id=$2 AND kind='terminal' AND login_digest=$3 AND digest=$4 AND claimed_at IS NULL AND expires_at>now())")
                .bind(&u.org).bind(&key).bind(digest).bind(auth::digest(token)).fetch_one(&mut *tx).await?;
            if !valid {
                return Err(Problem(403, "invalid_ticket"));
            }
            tx.commit().await?;
            let recording = id();
            let gate = Gate {
                app: app.clone(),
                key: key.clone(),
                deployment: t["deployment_id"].as_str().ok_or_else(bad)?.to_owned(),
                token: token.clone(),
                rec: recording.clone(),
            };
            // Open the recording before consuming the grant. No terminal
            // process starts before authorization and durable header creation.
            let mut writer = Writer::start(cfg, &recording).await?;
            if let Err(err) = gate.check("redeem", None).await {
                let _ = fs::remove_file(&writer.path).await;
                return Err(err);
            }
            let (sender, receiver) = mpsc::channel(2);
            *slot = Some(Connection {
                approval: key,
                login: digest.to_owned(),
                recording: recording.clone(),
                requests: sender,
            });
            tokio::spawn(async move {
                let reason = match timeout(Duration::from_secs(4), gate.open()).await {
                    Ok(Ok(socket)) => gate.drive(socket, &mut writer, receiver).await,
                    _ => "unreachable",
                };
                if let Ok(sha) = writer.finish(reason).await {
                    for _ in 0..3 {
                        if gate.check("recorded", Some(sha.clone())).await.is_ok() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
                eprintln!("recording unavailable for approval {}", gate.key);
            });
            return Ok(Json(json!({"recording":recording,"cols":COLS,"rows":ROWS})));
        }
        Action::Step {
            recording, input, ..
        } => {
            check(input.len() <= 1024)?;
            recording
        }
        Action::Close { recording } => recording,
    };
    let s = slot
        .as_ref()
        .filter(|s| s.approval == key && s.login == digest && s.recording == *recording)
        .ok_or_else(offline)?;
    let (reply, rx) = oneshot::channel();
    s.requests.try_send(Request { action, reply }).map_err(io)?;
    drop(slot);
    timeout(Duration::from_secs(6), rx)
        .await
        .map_err(io)?
        .map_err(io)?
}

struct Gate {
    app: App,
    key: String,
    deployment: String,
    token: String,
    rec: String,
}
impl Gate {
    async fn check(&self, action: &str, sha256: Option<String>) -> Api<Instant> {
        let gw = self.app.providers.legacy.as_ref().ok_or_else(offline)?;
        let cfg = settings(&self.app)?;
        let b = Exchange {
            action: action.into(),
            approval_id: self.key.clone(),
            device_id: gw.device_id.clone(),
            deployment_id: self.deployment.clone(),
            token: self.token.clone(),
            sha256,
            actor: Some(cfg.actor.clone()),
            recording_id: Some(self.rec.clone()),
            proof: None,
        };
        let mut h = HeaderMap::new();
        h.insert("x-ops-gateway", gw.token.parse().map_err(io)?);
        let Json(v) = timeout(
            Duration::from_secs(2),
            exchange_inner(&self.app, Trace(id()), &h, b, true),
        )
        .await
        .map_err(io)??;
        if action == "recorded" {
            return Ok(Instant::now());
        }
        let until: DateTime<Utc> = serde_json::from_value(v["valid_until"].clone()).map_err(io)?;
        let span = (until - Utc::now()).to_std().map_err(io)?;
        Ok(Instant::now() + span.min(Duration::from_secs(3)))
    }
    async fn open(&self) -> Api<Socket> {
        let path = settings(&self.app)?.root.join("run/term.sock");
        let meta = fs::symlink_metadata(&path).await.map_err(io)?;
        if !meta.file_type().is_socket() || meta.uid() == 0 {
            return Err(offline());
        }
        let sock = UnixStream::connect(path).await.map_err(io)?;
        if sock.peer_cred().map_err(io)?.uid() != meta.uid() {
            return Err(offline());
        }
        let mut req = "ws://localhost/ws".into_client_request().map_err(io)?;
        req.headers_mut()
            .insert("sec-websocket-protocol", "tty".parse().map_err(io)?);
        let config = WebSocketConfig::default()
            .max_message_size(Some(128 * 1024))
            .max_frame_size(Some(128 * 1024));
        let (mut socket, _) = client_async_with_config(req, sock, Some(config))
            .await
            .map_err(io)?;
        self.check("authorize", None).await?;
        let hello = json!({"columns":COLS,"rows":ROWS,"AuthToken":""});
        socket
            .send(Message::binary(hello.to_string().into_bytes()))
            .await
            .map_err(io)?;
        Ok(socket)
    }
    async fn drive(
        &self,
        mut socket: Socket,
        writer: &mut Writer,
        mut requests: mpsc::Receiver<Request>,
    ) -> &'static str {
        let mut renew = Instant::now();
        let mut last = Instant::now();
        let mut next = 0;
        loop {
            if last.elapsed() > Duration::from_secs(10) {
                return "disconnected";
            }
            if Instant::now() >= renew {
                let Ok(until) = self.check("authorize", None).await else {
                    return "authorization_ended";
                };
                renew = until;
            }
            tokio::select! {
                _=tokio::time::sleep_until(renew)=>continue,
                frame=socket.next()=>{
                    match frame{
                        Some(Ok(Message::Binary(b))) if b.len()>1 && b[0]==b'0'=>{
                            if !matches!(timeout(Duration::from_secs(2),writer.record(&b[1..])).await,Ok(Ok(()))){return "recording_limit"}
                        }
                        Some(Ok(Message::Close(_)))|None=>return "ended",
                        Some(Err(_))=>return "connection_lost",
                        _=>{}
                    }
                },
                req=requests.recv()=>{
                    let Some(req)=req else{return "disconnected"};
                    let Action::Step{offset,sequence,input,..}=req.action else{
                        let _=req.reply.send(Ok(Json(json!({"closed":true}))));
                        return "operator_closed"
                    };
                    if sequence!=next || offset>writer.frames.len(){
                        let _=req.reply.send(Err(Problem(409,"invalid_state")));continue
                    }
                    // Recheck both directions before sending any terminal data.
                    if !input.is_empty() || offset < writer.frames.len(){
                        let Ok(until)=self.check("authorize",None).await else{return "authorization_ended"};
                        renew=until;
                    }
                    if !input.is_empty(){
                        let mut msg=vec![b'0']; msg.extend_from_slice(input.as_bytes());
                        if !matches!(timeout(Duration::from_secs(1),socket.send(Message::binary(msg))).await,Ok(Ok(()))){return "connection_lost"}
                    }
                    next+=1;
                    last=Instant::now();
                    let end=(offset+32).min(writer.frames.len());
                    let _=req.reply.send(Ok(Json(json!({"frames":writer.frames[offset..end],"next":next}))));
                }
            }
        }
    }
}

// Store the screen stream outside the sandbox. Never persist raw key presses,
// gateway credentials or login cookies. Commit each frame before displaying it.
struct Writer {
    file: fs::File,
    path: PathBuf,
    hash: Sha256,
    start: Instant,
    size: usize,
    frames: Vec<Value>,
}
impl Writer {
    async fn start(cfg: &Settings, rec: &str) -> Api<Self> {
        let path = cfg.root.join("records").join(rec);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .await
            .map_err(io)?;
        let mut this = Self {
            file,
            path,
            hash: Sha256::new(),
            start: Instant::now(),
            size: 0,
            frames: Vec::new(),
        };
        this.append(&json!({"version":1,"cols":COLS,"rows":ROWS,"started":Utc::now()}))
            .await?;
        Ok(this)
    }
    async fn append(&mut self, v: &Value) -> Api<()> {
        let line = format!("{v}\n");
        self.file.write_all(line.as_bytes()).await.map_err(io)?;
        self.file.sync_data().await.map_err(io)?;
        self.hash.update(line.as_bytes());
        self.size += line.len();
        Ok(())
    }
    async fn record(&mut self, bytes: &[u8]) -> Api<()> {
        let frame = json!([
            self.start.elapsed().as_millis() as u64,
            STANDARD.encode(bytes)
        ]);
        check(self.frames.len() < MAX_FRAMES && self.size + frame.to_string().len() < LIMIT)?;
        self.append(&frame).await?;
        self.frames.push(frame);
        Ok(())
    }
    async fn finish(mut self, reason: &str) -> Api<String> {
        self.append(
            &json!({"reason":reason,"duration_ms":self.start.elapsed().as_millis() as u64}),
        )
        .await?;
        Ok(format!("{:x}", self.hash.finalize()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn archive_requires_durable_storage_and_matches_audit_digest() {
        let cfg = Settings {
            actor: "pilot".into(),
            key_sha256: "a".repeat(64),
            root: std::env::temp_dir().join(id()),
            live: Mutex::new(None),
        };
        let rec = id();
        fs::create_dir(&cfg.root).await.unwrap();
        assert!(Writer::start(&cfg, &rec).await.is_err());
        fs::create_dir(cfg.root.join("records")).await.unwrap();
        let mut writer = Writer::start(&cfg, &rec).await.ok().unwrap();
        assert!(Writer::start(&cfg, &rec).await.is_err());
        let path = writer.path.clone();
        assert_eq!(fs::metadata(&path).await.unwrap().mode() & 0o077, 0);
        writer.record(b"hello").await.ok().unwrap();
        writer.size = LIMIT;
        assert!(writer.record(b"excess").await.is_err());
        let sha = writer.finish("recording_limit").await.ok().unwrap();
        let Json(data) = cfg.playback(&rec, &sha).await.ok().unwrap();
        assert_eq!(data["frames"][0][1], "aGVsbG8=");
        assert_eq!(data["end"]["reason"], "recording_limit");
        fs::write(path, "modified").await.unwrap();
        assert!(matches!(
            cfg.playback(&rec, &sha).await,
            Err(Problem(409, "recording_changed"))
        ));
        assert!(cfg.playback("../", &sha).await.is_err());
        fs::remove_dir_all(&cfg.root).await.unwrap();
    }
}
