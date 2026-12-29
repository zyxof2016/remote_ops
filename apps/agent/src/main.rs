//! Monitoring and opt-in local service management. The only subscription is for telemetry receipts.
#![forbid(unsafe_code)]
mod collect;
mod native;
mod probes;
mod renewal;
mod repair;
#[cfg(windows)]
mod service;
mod update;

use anyhow::{bail, ensure, Result};
use ops_agent_core::{
    journal::{Journal, Pending},
    Counter, Sampling,
};
use ops_mqtt::{now, required, Broker, Publisher};
use ops_protocol::{topic, valid_id, Body, EndKind, Presence, PresenceKind, Receipt, Service};
use rumqttc::v5::{
    mqttbytes::{
        v5::{PubAckReason, SubscribeReasonCode},
        QoS,
    },
    Event, Incoming,
};
use std::{collections::BTreeMap, path::Path, time::Duration};
use terminal_profile::Target;
use tokio::time::{self, Instant, MissedTickBehavior};

fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("--update-once") => return update::run(false),
        Some("--recover-update") => return update::run(true),
        Some("--service-check") => {
            let native = native::load()?;
            let probes = probes::configured()?;
            let info = runtime()?.block_on(native::capabilities(&native, &probes));
            println!("{}", serde_json::to_string(&info)?);
            return Ok(());
        }
        Some("--local-deployment") => {
            println!("{}", update::journal()?);
            return Ok(());
        }
        _ => {}
    }
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!(
            "ops-agent {} {} {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--renew-once") {
        let changed = renewal::check()?;
        if changed && std::env::var("OPS_LEGACY_HOST").as_deref() == Ok("1") {
            renewal::signal_host()?;
        }
        return Ok(());
    }
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some("--service") {
        return service::dispatch();
    }
    runtime()?.block_on(run(stop_signal(), || Ok(())))
}
fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
async fn stop_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! {_=term.recv()=>{},_=tokio::signal::ctrl_c()=>{}}
    }
    #[cfg(windows)]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

struct Local {
    epoch: u64,
    device: String,
    deployment: String,
    config_version: u64,
    journal: Journal,
    services: BTreeMap<String, Service>,
    reports: BTreeMap<String, ops_protocol::ProbeReport>,
}
impl Local {
    fn status(&self, kind: PresenceKind) -> Result<Body> {
        let dropped = self.journal.dropped()?;
        Ok(Body::Presence(Presence {
            kind,
            deployment_id: self.deployment.clone(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            config_version: self.config_version,
            clock_trusted: true,
            services: self.services.values().cloned().collect(),
            probe_reports: self.reports.clone(),
            degraded: dropped > 0,
            outbox: Some(ops_protocol::QueueStats {
                events: self.journal.count(true)? as u32,
                windows: self.journal.count(false)? as u32,
                dropped,
            }),
        }))
    }
}
struct Session {
    tx: Publisher,
    rx: tokio::sync::mpsc::Receiver<Event>,
    worker: tokio::task::JoinHandle<()>,
    receipts: String,
    ready: bool,
    started: Instant,
    // One outstanding item per stream preserves event order without blocking metrics.
    flight: [Option<(Pending, Instant)>; 2],
    pulse: u32,
}
impl Session {
    fn new(broker: &Broker, local: &Local, counter: &Counter) -> Result<Self> {
        let (tx, mut events) =
            Publisher::new(broker, &local.device, local.epoch, counter.reserve()?)?;
        // poll() includes the CONNECT handshake. Cancelling it on a sample tick could
        // reconnect with the same sequence and seal that connection with its own will.
        let (send, rx) = tokio::sync::mpsc::channel(32);
        let worker = tokio::spawn(async move {
            while let Ok(event) = events.poll().await {
                let done = matches!(event, Event::Outgoing(rumqttc::Outgoing::Disconnect));
                if send.send(event).await.is_err() || done {
                    break;
                }
            }
        });
        Ok(Self {
            tx,
            rx,
            worker,
            ready: false,
            started: Instant::now(),
            flight: [None, None],
            receipts: topic(&local.device, local.epoch, "receipts"),
            pulse: 0,
        })
    }
    async fn handle(&mut self, event: Event, local: &mut Local) -> Result<()> {
        match event {
            Event::Incoming(Incoming::ConnAck(_)) => {
                self.tx
                    .client
                    .subscribe(&self.receipts, QoS::AtLeastOnce)
                    .await?;
            }
            Event::Incoming(Incoming::SubAck(a)) => {
                ensure!(
                    matches!(
                        a.return_codes.as_slice(),
                        [SubscribeReasonCode::Success(QoS::AtLeastOnce)]
                    ),
                    "receipt subscription denied"
                );
                self.tx.send(local.status(PresenceKind::Online)?)?;
                self.ready = true;
                println!(
                    "telemetry connected: {} / {}",
                    local.device, self.tx.origin.connect_seq
                );
            }
            Event::Incoming(Incoming::Publish(p)) => {
                if p.retain
                    || p.qos != QoS::AtLeastOnce
                    || p.topic.as_ref() != self.receipts.as_bytes()
                {
                    return Ok(());
                }
                let Ok(receipt) = Receipt::decode(&self.receipts, &p.payload) else {
                    return Ok(());
                };
                let o = &self.tx.origin;
                if receipt.device_id != local.device
                    || receipt.identity_epoch != o.identity_epoch
                    || receipt.connection_id != o.connection_id
                    || receipt.connect_seq != o.connect_seq
                {
                    return Ok(());
                }
                for slot in &mut self.flight {
                    if let Some((pending, _)) = slot {
                        if local.journal.confirm(pending, &receipt.body, o, now())? {
                            *slot = None;
                            break;
                        }
                    }
                }
            }
            Event::Incoming(Incoming::Disconnect(_)) => bail!("broker ended connection"),
            Event::Incoming(Incoming::PubAck(ack)) => match ack.reason {
                PubAckReason::Success => {}
                PubAckReason::NoMatchingSubscribers => bail!("collector not subscribed"),
                _ => bail!("publish denied"),
            },
            _ => {}
        }
        Ok(())
    }
    fn drain(&mut self, local: &Local) -> Result<()> {
        for (i, slot) in self.flight.iter_mut().enumerate() {
            if let Some((_, sent)) = slot {
                if sent.elapsed() < Duration::from_secs(10) {
                    continue;
                }
                // Reconnect if the subscriber disappeared, retaining the original record.
                bail!("missing application receipt");
            }
            if let Some(p) = local.journal.pending(i == 0, now())? {
                let history = p.historical || p.origin() != &self.tx.origin;
                self.tx.publish(p.body.clone(), p.id.clone(), history)?;
                *slot = Some((p, Instant::now()));
            }
        }
        Ok(())
    }
    fn heartbeat(&mut self, local: &Local) -> Result<()> {
        self.pulse += 1;
        if self.pulse.is_multiple_of(3) {
            self.tx.send(local.status(PresenceKind::Online)?)?;
        }
        self.tx.send(local.status(PresenceKind::Heartbeat)?)
    }
    async fn shutdown(&mut self) {
        if !self.ready
            || self
                .tx
                .send(Body::End {
                    kind: EndKind::Offline,
                })
                .is_err()
        {
            return;
        }
        if self.tx.client.try_disconnect().is_ok() {
            let _ = time::timeout(Duration::from_secs(2), async {
                while let Some(event) = self.rx.recv().await {
                    if matches!(event, Event::Outgoing(rumqttc::Outgoing::Disconnect)) {
                        break;
                    }
                }
            })
            .await;
        }
    }
}

async fn run(
    stop: impl std::future::Future<Output = ()>,
    ready: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let device = required("OPS_DEVICE_ID")?;
    let profile = std::env::var_os("OPS_PROFILE_FILE")
        .map(|path| -> Result<ops_protocol::DeploymentProfile> {
            let bytes = std::fs::read(path)?;
            ensure!(bytes.len() <= 4096, "oversized profile");
            let p: ops_protocol::DeploymentProfile = serde_json::from_slice(&bytes)?;
            let target = match Target::current() {
                Target::LinuxX86_64 => "linux_x86_64",
                Target::LinuxArm64 => "linux_arm64",
                Target::WindowsX86_64 => "windows_x86_64",
                _ => "unsupported",
            };
            p.validate(&device, target, env!("CARGO_PKG_VERSION"))?;
            Ok(p)
        })
        .transpose()?;
    let deployment = match &profile {
        Some(p) => p.deployment_id.clone(),
        None => required("OPS_DEPLOYMENT_ID")?,
    };
    ensure!(
        valid_id(&device) && valid_id(&deployment) && Target::current() != Target::Unsupported,
        "invalid identity or platform"
    );
    let epoch = std::env::var("OPS_IDENTITY_EPOCH")
        .unwrap_or_else(|_| "1".into())
        .parse::<u64>()?;
    ensure!(
        (1..=ops_protocol::MAX_SEQ).contains(&epoch),
        "invalid identity epoch"
    );
    let dir = Path::new(&required("OPS_STATE_DIR")?)
        .join(&device)
        .join(epoch.to_string());
    let counter = Counter::open(&dir)?;
    let mut broker = renewal::broker()?;
    let (changed, mut changes) = tokio::sync::mpsc::channel(1);
    let _renewal = if renewal::enabled() {
        Some(tokio::spawn(async move {
            loop {
                let seconds = match tokio::task::spawn_blocking(renewal::check).await {
                    Ok(Ok(true)) => {
                        if changed.send(()).await.is_err() {
                            break;
                        }
                        3600
                    }
                    Ok(Ok(false)) => 3600,
                    _ => {
                        eprintln!("certificate renewal pending, will retry");
                        60
                    }
                };
                time::sleep(Duration::from_secs(seconds)).await;
            }
        }))
    } else {
        None
    };
    let mut probes = probes::start(profile.as_ref().and_then(|p| p.probe_interval_secs))?;
    let _repair = repair::start(&dir, &device, &deployment);
    let journal = Journal::open_profile(
        &dir,
        &device,
        &deployment,
        profile.as_ref().map(|p| p.previous_deployment.as_str()),
    )?;
    let mut local = Local {
        epoch,
        device,
        deployment,
        config_version: profile.map_or(1, |p| p.config_version),
        journal,
        services: BTreeMap::new(),
        reports: BTreeMap::new(),
    };
    let mut session = Session::new(&broker, &local, &counter)?;
    let sampling = local
        .journal
        .resume(&session.tx.origin, local.config_version, now())?;
    let mut collector = Some((collect::Collector::default(), sampling));
    type Capture = (
        (collect::Collector, Sampling),
        Vec<ops_protocol::Window>,
        bool,
    );
    let mut tasks = tokio::task::JoinSet::<Capture>::new();
    let mut sample = time::interval(Duration::from_secs(5));
    let mut warming = true;
    let mut pulse = time::interval(Duration::from_secs(30));
    let mut drain = time::interval(Duration::from_millis(250));
    for clock in [&mut sample, &mut pulse, &mut drain] {
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
    }
    let mut reconnect = None;
    let mut delay = 1;
    tokio::pin!(stop);
    ready()?;
    loop {
        let result = tokio::select! {
            _=&mut stop=>{
                // Do not lose the result of a refresh already in progress. The
                // previous durable checkpoint survives a forced service kill.
                if let Some(done) = tasks.join_next().await {
                    let (c,windows,_) = done?;
                    local.journal.checkpoint(&c.1,&windows,true)?;
                    collector=Some(c);
                }
                if let Some((_,mut sampling))=collector {
                    let due=sampling.close(now());
                    if !due.is_empty() { local.journal.checkpoint(&sampling,&due,true)?; }
                }
                session.shutdown().await;
                return Ok(())
            },
            event=session.rx.recv(),if reconnect.is_none()=>match event{
                Some(e)=>session.handle(e,&mut local).await,
                None=>Err(anyhow::anyhow!("MQTT connection closed")),
            },
            Some(())=changes.recv()=>{
                broker=renewal::broker()?;
                session.worker.abort();
                session=Session::new(&broker,&local,&counter)?;
                reconnect=None;
                Ok(())
            },
            _=sample.tick()=>{
                if let Some((mut c,mut sampling))=collector.take(){
                    // Establish the first CPU/network delta with two real readings
                    // before the next normal tick. Per-slot first values win.
                    if warming {
                        sample.reset_after(Duration::from_millis(2700));
                        warming=false;
                    }
                    let origin=session.tx.origin.clone();
                    let offline=!session.ready;
                    tasks.spawn_blocking(move||{
                        let windows=c.collect(&mut sampling,&origin);
                        ((c,sampling),windows,offline)
                    });
                }
                Ok(())
            },
            Some(done)=tasks.join_next(),if !tasks.is_empty()=>{
                let (c,windows,offline)=done?;
                local.journal.checkpoint(&c.1,&windows,offline || !session.ready)?;
                collector=Some(c);
                Ok(())
            },
            Some((name,report,at))=probes.recv()=>{
                let s=local.journal.observe(&session.tx.origin,&name,report.outcome.health(),at,!session.ready)?;
                local.reports.insert(name.clone(),report);
                let initial=local.services.insert(name,s).is_none();
                if initial && session.ready {session.heartbeat(&local)}else{Ok(())}
            },
            _=pulse.tick()=>{
                local.journal.expire(now())?;
                if session.ready {session.heartbeat(&local)}else{Ok(())}
            },
            _=drain.tick()=>{
                if reconnect.is_some_and(|at|Instant::now()>=at){
                    session=Session::new(&broker,&local,&counter)?;
                    reconnect=None;
                }
                if session.ready{session.drain(&local)}
                else if reconnect.is_none() && session.started.elapsed()>Duration::from_secs(20){Err(anyhow::anyhow!("connect timeout"))}
                else{Ok(())}
            },
        };
        if let Err(e) = result {
            if e.is::<rusqlite::Error>() {
                return Err(e);
            }
            eprintln!("telemetry disconnected: {e}");
            if session.ready && session.started.elapsed() >= Duration::from_secs(30) {
                delay = 1;
            }
            session.ready = false;
            session.worker.abort();
            // Spread reconnects across devices even after a simultaneous broker outage.
            let jitter = std::collections::hash_map::RandomState::new();
            let ms = std::hash::BuildHasher::hash_one(&jitter, &local.device) % (delay * 500 + 1);
            reconnect = Some(Instant::now() + Duration::from_millis(delay * 500 + ms));
            delay = (delay * 2).min(60);
        }
    }
}
