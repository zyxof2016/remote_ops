//! Publishes a synthetic service incident and recovery to a dedicated test identity.
#![forbid(unsafe_code)]
use anyhow::{bail, ensure, Result};
use ops_agent_core::Counter;
use ops_mqtt::{id, now, required, Broker, Publisher};
use ops_protocol::{topic, Body, Event, Health, Presence, PresenceKind, Receipt, Service};
use rumqttc::v5::{
    mqttbytes::{v5::SubscribeReasonCode, QoS},
    Event as Notification, Incoming,
};
use std::{path::Path, time::Duration};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), simulate()).await??;
    Ok(())
}
async fn simulate() -> Result<()> {
    let device = required("OPS_DEVICE_ID")?;
    let deployment_id = required("OPS_DEPLOYMENT_ID")?;
    ensure!(
        ops_protocol::valid_id(&device) && ops_protocol::valid_id(&deployment_id),
        "invalid device"
    );
    let dir = Path::new(&required("OPS_STATE_DIR")?)
        .join(&device)
        .join("1");
    let journal = Counter::open(&dir)?;
    let first =
        ops_agent_core::journal::Journal::open(&dir, &device, &deployment_id)?.simulator_pair()?;
    let seq = journal.reserve()?;
    let (mut publisher, mut events) = Publisher::new(&Broker::load()?, &device, 1, seq)?;
    let receipt_topic = topic(&device, 1, "receipts");
    let mut expected = String::new();
    let mut step = 0u64;
    let mut sent = None;
    loop {
        match events.poll().await? {
            Notification::Incoming(Incoming::ConnAck(_)) => {
                publisher
                    .client
                    .subscribe(&receipt_topic, QoS::AtLeastOnce)
                    .await?;
                continue;
            }
            Notification::Incoming(Incoming::SubAck(a)) => {
                ensure!(
                    matches!(a.return_codes.as_slice(), [SubscribeReasonCode::Success(_)]),
                    "receipt subscription refused"
                );
                publisher.send(Body::Presence(Presence {
                    kind: PresenceKind::Online,
                    deployment_id: deployment_id.clone(),
                    agent_version: "simulator".into(),
                    config_version: 1,
                    clock_trusted: true,
                    services: vec![],
                    probe_reports: Default::default(),
                    degraded: false,
                    outbox: None,
                }))?;
            }
            Notification::Incoming(Incoming::Publish(p)) => {
                if p.topic.as_ref() != receipt_topic.as_bytes()
                    || p.retain
                    || p.qos != QoS::AtLeastOnce
                {
                    continue;
                }
                let ack = Receipt::decode(&receipt_topic, &p.payload)?;
                if ack.device_id != device
                    || ack.identity_epoch != publisher.origin.identity_epoch
                    || ack.connect_seq != publisher.origin.connect_seq
                    || ack.connection_id != publisher.origin.connection_id
                    || ack.body
                        != (ops_protocol::Ack::Event {
                            event_id: expected.clone(),
                            event_seq: first + u64::from(step == 3),
                            origin_epoch: 1,
                        })
                {
                    continue;
                }
                println!("event receipt {step} confirmed");
                if step == 3 {
                    return Ok(());
                }
            }
            Notification::Incoming(Incoming::Disconnect(_)) => bail!("broker disconnected"),
            _ => continue,
        }
        step += 1;
        if step == 2 {
            publisher.send(sent.clone().unwrap())?;
            continue;
        }
        let n = first + u64::from(step == 3);
        expected = id();
        let body = Body::Event(Event::ServiceChanged {
            origin: publisher.origin.clone(),
            event_id: expected.clone(),
            event_seq: n,
            occurred_at: now(),
            clock_trusted: true,
            service: Service {
                target: "collector".into(),
                revision: n,
                health: if step == 1 {
                    Health::Unhealthy
                } else {
                    Health::Healthy
                },
                checked_at: now(),
            },
        });
        sent = Some(body.clone());
        publisher.send(body)?;
    }
}
