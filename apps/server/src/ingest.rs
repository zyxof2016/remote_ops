use anyhow::{bail, ensure, Result};
use ops_mqtt::{id, now, Broker};
use ops_protocol::{topic, Frame, Receipt, STREAMS};
use rumqttc::v5::{
    mqttbytes::{
        v5::{Publish, SubscribeReasonCode},
        QoS,
    },
    Event, Incoming,
};
use sqlx::PgPool;
use std::time::Duration;

// Every leadership change starts a new epoch. The writer also checks it in the telemetry transaction.
pub async fn run(db: PgPool, broker: Broker, owner: String) {
    loop {
        let claim = sqlx::query_scalar::<_, i64>(
            "UPDATE ops.ingest_lease SET owner_id=$1,epoch=epoch+1,
            expires_at=clock_timestamp()+interval '9 seconds',subscribed_at=NULL
            WHERE NOT frozen AND expires_at<=clock_timestamp() RETURNING epoch",
        )
        .bind(&owner)
        .fetch_optional(&db)
        .await;
        match claim {
            Ok(Some(epoch)) => {
                println!("MQTT leader {owner} epoch {epoch}");
                let result = tokio::select! {
                    result=session(&db,&broker,epoch)=>result,
                    result=renew(&db,epoch)=>result,
                };
                if let Err(e) = result {
                    eprintln!("MQTT disconnected: {e}");
                }
                let _=sqlx::query("UPDATE ops.ingest_lease SET subscribed_at=NULL,expires_at=now() WHERE epoch=$1")
                    .bind(epoch).execute(&db).await;
            }
            Err(_) => eprintln!("cannot acquire MQTT lease"),
            _ => {}
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn renew(db: &PgPool, epoch: i64) -> Result<()> {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let renewed = tokio::time::timeout(
            Duration::from_secs(4),
            sqlx::query(
                "UPDATE ops.ingest_lease SET expires_at=clock_timestamp()+interval '9 seconds'
             WHERE epoch=$1 AND NOT frozen AND expires_at>clock_timestamp()",
            )
            .bind(epoch)
            .execute(db),
        )
        .await??;
        ensure!(renewed.rows_affected() == 1, "MQTT lease expired");
    }
}
async fn session(db: &PgPool, broker: &Broker, epoch: i64) -> Result<()> {
    let (client, mut events) = broker.connect("ops_server", None)?;
    let mut subscribed = 0;
    // Keep polling MQTT independently while the bounded, ordered writer waits for PostgreSQL.
    let (send, mut recv) = tokio::sync::mpsc::channel::<Publish>(128);
    let writer = async {
        while let Some(p) = recv.recv().await {
            let result = tokio::time::timeout(Duration::from_secs(5), save(db, &p, epoch)).await;
            match result {
                Ok(Ok(Some((topic, ack)))) => {
                    client.try_publish(topic, QoS::AtLeastOnce, false, ack)?
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) if e.is::<sqlx::Error>() => {
                    eprintln!("telemetry database write failed or device not admitted")
                }
                Ok(Err(_)) => eprintln!("discarded invalid or stale telemetry"),
                Err(_) => bail!("ingest timeout"),
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    let reader = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let event = if subscribed < STREAMS.len() {
                tokio::time::timeout_at(deadline, events.poll()).await??
            } else {
                events.poll().await?
            };
            match event {
                Event::Incoming(Incoming::ConnAck(_)) => {
                    for s in STREAMS {
                        client
                            .subscribe(format!("v1/devices/+/+/{s}"), QoS::AtLeastOnce)
                            .await?;
                    }
                }
                Event::Incoming(Incoming::SubAck(a)) => {
                    ensure!(
                        matches!(a.return_codes.as_slice(), [SubscribeReasonCode::Success(_)]),
                        "subscription denied"
                    );
                    subscribed += 1;
                    if subscribed == STREAMS.len() {
                        let up = sqlx::query(
                            "UPDATE ops.ingest_lease SET subscribed_at=clock_timestamp()
                            WHERE epoch=$1 AND NOT frozen AND expires_at>clock_timestamp()",
                        )
                        .bind(epoch)
                        .execute(db)
                        .await?;
                        ensure!(up.rows_affected() == 1, "lost MQTT leadership");
                        println!("MQTT telemetry subscriptions ready");
                    }
                }
                Event::Incoming(Incoming::Publish(p)) => {
                    if send.try_send(p).is_err() {
                        bail!("telemetry queue saturated");
                    }
                }
                Event::Incoming(Incoming::Disconnect(_)) => bail!("broker closed"),
                _ => {}
            }
        }
    };
    tokio::select! {x=writer=>x,x=reader=>x}
}
async fn save(db: &PgPool, p: &Publish, epoch: i64) -> Result<Option<(String, Vec<u8>)>> {
    ensure!(!p.retain, "retained telemetry");
    let frame = Frame::decode(std::str::from_utf8(&p.topic)?, &p.payload)?;
    let expected = if frame.stream == "metrics" {
        QoS::AtMostOnce
    } else {
        QoS::AtLeastOnce
    };
    ensure!(p.qos == expected, "unexpected delivery QoS");
    if let Some(body) = ops_server_core::ingest(db, &frame, now(), epoch).await? {
        let dest = topic(&frame.device_id, frame.identity_epoch, "receipts");
        let ack = Receipt {
            v: 1,
            stream: "receipts".into(),
            message_id: id(),
            device_id: frame.device_id,
            identity_epoch: frame.identity_epoch,
            connect_seq: frame.connect_seq,
            connection_id: frame.connection_id,
            sent_at: now(),
            body,
        };
        Ok(Some((dest, serde_json::to_vec(&ack)?)))
    } else {
        Ok(None)
    }
}
