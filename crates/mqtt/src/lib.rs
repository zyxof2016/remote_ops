//! MQTT 5 transport shared by the telemetry publisher and collector.
#![forbid(unsafe_code)]
use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Utc};
use ops_protocol::{Body, EndKind, Frame, Origin};
use rumqttc::{
    v5::{
        mqttbytes::{v5::LastWill, QoS},
        AsyncClient, EventLoop, MqttOptions,
    },
    TlsConfiguration, Transport,
};
use std::{env, fs, time::Duration};
use uuid::Uuid;

pub fn id() -> String {
    Uuid::new_v4().simple().to_string()
}
pub fn now() -> DateTime<Utc> {
    DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
}
pub fn required(name: &str) -> Result<String> {
    let value = env::var(name).with_context(|| format!("missing {name}"))?;
    ensure!(!value.is_empty(), "empty {name}");
    Ok(value)
}
pub struct Broker {
    host: String,
    port: u16,
    tls: TlsConfiguration,
}
impl Broker {
    pub fn load() -> Result<Self> {
        let read = |key: &str| fs::read(required(key)?).with_context(|| format!("read {key}"));
        Self::with_identity(read("MQTT_CERT")?, read("MQTT_KEY")?)
    }
    pub fn with_identity(cert: Vec<u8>, key: Vec<u8>) -> Result<Self> {
        Ok(Self {
            host: required("MQTT_HOST")?,
            port: required("MQTT_PORT")?.parse()?,
            tls: TlsConfiguration::Simple {
                ca: fs::read(required("MQTT_CA")?)?,
                alpn: None,
                client_auth: Some((cert, key)),
            },
        })
    }
    pub fn connect(
        &self,
        client_id: &str,
        will: Option<Frame>,
    ) -> Result<(AsyncClient, EventLoop)> {
        let mut options = MqttOptions::new(client_id, &self.host, self.port);
        options
            .set_transport(Transport::tls_with_config(self.tls.clone()))
            .set_clean_start(true)
            .set_keep_alive(Duration::from_secs(15))
            .set_max_packet_size(Some(68 * 1024))
            .set_receive_maximum(Some(32));
        if let Some(w) = will {
            options.set_last_will(LastWill::new(
                w.topic(),
                w.encode()?,
                QoS::AtLeastOnce,
                false,
                None,
            ));
        }
        Ok(AsyncClient::new(options, 64))
    }
}
pub struct Publisher {
    pub client: AsyncClient,
    pub origin: Origin,
    device: String,
    seq: u64,
}
impl Publisher {
    pub fn new(
        broker: &Broker,
        device: &str,
        epoch: u64,
        connect_seq: u64,
    ) -> Result<(Self, EventLoop)> {
        let origin = Origin {
            identity_epoch: epoch,
            connect_seq,
            connection_id: id(),
        };
        let will = frame(
            device,
            &origin,
            1,
            Body::End {
                kind: EndKind::Will,
            },
        );
        let principal = if epoch == 1 {
            device.to_string()
        } else {
            format!("{device}.e{epoch}")
        };
        let (client, events) = broker.connect(&principal, Some(will))?;
        Ok((
            Self {
                client,
                origin,
                device: device.to_owned(),
                seq: 1,
            },
            events,
        ))
    }
    pub fn send(&mut self, body: Body) -> Result<()> {
        self.publish(body, id(), false)
    }
    pub fn publish(&mut self, body: Body, message_id: String, historical: bool) -> Result<()> {
        self.seq += 1;
        let mut f = frame(&self.device, &self.origin, self.seq, body);
        f.message_id = message_id;
        if f.historical.is_some() {
            f.historical = Some(historical);
        }
        let qos = if f.stream == "metrics" {
            QoS::AtMostOnce
        } else {
            QoS::AtLeastOnce
        };
        self.client
            .try_publish(f.topic(), qos, false, f.encode()?)
            .context("telemetry queue full or disconnected")
    }
}
fn frame(device: &str, origin: &Origin, seq: u64, body: Body) -> Frame {
    Frame {
        v: 1,
        stream: body.stream().into(),
        message_id: id(),
        device_id: device.to_owned(),
        identity_epoch: origin.identity_epoch,
        connect_seq: origin.connect_seq,
        connection_id: origin.connection_id.clone(),
        sent_at: now(),
        stream_seq: seq,
        historical: (body.stream() != "presence").then_some(false),
        body,
    }
}
