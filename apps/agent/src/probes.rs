use anyhow::{ensure, Result};
use ops_protocol::{valid_id, Health};
use reqwest::{redirect::Policy, Client, Url};
use std::{collections::BTreeMap, env, net::IpAddr, time::Duration};
use tokio::sync::mpsc;

// Local configuration only. Health checks cannot follow redirects or use HTTP proxies.
pub(super) fn endpoint(value: &str) -> Result<Url> {
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "http"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none()
            && url
                .host_str()
                .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback()),
        "probe requires a loopback HTTP address"
    );
    Ok(url)
}

pub(super) fn configured() -> Result<BTreeMap<String, Url>> {
    serde_json::from_str::<BTreeMap<String, String>>(
        &env::var("OPS_PROBES").unwrap_or_else(|_| "{}".into()),
    )?
    .into_iter()
    .map(|(k, v)| {
        ensure!(valid_id(&k), "invalid probe");
        Ok((k, endpoint(&v)?))
    })
    .collect()
}
pub fn start(
    override_period: Option<u64>,
) -> Result<mpsc::Receiver<(String, Health, chrono::DateTime<chrono::Utc>)>> {
    let entries = configured()?;
    // A malformed optional registry must never take the telemetry publisher down.
    let native = super::native::load().unwrap_or_else(|_| {
        eprintln!("invalid native service registry, native actions disabled");
        Default::default()
    });
    let names = entries
        .keys()
        .chain(native.keys())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let period: u64 = match override_period {
        Some(v) => v,
        None => env::var("OPS_PROBE_INTERVAL_SECS")
            .unwrap_or_else(|_| "30".into())
            .parse()?,
    };
    ensure!(
        entries.len() <= 32 && (5..=30).contains(&period),
        "invalid probe limits"
    );
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(2))
        .build()?;
    let (tx, rx) = mpsc::channel(64);
    let overflow = names.len() > 32;
    if overflow {
        eprintln!("native registry exceeds telemetry limit, ignoring additional names");
    }
    for name in names
        .into_iter()
        .filter(|n| !overflow || entries.contains_key(n))
    {
        ensure!(valid_id(&name), "invalid probe id");
        let url = entries.get(&name).cloned();
        let binding = native.get(&name).cloned();
        let tx = tx.clone();
        let client = client.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(period));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let mut status = match &binding {
                    Some(b) => b.health().await,
                    None => Health::Healthy,
                };
                if let Some(url) = &url {
                    if !client
                        .get(url.clone())
                        .send()
                        .await
                        .is_ok_and(|r| r.status().is_success())
                    {
                        status = Health::Unhealthy;
                    }
                }
                if tx
                    .send((name.clone(), status, ops_mqtt::now()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
    Ok(rx)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allow_local_health_endpoints_only() {
        assert!(endpoint("http://127.0.0.1:8080/ready").is_ok());
        assert!(endpoint("http://[::1]:8080/ready").is_ok());
        for s in [
            "http://example.org/",
            "http://192.168.1.1/",
            "file:///tmp",
            "http://a@127.0.0.1/",
            "http://127.0.0.1/?q=a",
        ] {
            assert!(endpoint(s).is_err());
        }
    }
}
