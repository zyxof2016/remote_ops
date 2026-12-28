use ops_protocol::{Frame, Receipt, MAX_BYTES, MAX_SEQ};
use serde_json::{json, Value};

fn examples() -> Vec<Value> {
    serde_json::from_str(include_str!("../../../docs/contracts/examples.json")).unwrap()
}
fn topic(m: &Value) -> String {
    format!("v1/devices/edge_17/2/{}", m["type"].as_str().unwrap())
}

#[test]
fn telemetry_contract_round_trip_and_reject_control_traffic() {
    for mut m in examples() {
        let data = serde_json::to_vec(&m).unwrap();
        match m["type"].as_str().unwrap() {
            "metrics" | "presence" | "events" => {
                let f = Frame::decode(&topic(&m), &data).unwrap();
                // JSON examples use both 95 and 95.0, while Rust stores statistics as f64.
                if let Some(items) = m.pointer_mut("/body/items").and_then(Value::as_array_mut) {
                    for item in items {
                        if let Some(stats) = item["stats"].as_object_mut() {
                            for value in stats.values_mut() {
                                *value = json!(value.as_f64().unwrap());
                            }
                        }
                    }
                }
                assert_eq!(
                    serde_json::from_slice::<Value>(&f.encode().unwrap()).unwrap(),
                    m
                );
            }
            "receipts" if matches!(m["body"]["kind"].as_str(), Some("event" | "metrics")) => {
                let r = Receipt::decode(&topic(&m), &data).unwrap();
                assert!(Receipt::decode("v1/devices/other/2/receipts", &data).is_err());
                assert_eq!(serde_json::to_value(r).unwrap(), m);
            }
            _ => assert!(Frame::decode(&topic(&m), &data).is_err()),
        }
    }
}

#[test]
fn queue_snapshot_and_window_receipt_are_strictly_typed() {
    let mut m = examples()[0].clone();
    for invalid in [
        Value::Null,
        json!({"events":0,"windows":1}),
        json!({"events":-1,"windows":1,"dropped":0}),
        json!({"events":0,"windows":1,"dropped":MAX_SEQ+1}),
    ] {
        m["body"]["outbox"] = invalid;
        assert!(Frame::decode(&topic(&m), &serde_json::to_vec(&m).unwrap()).is_err());
    }
    let mut r = examples()
        .into_iter()
        .find(|v| v["body"]["kind"] == "metrics")
        .unwrap();
    for invalid in [
        json!({"kind":"metrics","origin_epoch":0,"window_id":"w"}),
        json!({"kind":"metrics","origin_epoch":2,"window_id":"w","event_seq":1}),
        json!({"kind":"metrics","origin_epoch":2,"window_id":""}),
    ] {
        r["body"] = invalid;
        assert!(Receipt::decode(&topic(&r), &serde_json::to_vec(&r).unwrap()).is_err());
    }
}
#[test]
fn topic_is_authoritative() {
    let m = &examples()[0];
    let data = serde_json::to_vec(m).unwrap();
    for invalid in [
        "v1/devices/edge_18/2/presence",
        "v1/devices/edge_17/1/presence",
        "v1/devices/edge_17/2/events",
        "v1/devices/edge_17/2/presence/extra",
    ] {
        assert!(Frame::decode(invalid, &data).is_err());
    }
    assert!(Frame::decode(&topic(m), &vec![b' '; MAX_BYTES + 1]).is_err());
}
#[test]
fn strict_fields_and_time() {
    let m = &examples()[0];
    for (k, bad) in [
        ("device_id", json!("a/#")),
        ("historical", Value::Null),
        ("v", json!(2)),
        ("identity_epoch", json!(0)),
        ("stream_seq", json!(MAX_SEQ + 1)),
        ("sent_at", json!("2026-01-01T00:00:00+01:00")),
        ("org_id", json!("another_org")),
    ] {
        let mut v = m.clone();
        v[k] = bad;
        assert!(
            Frame::decode(&topic(m), &serde_json::to_vec(&v).unwrap()).is_err(),
            "{k}"
        );
    }
    let dup = serde_json::to_string(m)
        .unwrap()
        .replacen('{', "{\"v\":1,", 1);
    assert!(Frame::decode(&topic(m), dup.as_bytes()).is_err());
}
#[test]
fn invalid_aggregates_are_not_accepted() {
    let m = &examples()[3];
    for (p, bad) in [
        ("/body/items/0/slots", json!("101111")),
        ("/body/items/0/count", json!(5)),
        ("/body/items/0/stats/mean", json!(110)),
        ("/body/items/0/stats/last", json!(20)),
        ("/body/window_start", json!("2026-01-01T00:00:05Z")),
        ("/body/origin/connect_seq", json!(7)),
        ("/body/items/0/dimension", json!("fake")),
        ("/body/items/0/period_s", json!(0)),
    ] {
        let mut v = m.clone();
        *v.pointer_mut(p).unwrap() = bad;
        assert!(
            Frame::decode(&topic(m), &serde_json::to_vec(&v).unwrap()).is_err(),
            "{p}"
        );
    }
}
