use chrono::{DateTime, Duration, Utc};
use ops_domain::{Decision, Latest};
use ops_protocol::{Body, EndKind, Frame, Presence, PresenceKind};

fn at(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(t, 0).unwrap()
}
fn frame(n: u64) -> Frame {
    Frame {
        v: 1,
        stream: "presence".into(),
        message_id: "msg".into(),
        device_id: "demo".into(),
        identity_epoch: 1,
        connect_seq: n,
        connection_id: format!("conn_{n}"),
        sent_at: at(10),
        stream_seq: 2,
        historical: None,
        body: Body::Presence(Presence {
            kind: PresenceKind::Online,
            deployment_id: "d".into(),
            agent_version: "1".into(),
            config_version: 1,
            clock_trusted: true,
            services: vec![],
            degraded: false,
            outbox: None,
        }),
    }
}
fn end(n: u64) -> Frame {
    Frame {
        body: Body::End {
            kind: EndKind::Will,
        },
        stream_seq: 1,
        ..frame(n)
    }
}
#[test]
fn retained_high_water_survives_old_online_and_will() {
    let mut l = Latest::pending(frame(1).origin());
    assert_eq!(l.observe(&frame(1), at(10)), Decision::Update);
    assert_eq!(l.observe(&frame(2), at(12)), Decision::Update);
    assert_eq!(l.observe(&frame(1), at(20)), Decision::Ignore);
    assert_eq!(l.observe(&end(1), at(21)), Decision::Ignore);
    assert_eq!(l.heartbeat_at, Some(at(12)));
    assert_eq!(l.link(at(21)), "online");
    let mut collision = frame(2);
    collision.connection_id = "other".into();
    assert_eq!(l.observe(&collision, at(24)), Decision::Conflict);
}
#[test]
fn will_before_online_seals_that_connection() {
    let mut l = Latest::pending(frame(1).origin());
    assert_eq!(l.observe(&end(2), at(11)), Decision::Update);
    assert_eq!(l.observe(&frame(2), at(12)), Decision::Ignore);
    assert_eq!(l.link(at(12)), "offline");
    assert_eq!(l.observe(&frame(3), at(13)), Decision::Update);
    assert_eq!(l.link(at(13)), "online");
}
#[test]
fn stale_or_duplicate_presence_does_not_extend_liveness() {
    let now = at(10);
    let mut l = Latest::pending(frame(4).origin());
    l.observe(&frame(4), now);
    assert_eq!(l.observe(&frame(4), at(60)), Decision::Ignore);
    assert_eq!(l.link(now + Duration::seconds(89)), "online");
    assert_eq!(l.link(now + Duration::seconds(90)), "lost");
    let mut hb = frame(4);
    if let Body::Presence(p) = &mut hb.body {
        p.kind = PresenceKind::Heartbeat;
    }
    hb.stream_seq += 1;
    assert_eq!(l.observe(&hb, at(101)), Decision::Ignore);
    hb.sent_at = at(101);
    assert_eq!(l.observe(&hb, at(101)), Decision::Update);
    assert_eq!(l.link(at(102)), "online");
}
