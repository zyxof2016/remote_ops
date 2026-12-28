//! Verify the deployment authority's detached signature before confirming revocations.
use anyhow::{ensure, Context, Result};
use chrono::Utc;
use ops_mqtt::required;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Leaf {
    pub epoch: i64,
    pub serial: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    purpose: String,
    reference: String,
    org_id: String,
    device_id: String,
    change_id: String,
    kind: String,
    issued_at: i64,
    expires_at: i64,
    revoked: Vec<Leaf>,
    replacement: Option<Leaf>,
    connections_drained: bool,
    ca_sha256: String,
    crl_sha256: String,
    acl_sha256: String,
}

impl Evidence {
    fn check(
        &self,
        scope: (&str, &str, &str, &str),
        removed: &[Leaf],
        next: Option<&Leaf>,
        now: i64,
    ) -> Result<()> {
        let (org, device, change, kind) = scope;
        ensure!(
            self.purpose == "remote-ops-broker-v1"
                && self.connections_drained
                && ops_protocol::valid_id(&self.reference)
                && self.org_id == org
                && self.device_id == device
                && self.change_id == change
                && self.kind == kind
                && self.revoked == removed
                && self.replacement.as_ref() == next
                && (now - 600..=now + 30).contains(&self.issued_at)
                && self.expires_at > now
                && self.expires_at > self.issued_at
                && self.expires_at <= self.issued_at + 600
                && [&self.ca_sha256, &self.crl_sha256, &self.acl_sha256]
                    .iter()
                    .all(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid, stale or mismatched broker evidence"
        );
        Ok(())
    }
}

pub fn verify(
    org: &str,
    device: &str,
    change: &str,
    kind: &str,
    removed: &[Leaf],
    next: Option<&Leaf>,
) -> Result<serde_json::Value> {
    let payload = fs::read(required("OPS_BROKER_EVIDENCE_FILE")?)?;
    ensure!(payload.len() <= 65536, "oversized evidence");
    let key = fs::read(required("OPS_BROKER_PUBLIC_KEY")?)?;
    let raw = key
        .strip_prefix(&[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ])
        .context("expected Ed25519 SPKI DER")?;
    let signature = fs::read(required("OPS_BROKER_SIGNATURE")?)?;
    UnparsedPublicKey::new(&ED25519, raw)
        .verify(&payload, &signature)
        .map_err(|_| anyhow::anyhow!("broker evidence signature failed"))?;
    let doc: Evidence = serde_json::from_slice(&payload)?;
    let issuer = fs::read(required("OPS_BROKER_ISSUER")?)?;
    ensure!(
        doc.ca_sha256 == format!("{:x}", Sha256::digest(&issuer)),
        "wrong broker issuing authority"
    );
    doc.check(
        (org, device, change, kind),
        removed,
        next,
        Utc::now().timestamp(),
    )?;
    Ok(
        serde_json::json!({"change_id":change,"evidence":doc.reference,
        "statement_sha256":format!("{:x}",Sha256::digest(&payload)),
        "signer_sha256":format!("{:x}",Sha256::digest(&key)),
        "ca_sha256":doc.ca_sha256,"acl_sha256":doc.acl_sha256,"crl_sha256":doc.crl_sha256}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_change_and_serial_set_required() {
        let mut e = Evidence {
            purpose: "remote-ops-broker-v1".into(),
            reference: "case_01".into(),
            org_id: "a".into(),
            device_id: "d".into(),
            change_id: "c".into(),
            kind: "quarantine".into(),
            issued_at: 1000,
            expires_at: 1300,
            revoked: vec![Leaf {
                epoch: 1,
                serial: "10".into(),
            }],
            replacement: None,
            connections_drained: true,
            ca_sha256: "a".repeat(64),
            acl_sha256: "b".repeat(64),
            crl_sha256: "c".repeat(64),
        };
        let check = |e: &Evidence, change: &str, time: i64| {
            e.check(("a", "d", change, "quarantine"), &e.revoked, None, time)
        };
        assert!(check(&e, "c", 1100).is_ok());
        assert!(check(&e, "other", 1100).is_err());
        assert!(check(&e, "c", 1300).is_err());
        assert!(e
            .check(("a", "d", "c", "quarantine"), &[], None, 1100)
            .is_err());
        e.connections_drained = false;
        assert!(check(&e, "c", 1100).is_err());
    }
}
