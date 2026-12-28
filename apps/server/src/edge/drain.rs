//! Sign live-gate evidence only after all matching public sessions are gone.
//! Multi-epoch and manually provisioned deployments require external evidence.
use super::*;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::sync::Mutex;

#[derive(Default)]
pub(super) struct Active(Mutex<HashMap<String, usize>>);
pub(super) struct Guard<'a>(&'a Active, String);
impl Active {
    pub fn track(&self, key: &str) -> Guard<'_> {
        *self.0.lock().unwrap().entry(key.into()).or_default() += 1;
        Guard(self, key.into())
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let mut active = self.0 .0.lock().unwrap();
        if let Some(n) = active.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                active.remove(&self.1);
            }
        }
    }
}
pub(super) fn signer() -> Result<Option<Ed25519KeyPair>> {
    std::env::var_os("OPS_EDGE_SIGNER")
        .map(|path| -> Result<Ed25519KeyPair> {
            let k = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&std::fs::read(path)?)
                .map_err(|_| anyhow::anyhow!("bad evidence key"))?;
            let pin = std::fs::read(required("OPS_EDGE_PIN")?)?;
            ensure!(
                pin.len() == 44 && &pin[12..] == k.public_key().as_ref(),
                "untrusted evidence key"
            );
            Ok(k)
        })
        .transpose()
}
impl Edge {
    pub(super) async fn confirm_drained(&self) -> Result<()> {
        let Some(proof) = &self.proof else {
            return Ok(());
        };
        let legacy = match self.legacy.as_ref() {
            Some(path) if path.try_exists()? => std::fs::read_to_string(path)?.trim().to_owned(),
            _ => String::new(),
        };
        let mut tx = self.db.begin().await?;
        let rows:Vec<(String,String,String,String,String)>=sqlx::query_as(
         "SELECT d.org_id::text,d.device_id::text,h.change_id::text,h.kind::text,c.issuer_serial
          FROM ops.device_changes h JOIN ops.devices d USING(org_id,device_id) JOIN ops.device_credentials c USING(org_id,device_id)
          WHERE h.state='pending' AND h.kind IN ('disable','quarantine') AND d.state IN ('quarantined','disabled')
          AND c.identity_epoch=1 AND c.state='revoked' AND c.removal_confirmed_at IS NULL AND c.revoked_at<clock_timestamp()-interval '2 seconds'
          AND EXISTS (SELECT 1 FROM ops.device_changes e WHERE e.device_id=d.device_id AND e.kind='enroll' AND e.details->>'source'='activation')
          AND NOT EXISTS (SELECT 1 FROM ops.device_credentials x WHERE x.device_id=d.device_id AND x.identity_epoch<>1)
          AND NOT (SELECT frozen FROM ops.ingest_lease)
          LIMIT 32 FOR UPDATE OF d,h,c SKIP LOCKED").fetch_all(&mut *tx).await?;
        for (org, dev, change, kind, serial) in rows {
            if dev == legacy
                || self.active.0.lock().unwrap().contains_key(&dev)
                || self.policy.borrow().grants.keys().any(|k| k.0 == dev)
            {
                continue;
            }
            let statement=json!({"purpose":"remote-ops-live-gate-v1","org_id":org,"device_id":dev,"change_id":change,
                "kind":kind,"serial":serial,"epoch":1,"drained":true,"checked_at":Utc::now()}).to_string();
            let sig = base64::engine::general_purpose::STANDARD
                .encode(proof.sign(statement.as_bytes()).as_ref());
            let details = json!({"evidence":"live_gate","statement":statement,"signature":sig,"signer_sha256":format!("{:x}",Sha256::digest(proof.public_key().as_ref()))});
            sqlx::query("UPDATE ops.device_credentials SET removal_confirmed_at=now() WHERE device_id=$1 AND issuer_serial=$2 AND state='revoked'").bind(&dev).bind(&serial).execute(&mut *tx).await?;
            sqlx::query("UPDATE ops.device_changes SET state='confirmed',version=version+1,details=details||$3 WHERE org_id=$1 AND change_id=$2").bind(&org).bind(&change).bind(&details).execute(&mut *tx).await?;
            sqlx::query("INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,device_id,action,outcome,trace_id,details) VALUES($1,gen_random_uuid()::text,'broker_edge',$2,'broker_confirm','ok',gen_random_uuid()::text,$3)")
             .bind(&org).bind(&dev).bind(details).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
