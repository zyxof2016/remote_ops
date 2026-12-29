//! Trust boundary for an independent recording gateway. No host credentials,
//! terminal I/O or authenticator responses enter the control plane.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Level {
    Routine,
    Elevated,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    deployment_id: String,
    subject: String,
    login: String,
    role: String,
    level: Level,
    public_key: String,
}
impl Policy {
    pub(super) fn validate(&self) -> anyhow::Result<()> {
        let key = URL_SAFE_NO_PAD.decode(&self.public_key)?;
        ensure!(
            valid_id(&self.deployment_id)
                && valid_id(&self.role)
                && valid_id(&self.login)
                && self
                    .login
                    .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && !matches!(
                    self.login.to_ascii_lowercase().as_str(),
                    "root" | "administrator" | "system"
                )
                && (1..=128).contains(&self.subject.len())
                && self
                    .subject
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.@+".contains(&c))
                && key.len() == 32
                && key.iter().any(|b| *b != 0),
            "invalid personal gateway policy"
        );
        Ok(())
    }
    pub(super) fn snapshot(&self) -> Value {
        json!({"deployment_id":self.deployment_id,"subject":self.subject,"login":self.login,
               "role":self.role,"level":self.level,"key_sha256":auth::digest(&self.public_key)})
    }
    pub(super) fn bind(&self, p: &mut Plan, deployment: Option<&str>) -> Api<()> {
        let elevated = self.level == Level::Elevated;
        check(
            deployment == Some(&self.deployment_id)
                && p.actions == ["terminal"]
                && p.minutes <= if elevated { 5 } else { 15 },
        )?;
        p.dual_review |= elevated;
        p.host_access = Some(self.snapshot());
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    iat: i64,
    exp: i64,
    org_id: String,
    provider: String,
    approval_id: String,
    device_id: String,
    deployment_id: String,
    actor: String,
    login: String,
    role: String,
    ticket_sha256: String,
    recording_id: String,
    event: Event,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Redeem {
        factor: String,
        mfa_at: i64,
        recording_ready: bool,
    },
    Disconnected {
        reason: String,
        ended_at: i64,
    },
    Recorded {
        complete: bool,
        bytes: u64,
        sha256: String,
    },
}
fn denied() -> Problem {
    Problem(403, "gateway_proof_invalid")
}
impl Policy {
    fn verify(&self, b: &Exchange, org: &str, plan: &Plan) -> Api<Event> {
        let token = b
            .proof
            .as_deref()
            .filter(|s| s.len() <= 4096)
            .ok_or_else(denied)?;
        let mut rules = Validation::new(Algorithm::EdDSA);
        rules.set_audience(&["remote-ops:host:v1"]);
        rules.leeway = 0;
        let key = DecodingKey::from_ed_components(&self.public_key).map_err(|_| denied())?;
        let signed = decode::<Claims>(token, &key, &rules).map_err(|_| denied())?;
        let c = signed.claims;
        let now = Utc::now().timestamp();
        if signed.header.typ.as_deref() != Some("JWT")
            || c.aud != "remote-ops:host:v1"
            || Some(&c.iss) != plan.gateway.as_ref()
            || c.sub != self.subject
            || c.org_id != org
            || Some(&c.provider) != plan.provider.as_ref()
            || c.approval_id != b.approval_id
            || c.device_id != b.device_id
            || c.deployment_id != self.deployment_id
            || c.deployment_id != b.deployment_id
            || Some(&c.actor) != b.actor.as_ref()
            || c.login != self.login
            || c.role != self.role
            || c.ticket_sha256 != auth::digest(&b.token)
            || Some(&c.recording_id) != b.recording_id.as_ref()
            || !(now - 60..=now).contains(&c.iat)
            || c.exp <= now
            || c.exp > c.iat + 60
        {
            return Err(denied());
        }
        let ok = match &c.event {
            Event::Redeem {
                factor,
                mfa_at,
                recording_ready,
            } => {
                b.action == "redeem"
                    && factor == "webauthn"
                    && *recording_ready
                    && (now - 60..=c.iat).contains(mfa_at)
            }
            Event::Disconnected { reason, ended_at } => {
                b.action == "disconnected"
                    && *ended_at <= c.iat
                    && matches!(
                        reason.as_str(),
                        "revoked"
                            | "lease_expired"
                            | "user_exit"
                            | "recording_failed"
                            | "gateway_error"
                    )
            }
            Event::Recorded {
                complete,
                bytes,
                sha256,
            } => {
                b.action == "recorded"
                    && *complete
                    && *bytes > 0
                    && sha256.len() == 64
                    && sha256
                        .bytes()
                        .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
                    && sha256.bytes().any(|x| x != b'0')
            }
        };
        if !ok {
            return Err(denied());
        }
        Ok(c.event)
    }
}

// Caller holds the organization and ticket locks. A receipt may arrive after
// revocation. Neither receipt grants a lease, even when retried.
pub(super) async fn attest(
    tx: &mut Tx,
    u: &User,
    b: &Exchange,
    plan: &Plan,
    policy: &Policy,
    evidence: &mut Value,
) -> Api<bool> {
    let event = policy.verify(b, &u.org, plan)?;
    let key = &b.approval_id;
    let dev = &b.device_id;
    let rec = b.recording_id.as_deref().ok_or_else(denied)?;
    if let Event::Redeem { mfa_at, .. } = event {
        let valid:bool=sqlx::query_scalar(
          "SELECT (SELECT max(at) FROM ops.audit_log WHERE org_id=$1 AND device_id=$2
             AND action='work_event' AND details->>'approval_id'=$3 AND details->>'kind'='terminal')
             < to_timestamp($4::bigint + 1)
           AND NOT EXISTS(SELECT FROM ops.work_tickets t JOIN ops.approvals a USING(org_id,approval_id)
             WHERE t.org_id=$1 AND t.kind='terminal' AND t.recording_id=$5 AND a.scope#>>'{parameters,gateway}'=$6)")
            .bind(&u.org).bind(dev).bind(key).bind(mfa_at).bind(rec).bind(&plan.gateway)
            .fetch_one(&mut **tx).await?;
        if !valid {
            return Err(denied());
        }
    }
    evidence["attestation"] = json!(&event);
    if b.action == "redeem" {
        return Ok(false);
    }
    let prior: Option<Value> = sqlx::query_scalar(
        "SELECT details->'result' FROM ops.audit_log WHERE org_id=$1 AND device_id=$2
         AND action='work_event' AND details->>'approval_id'=$3 AND details->>'kind'=$4 LIMIT 1",
    )
    .bind(&u.org)
    .bind(dev)
    .bind(key)
    .bind(&b.action)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(old) = prior {
        if old != *evidence {
            return Err(Problem(409, "gateway_receipt_conflict"));
        }
        return Ok(true);
    }
    match event {
        Event::Disconnected { reason, ended_at } => {
            let valid:bool=sqlx::query_scalar(
              "SELECT claimed_at IS NOT NULL AND claimed_at < to_timestamp($3::bigint + 1)
                AND (NOT $4 OR EXISTS(SELECT FROM ops.audit_log WHERE org_id=$1 AND device_id=$5
                    AND action='revoke_approval' AND details->>'approval_id'=$2 AND at<to_timestamp($3::bigint + 1)))
                FROM ops.work_tickets WHERE org_id=$1 AND approval_id=$2 AND kind='terminal'")
                .bind(&u.org).bind(key).bind(ended_at).bind(reason=="revoked").bind(dev)
                .fetch_one(&mut **tx).await?;
            if !valid {
                return Err(denied());
            }
            sqlx::query("UPDATE ops.work_tickets SET login_digest='' WHERE org_id=$1 AND approval_id=$2 AND kind='terminal'")
                .bind(&u.org).bind(key).execute(&mut **tx).await?;
        }
        Event::Recorded { .. } => {
            let ok:bool=sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM ops.audit_log WHERE org_id=$1 AND device_id=$2
                  AND action='work_event' AND details->>'approval_id'=$3 AND details->>'kind'='disconnected'
                  AND details#>>'{result,recording_id}'=$4 AND details#>>'{result,attestation,reason}'<>'recording_failed')")
                .bind(&u.org).bind(dev).bind(key).bind(rec).fetch_one(&mut **tx).await?;
            if !ok {
                return Err(Problem(409, "gateway_recording_unverified"));
            }
        }
        _ => return Err(denied()),
    }
    Ok(false)
}

// Browser leases expire independently of a gateway's disconnect and archive.
// Keep outstanding evidence visible even when the approval is no longer active.
pub(super) async fn pending(app: &App, u: &User) -> Api<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object('id',a.approval_id,'device_id',d.device_id,'ticket',a.ticket,
          'provider',a.scope#>>'{parameters,provider}','revoked',a.state='revoked','deadline',r.deadline,
          'reason',(SELECT e.details#>>'{result,attestation,reason}' FROM ops.audit_log e
            WHERE e.org_id=t.org_id AND e.device_id=d.device_id AND e.action='work_event'
            AND e.details->>'approval_id'=t.approval_id AND e.details->>'kind'='disconnected' LIMIT 1))
         FROM ops.work_tickets t JOIN ops.work_rooms r USING(org_id,approval_id)
         JOIN ops.approvals a USING(org_id,approval_id) JOIN ops.approval_items i USING(org_id,approval_id)
         JOIN ops.devices d USING(org_id,device_id)
         WHERE t.org_id=$1 AND t.kind='terminal' AND t.claimed_at IS NOT NULL AND t.closed_at IS NULL
           AND a.scope#>'{parameters,host_access}' IS NOT NULL AND ops.visible_device(d.org_id,$2,d.device_id)
           AND ((a.applicant=$2 AND ops.allowed(d.org_id,$2,'operator',d.group_id,d.device_id))
           OR ops.allowed(d.org_id,$2,'auditor',d.group_id,d.device_id) OR ops.allowed(d.org_id,$2,'approver',NULL,NULL))
           ORDER BY t.claimed_at LIMIT 500")
        .bind(&u.org).bind(&u.user).fetch_all(&app.db).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            deployment_id: "dep".into(),
            subject: "person@example.invalid".into(),
            role: "observer".into(),
            login: "observer".into(),
            level: Level::Routine,
            public_key: URL_SAFE_NO_PAD.encode([1; 32]),
        }
    }
    #[test]
    fn personal_mapping_and_approval_are_server_owned() {
        let mut h = policy();
        assert!(h.validate().is_ok());
        for user in ["root", "Administrator", "system", "0", "-login", ""] {
            h.login = user.into();
            assert!(h.validate().is_err());
        }
        let mut h = policy();
        let plan = |minutes, actions: Value| {
            parse(json!({"purpose":"workbench","actions":actions,
                "starts_at":Utc::now(),"minutes":minutes,"provider":"test"}))
            .ok()
            .unwrap()
        };
        let mut p = plan(15, json!(["terminal"]));
        assert!(h.bind(&mut p, Some("old")).is_err());
        assert!(h.bind(&mut p, Some("dep")).is_ok());
        assert!(!p.dual_review);
        assert!(p.validate(Utc::now() + chrono::Duration::hours(1)).is_err());
        assert!(h
            .bind(&mut plan(5, json!(["terminal", "metrics"])), Some("dep"))
            .is_err());
        h.level = Level::Elevated;
        assert!(h
            .bind(&mut plan(15, json!(["terminal"])), Some("dep"))
            .is_err());
        let mut p = plan(5, json!(["terminal"]));
        assert!(h.bind(&mut p, Some("dep")).is_ok() && p.dual_review);
        h.public_key = URL_SAFE_NO_PAD.encode([2; 32]);
        assert_ne!(p.host_access.unwrap(), h.snapshot());
    }
}
