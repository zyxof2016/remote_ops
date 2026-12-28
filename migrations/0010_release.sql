SET LOCAL search_path = ops, pg_catalog, public;
CREATE OR REPLACE VIEW current_bindings AS
SELECT r.* FROM role_bindings r JOIN members m USING(org_id,user_id)
 WHERE m.active AND r.revoked_at IS NULL AND r.valid_from<=statement_timestamp()
 AND r.valid_until>statement_timestamp()
 AND r.role IN ('viewer','operator','monitoring_admin','device_admin','approver','security_admin','auditor','release_manager');

CREATE TABLE packages (
    org_id ref_id REFERENCES organizations, target platform, package_version text,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'), registered_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(org_id,target,package_version)
);
CREATE SEQUENCE config_version_seq START 2;
SELECT setval('config_version_seq',greatest(1,coalesce(max(version),1))+1,false) FROM config_revisions;
CREATE UNIQUE INDEX config_number ON config_revisions(org_id,version);
ALTER TABLE deployments ADD COLUMN config_version seq_no NOT NULL DEFAULT 1;
ALTER TABLE rollouts ADD COLUMN max_parallel integer NOT NULL DEFAULT 1 CHECK(max_parallel BETWEEN 1 AND 100),
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(), ADD UNIQUE(org_id,approval_id);
ALTER TABLE rollout_targets ADD COLUMN ordinal integer, ADD COLUMN source_version seq_no,
    ADD COLUMN source_deployment ref_id, ADD COLUMN observed_since timestamptz,
    ADD COLUMN deadline timestamptz, ADD COLUMN last_seen timestamptz,
    ADD UNIQUE(org_id,rollout_id,ordinal),
    ADD FOREIGN KEY(org_id,device_id,source_deployment) REFERENCES deployments;
CREATE INDEX verifying ON rollout_targets(org_id,rollout_id) WHERE state IN ('verifying','unconfirmed');
CREATE INDEX audit_org ON audit_log(org_id,at DESC,audit_ref);
ALTER TABLE notification_deliveries ADD COLUMN first_failure timestamptz;
ALTER TABLE duty_shifts ADD COLUMN cancelled_at timestamptz;
CREATE INDEX current_shift ON duty_shifts(org_id,group_id,tier,ends_at) WHERE cancelled_at IS NULL;

CREATE FUNCTION on_call(o text,g text,t integer) RETURNS text LANGUAGE sql STABLE AS $$
 SELECT s.user_id FROM ops.duty_shifts s WHERE s.org_id=o AND s.group_id=g AND s.tier=t
   AND s.cancelled_at IS NULL AND s.starts_at<=now() AND s.ends_at>now()
   AND ops.allowed(o,s.user_id,'operator',g,NULL)
 ORDER BY s.starts_at DESC LIMIT 1
$$;

-- Tier zero is the initial audience. Warning notifications go to the group first.
CREATE FUNCTION audience(o text,g text,severity text,n integer,fallback text)
 RETURNS text LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN severity='critical' AND n=0 THEN coalesce(ops.on_call(o,g,0),fallback)
             WHEN severity='critical' THEN ops.on_call(o,g,n)
             WHEN severity='warning' AND n=1 THEN ops.on_call(o,g,0)
             ELSE fallback END
$$;

CREATE OR REPLACE FUNCTION enqueue_alert() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.kind='recovered' OR NEW.kind='acknowledged' THEN
        UPDATE ops.notification_deliveries SET status='cancelled',updated_at=now()
        WHERE org_id=NEW.org_id AND alert_id=NEW.alert_id AND status='queued' AND version<NEW.version
          AND (NEW.kind='recovered' OR escalation>0);
    END IF;
    IF NEW.kind NOT IN ('fired','recovered') THEN RETURN NEW; END IF;
    INSERT INTO ops.notification_deliveries
        (org_id,alert_id,version,escalation,channel,recipient,status,next_at,route_version,group_id)
    SELECT NEW.org_id,NEW.alert_id,NEW.version,0,'webhook',
      ops.audience(d.org_id,d.group_id,a.severity,0,r.policy->>'recipient'),'queued',now(),r.version,d.group_id
    FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id)
    JOIN ops.notification_routes r USING(org_id,group_id)
    WHERE a.org_id=NEW.org_id AND a.alert_id=NEW.alert_id AND r.active AND r.policy->>'channel'='webhook'
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END $$;

-- Recompute for shift hand-off. The delivery PK deduplicates worker retries and multiple servers.
CREATE FUNCTION promote_notifications(unit_seconds integer) RETURNS void LANGUAGE sql AS $$
 WITH due AS (
   SELECT a.org_id,a.alert_id,e.version,d.group_id,r.version AS route_version,n,
       ops.audience(a.org_id,d.group_id,a.severity,n,r.policy->>'recipient') AS recipient
   FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id)
   JOIN ops.alert_events e USING(org_id,alert_id)
   JOIN ops.notification_routes r USING(org_id,group_id)
   CROSS JOIN generate_series(0,2) AS n
   LEFT JOIN LATERAL (
     SELECT max(ends_at) AS last_end FROM ops.maintenance_windows w
     WHERE w.org_id=a.org_id AND w.device_id=a.device_id AND w.rule_ids ? a.rule_id::text
       AND w.cancelled_at IS NULL AND w.starts_at<=now() AND w.ends_at>a.fired_at
   ) silence ON true
   WHERE a.ack_at IS NULL AND a.recovered_at IS NULL AND e.kind='fired' AND d.state='enabled'
    AND r.active AND r.policy->>'channel'='webhook' AND a.severity IN ('critical','warning')
    AND (n<2 OR a.severity='critical')
    AND greatest(a.fired_at,silence.last_end)<=now()
    AND (n=0 OR now()>=greatest(a.fired_at,silence.last_end)+make_interval(secs=>unit_seconds*
         CASE WHEN a.severity='warning' THEN 30 WHEN n=1 THEN 5 ELSE 15 END)
       OR (n=1 AND a.severity='critical' AND EXISTS(
         SELECT 1 FROM ops.notification_deliveries x WHERE x.org_id=a.org_id AND x.alert_id=a.alert_id
          AND x.escalation=0 AND (x.status IN ('failed','unknown') OR x.first_failure IS NOT NULL))))
 )
 INSERT INTO ops.notification_deliveries(org_id,alert_id,version,escalation,channel,recipient,status,next_at,route_version,group_id)
 SELECT org_id,alert_id,version,n,'webhook',recipient,'queued',now(),route_version,group_id
 FROM due WHERE recipient IS NOT NULL ON CONFLICT DO NOTHING
$$;
