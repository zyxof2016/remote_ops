-- Additive console extension. Delivery runs outside the source transaction.
BEGIN;
SET LOCAL lock_timeout='2s';
CREATE TABLE IF NOT EXISTS ops.notice_channels (
  org_id ops.ref_id REFERENCES ops.organizations, id ops.ref_id, name text NOT NULL,
  kind text NOT NULL CHECK(kind IN ('wecom','dingtalk','email')),
  sealed bytea NOT NULL, version bigint NOT NULL DEFAULT 1,
  enabled boolean NOT NULL DEFAULT false, verified timestamptz, archived boolean NOT NULL DEFAULT false,
  topics text[] NOT NULL DEFAULT '{}', group_id ops.ref_id, critical_only boolean NOT NULL DEFAULT false,
  quiet_from smallint,quiet_until smallint,
  changed timestamptz NOT NULL DEFAULT clock_timestamp(), last_attempt timestamptz,
  PRIMARY KEY(org_id,id), FOREIGN KEY(org_id,group_id) REFERENCES ops.device_groups,
  CHECK(NOT enabled OR (verified IS NOT NULL AND NOT archived AND cardinality(topics)>0)),
  CHECK ((quiet_from IS NULL)=(quiet_until IS NULL) AND quiet_from BETWEEN 0 AND 1439 AND quiet_until BETWEEN 0 AND 1439)
);
CREATE UNIQUE INDEX IF NOT EXISTS notice_names ON ops.notice_channels(org_id,name) WHERE NOT archived;
CREATE TABLE IF NOT EXISTS ops.notice_events (
  org_id ops.ref_id REFERENCES ops.organizations,id text DEFAULT replace(gen_random_uuid()::text,'-',''),
  topic text NOT NULL CHECK(topic IN ('alert','missed','transfer','approval','handover','test')),
  phase text NOT NULL, ref ops.ref_id NOT NULL, rev bigint NOT NULL, target ops.ref_id,
  device_id ops.ref_id, group_id ops.ref_id, severity text, amount integer,
  at timestamptz NOT NULL DEFAULT clock_timestamp(), deadline timestamptz, processed boolean NOT NULL DEFAULT false,
  PRIMARY KEY(org_id,id)
);
CREATE UNIQUE INDEX IF NOT EXISTS notice_once ON ops.notice_events(org_id,topic,phase,ref,rev,coalesce(group_id::text,'')) WHERE topic<>'test';
CREATE INDEX IF NOT EXISTS notice_pending ON ops.notice_events(at) WHERE NOT processed;
CREATE INDEX IF NOT EXISTS notice_expiry ON ops.notice_events(deadline) WHERE topic='approval' AND phase='pending';
CREATE TABLE IF NOT EXISTS ops.notice_scans (
 org_id ops.ref_id,shift_id ops.ref_id,PRIMARY KEY(org_id,shift_id),
 FOREIGN KEY(org_id,shift_id) REFERENCES ops.patrol_shifts
);
CREATE TABLE IF NOT EXISTS ops.notice_mail (
 org_id ops.ref_id,event_id text,recipient ops.ref_id, read_at timestamptz,
 PRIMARY KEY(org_id,event_id,recipient), FOREIGN KEY(org_id,event_id) REFERENCES ops.notice_events,
 FOREIGN KEY(org_id,recipient) REFERENCES ops.members
);
CREATE INDEX IF NOT EXISTS notice_by_user ON ops.notice_mail(org_id,recipient,read_at);
CREATE TABLE IF NOT EXISTS ops.notice_jobs (
 org_id ops.ref_id, id text DEFAULT replace(gen_random_uuid()::text,'-',''),
 channel_id ops.ref_id NOT NULL, version bigint NOT NULL,event_id text NOT NULL,
 status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','sending','submitted','failed','cancelled','unknown')),
 reason text, attempts integer NOT NULL DEFAULT 0, next_at timestamptz NOT NULL DEFAULT now(),
 updated timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(org_id,id), UNIQUE(org_id,channel_id,event_id),
 FOREIGN KEY(org_id,channel_id) REFERENCES ops.notice_channels,
 FOREIGN KEY(org_id,event_id) REFERENCES ops.notice_events
);
CREATE INDEX IF NOT EXISTS notice_ready ON ops.notice_jobs(next_at) WHERE status IN ('queued','sending');
CREATE INDEX IF NOT EXISTS notice_recent ON ops.notice_jobs(org_id,updated DESC);

-- Capture identifiers only. Do not copy secrets, approval scope, notes or monitoring evidence.
CREATE OR REPLACE FUNCTION ops.capture_notice() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 CASE TG_TABLE_NAME
 WHEN 'alert_events' THEN
  IF NEW.kind IN ('fired','recovered') THEN
   INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,device_id,group_id,severity)
    SELECT a.org_id,'alert',NEW.kind,NEW.alert_id,NEW.version,d.device_id,d.group_id,a.severity
      FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id)
      WHERE a.org_id=NEW.org_id AND a.alert_id=NEW.alert_id AND d.state='enabled'
      AND NOT EXISTS (SELECT FROM ops.maintenance_windows w WHERE w.org_id=d.org_id AND w.device_id=d.device_id
       AND w.cancelled_at IS NULL AND w.starts_at<=NEW.at AND w.ends_at>NEW.at AND w.rule_ids ? a.rule_id::text)
    ON CONFLICT DO NOTHING;
  END IF;
 WHEN 'approvals' THEN
  INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,target,deadline)
   VALUES(NEW.org_id,'approval',CASE WHEN NEW.state='pending' AND TG_OP='UPDATE' THEN 'second' ELSE NEW.state END,
    NEW.approval_id,NEW.version,NEW.applicant,NEW.redeem_by) ON CONFLICT DO NOTHING;
 WHEN 'incidents' THEN
  IF NEW.owner_id IS DISTINCT FROM OLD.owner_id THEN
   INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,target,device_id,group_id)
    SELECT NEW.org_id,'transfer','incident',NEW.incident_id,NEW.version,NEW.owner_id,a.device_id,d.group_id
    FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id)
    WHERE a.org_id=NEW.org_id AND a.alert_id=NEW.alert_id ON CONFLICT DO NOTHING;
  END IF;
 WHEN 'patrol_issues' THEN
  IF OLD.owner IS NOT NULL AND NEW.owner IS NOT NULL AND NEW.owner<>OLD.owner THEN
   INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,target,device_id,group_id)
    SELECT NEW.org_id,'transfer','patrol',NEW.id,NEW.version,NEW.owner,d.device_id,d.group_id
    FROM ops.devices d WHERE d.org_id=NEW.org_id AND d.device_id=NEW.device_id ON CONFLICT DO NOTHING;
  END IF;
 WHEN 'patrol_shifts' THEN
  IF NEW.recipient IS NOT NULL OR OLD.recipient IS NOT NULL THEN
   INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,target)
    VALUES(NEW.org_id,'handover',CASE WHEN NEW.accepted IS NOT NULL THEN 'accepted'
       WHEN NEW.recipient IS NULL THEN 'withdrawn' ELSE 'offered' END,NEW.id,NEW.version,
       CASE WHEN NEW.accepted IS NOT NULL THEN NEW.owner ELSE coalesce(NEW.recipient,OLD.recipient) END)
    ON CONFLICT DO NOTHING;
  END IF;
 END CASE;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION ops.capture_notice() FROM PUBLIC;
CREATE OR REPLACE TRIGGER capture_alert AFTER INSERT ON ops.alert_events FOR EACH ROW EXECUTE FUNCTION ops.capture_notice();
CREATE OR REPLACE TRIGGER capture_approval AFTER INSERT OR UPDATE OF version ON ops.approvals FOR EACH ROW EXECUTE FUNCTION ops.capture_notice();
CREATE OR REPLACE TRIGGER capture_incident AFTER UPDATE OF owner_id ON ops.incidents FOR EACH ROW EXECUTE FUNCTION ops.capture_notice();
CREATE OR REPLACE TRIGGER capture_finding AFTER UPDATE OF owner ON ops.patrol_issues FOR EACH ROW EXECUTE FUNCTION ops.capture_notice();
CREATE OR REPLACE TRIGGER capture_handover AFTER UPDATE OF recipient,accepted ON ops.patrol_shifts FOR EACH ROW EXECUTE FUNCTION ops.capture_notice();

-- A complete result (including an anomaly) counts towards coverage. Scope follows current deployment.
CREATE OR REPLACE FUNCTION ops.notice_missing(o text,s text,g text) RETURNS TABLE(device_group text,n integer)
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT d.group_id::text,count(*)::int FROM ops.patrol_shifts h
 JOIN ops.devices d ON d.org_id=h.org_id AND d.device_id=ANY(h.devices) AND d.state='enabled'
 LEFT JOIN ops.deployments p ON p.org_id=d.org_id AND p.device_id=d.device_id AND p.ended_at IS NULL
 WHERE h.org_id=o AND h.id=s AND h.ended IS NULL AND h.due<=now() AND (g IS NULL OR d.group_id=g)
 AND NOT EXISTS(SELECT FROM ops.patrol_items i WHERE i.org_id=d.org_id AND i.device_id=d.device_id
    AND i.checked>=h.started AND i.deployment=p.deployment_id AND i.status IN ('normal','warning','abnormal')
    AND NOT EXISTS(SELECT FROM jsonb_each(i.result->'checks') x WHERE x.value->>'state'='unknown'))
 GROUP BY d.group_id
$$;
CREATE INDEX IF NOT EXISTS notice_shift_due ON ops.patrol_shifts(due) WHERE ended IS NULL;

-- Recheck live state at dispatch and when showing personal tasks, including after a retry.
CREATE OR REPLACE FUNCTION ops.notice_live(e ops.notice_events) RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS(SELECT FROM ops.console_org_state WHERE org_id=e.org_id AND enabled) THEN RETURN false; END IF;
 IF e.device_id IS NOT NULL AND NOT EXISTS(SELECT FROM ops.devices WHERE org_id=e.org_id AND device_id=e.device_id
   AND group_id=e.group_id AND state='enabled') THEN RETURN false; END IF;
 CASE e.topic
 WHEN 'alert' THEN
  RETURN EXISTS(SELECT FROM ops.alert_instances a WHERE a.org_id=e.org_id AND a.alert_id=e.ref
    AND (a.recovered_at IS NULL)=(e.phase='fired')
    AND NOT EXISTS(SELECT FROM ops.maintenance_windows w WHERE w.org_id=a.org_id AND w.device_id=a.device_id
       AND w.cancelled_at IS NULL AND w.starts_at<=now() AND w.ends_at>now() AND w.rule_ids ? a.rule_id::text));
 WHEN 'missed','handover' THEN
  RETURN EXISTS(SELECT FROM ops.patrol_shifts s WHERE s.org_id=e.org_id AND s.id=e.ref
   AND (e.topic='missed' OR s.version=e.rev)
   AND NOT EXISTS(SELECT FROM unnest(s.devices) x LEFT JOIN ops.devices d ON d.org_id=s.org_id AND d.device_id=x
      WHERE d.state IS DISTINCT FROM 'enabled' OR NOT (ops.allowed(s.org_id,e.target,'operator',d.group_id,x)
         OR ops.allowed(s.org_id,e.target,'patrol_operator',d.group_id,x)))
   AND (e.topic<>'missed' OR EXISTS(SELECT FROM ops.notice_missing(e.org_id,e.ref,e.group_id))));
 WHEN 'transfer' THEN
   IF e.phase='patrol' THEN
     RETURN EXISTS(SELECT FROM ops.patrol_issues WHERE org_id=e.org_id AND id=e.ref AND owner=e.target AND closed IS NULL)
       AND (ops.allowed(e.org_id,e.target,'operator',e.group_id,e.device_id) OR ops.allowed(e.org_id,e.target,'patrol_operator',e.group_id,e.device_id));
   END IF;
   RETURN EXISTS(SELECT FROM ops.incidents WHERE org_id=e.org_id AND incident_id=e.ref AND owner_id=e.target AND state<>'closed')
       AND ops.allowed(e.org_id,e.target,'operator',e.group_id,e.device_id);
 WHEN 'approval' THEN
   RETURN EXISTS(SELECT FROM ops.approvals a WHERE a.org_id=e.org_id AND a.approval_id=e.ref AND a.version=e.rev AND
      CASE WHEN e.phase IN ('pending','second') THEN a.state='pending' AND a.redeem_by>now()
           WHEN e.phase='expired' THEN a.state='expired' OR (a.state='pending' AND a.redeem_by<=now())
           ELSE a.state=e.phase END);
 ELSE RETURN true;
 END CASE;
END $$;

CREATE OR REPLACE FUNCTION ops.notice_tick() RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 WITH due AS (SELECT s.org_id,s.id,s.owner,s.version,s.due FROM ops.patrol_shifts s
    WHERE s.ended IS NULL AND s.due<=now() AND NOT EXISTS(SELECT FROM ops.notice_scans x WHERE x.org_id=s.org_id AND x.shift_id=s.id)
    ORDER BY s.due LIMIT 20 FOR UPDATE OF s SKIP LOCKED),
 scanned AS (INSERT INTO ops.notice_scans SELECT org_id,id FROM due ON CONFLICT DO NOTHING RETURNING *)
 INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,target,group_id,amount,at)
    SELECT d.org_id,'missed','overdue',d.id,d.version,d.owner,m.device_group,m.n,d.due
    FROM due d JOIN scanned r ON r.org_id=d.org_id AND r.shift_id=d.id
    CROSS JOIN LATERAL ops.notice_missing(d.org_id,d.id,NULL) m ON CONFLICT DO NOTHING;

 INSERT INTO ops.notice_events(org_id,topic,phase,ref,rev,target,at)
 SELECT a.org_id,'approval','expired',a.approval_id,a.version,a.applicant,a.redeem_by
 FROM ops.approvals a JOIN ops.notice_events e ON a.org_id=e.org_id AND e.ref=a.approval_id
 WHERE e.topic='approval' AND e.phase='pending' AND e.deadline<=now() AND e.deadline>now()-interval '1 day'
 AND a.state='pending' AND a.redeem_by<=now()
 AND NOT EXISTS(SELECT FROM ops.notice_events t WHERE t.org_id=e.org_id AND t.topic='approval' AND t.ref=e.ref AND t.phase='expired')
 LIMIT 100 ON CONFLICT DO NOTHING;

 WITH batch AS (SELECT org_id,id FROM ops.notice_events WHERE NOT processed ORDER BY at LIMIT 100 FOR UPDATE SKIP LOCKED),
 events AS (UPDATE ops.notice_events e SET processed=true FROM batch b WHERE e.org_id=b.org_id AND e.id=b.id
    RETURNING e.*),
 mail AS (INSERT INTO ops.notice_mail(org_id,event_id,recipient)
    SELECT e.org_id,e.id,m.user_id FROM events e JOIN ops.members m USING(org_id)
    WHERE m.active AND e.topic NOT IN ('test','alert')
    AND CASE WHEN e.topic='approval' AND e.phase IN ('pending','second')
       THEN m.user_id<>e.target AND ops.allowed(e.org_id,m.user_id,'approver',NULL,NULL)
         AND (e.phase<>'second' OR NOT EXISTS(SELECT FROM ops.audit_log a WHERE a.org_id=e.org_id AND a.actor_id=m.user_id
             AND a.details->>'approval_id'=e.ref AND a.details->>'kind'='first_review'))
       ELSE m.user_id=e.target END
    ON CONFLICT DO NOTHING)
 INSERT INTO ops.notice_jobs(org_id,channel_id,version,event_id)
    SELECT e.org_id,c.id,c.version,e.id FROM events e JOIN ops.notice_channels c USING(org_id)
    WHERE c.enabled AND c.changed<=e.at AND e.topic=ANY(c.topics) AND (c.group_id IS NULL OR c.group_id=e.group_id)
       AND (NOT c.critical_only OR e.topic<>'alert' OR e.severity='critical')
    ON CONFLICT DO NOTHING;
END $$;
REVOKE ALL ON FUNCTION ops.notice_tick() FROM PUBLIC;
DO $grants$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
   GRANT SELECT,INSERT,UPDATE ON ops.notice_channels,ops.notice_jobs TO ops_runtime;
   GRANT SELECT,INSERT,UPDATE(read_at) ON ops.notice_mail TO ops_runtime;
   GRANT SELECT,INSERT,UPDATE(processed) ON ops.notice_events TO ops_runtime;
   GRANT SELECT,INSERT ON ops.notice_scans TO ops_runtime;
   GRANT EXECUTE ON FUNCTION ops.notice_tick() TO ops_runtime;
 END IF;
END $grants$;
COMMIT;
