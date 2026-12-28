SET LOCAL search_path=ops,pg_catalog,public;

-- The source alert and its recovery time are owned solely by monitoring.
CREATE TABLE incidents (
  org_id ref_id, incident_id ref_id, alert_id ref_id NOT NULL,
  owner_id ref_id NOT NULL, state text NOT NULL DEFAULT 'assigned'
    CHECK (state IN ('assigned','executing','verifying','closed')),
  approval_id ref_id, version seq_no NOT NULL DEFAULT 1,
  opened_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz, finished_at timestamptz, closed_at timestamptz,
  PRIMARY KEY(org_id,incident_id), UNIQUE(org_id,alert_id),
  FOREIGN KEY(org_id,alert_id) REFERENCES alert_instances,
  FOREIGN KEY(org_id,owner_id) REFERENCES members,
  FOREIGN KEY(org_id,approval_id) REFERENCES approvals,
  CHECK ((state='closed')=(closed_at IS NOT NULL))
);
CREATE INDEX incident_queue ON incidents(org_id,owner_id,state,updated_at);
CREATE TABLE incident_events (
  org_id ref_id,incident_id ref_id,version seq_no,actor_id ref_id NOT NULL,
  kind text NOT NULL, note text NOT NULL, at timestamptz NOT NULL DEFAULT now(), details jsonb NOT NULL,
  PRIMARY KEY(org_id,incident_id,version), FOREIGN KEY(org_id,incident_id) REFERENCES incidents,
  FOREIGN KEY(org_id,actor_id) REFERENCES members
);
INSERT INTO incidents(org_id,incident_id,alert_id,owner_id,opened_at,updated_at)
 SELECT org_id,gen_random_uuid()::text,alert_id,ack_by,ack_at,ack_at FROM alert_instances
 WHERE ack_by IS NOT NULL AND recovered_at IS NULL;
INSERT INTO incident_events SELECT org_id,incident_id,1,owner_id,'open','从未恢复的已接手告警转入',opened_at,'{}' FROM incidents;

CREATE TABLE inbox_routes (
  org_id ref_id, group_id ref_id, recipient ref_id NOT NULL, enabled boolean NOT NULL,
  version seq_no NOT NULL DEFAULT 1, PRIMARY KEY(org_id,group_id),
  FOREIGN KEY(org_id,group_id) REFERENCES device_groups, FOREIGN KEY(org_id,recipient) REFERENCES members
);
CREATE TABLE inbox_events (
  org_id ref_id, alert_id ref_id, version seq_no, recipient ref_id NOT NULL,
  kind text NOT NULL, at timestamptz NOT NULL, read_at timestamptz,
  PRIMARY KEY(org_id,alert_id,version), FOREIGN KEY(org_id,alert_id,version) REFERENCES alert_events,
  FOREIGN KEY(org_id,recipient) REFERENCES members
);
CREATE INDEX inbox_recipient ON inbox_events(org_id,recipient,at DESC);
CREATE FUNCTION alert_inbox() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.kind IN ('fired','recovered') THEN
   INSERT INTO ops.inbox_events(org_id,alert_id,version,recipient,kind,at)
   SELECT a.org_id,a.alert_id,NEW.version,dest.person,NEW.kind,NEW.at
    FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id)
    JOIN ops.inbox_routes r USING(org_id,group_id)
    CROSS JOIN LATERAL (SELECT coalesce(case when ops.allowed(a.org_id,i.owner_id,'operator',d.group_id,d.device_id) then i.owner_id end,ops.on_call(a.org_id,d.group_id,0),r.recipient) person
       FROM (SELECT 1) seed LEFT JOIN ops.incidents i ON i.org_id=a.org_id AND i.alert_id=a.alert_id) dest
    WHERE a.org_id=NEW.org_id AND a.alert_id=NEW.alert_id AND r.enabled
      AND ops.allowed(a.org_id,dest.person,'operator',d.group_id,d.device_id)
      AND NOT EXISTS (SELECT FROM ops.maintenance_windows w WHERE w.org_id=d.org_id
         AND w.device_id=d.device_id AND w.cancelled_at IS NULL AND w.starts_at<=NEW.at
         AND w.ends_at>NEW.at AND w.rule_ids ? a.rule_id::text);
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER route_to_inbox AFTER INSERT ON alert_events FOR EACH ROW EXECUTE FUNCTION alert_inbox();

-- Local HTTP health checks require a local operator to apply them.
CREATE TABLE probe_plans (
  org_id ref_id, device_id ref_id, checks jsonb NOT NULL, version seq_no NOT NULL DEFAULT 1,
  updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(org_id,device_id),
  FOREIGN KEY(org_id,device_id) REFERENCES devices(org_id,device_id)
);
CREATE TABLE rollback_assets (
  org_id ref_id,target platform,package_version text,agent bytea NOT NULL,agent_signature text NOT NULL,
  PRIMARY KEY(org_id,target,package_version), FOREIGN KEY(org_id,target,package_version) REFERENCES packages
);
CREATE TABLE deployment_handoffs (
  org_id ref_id,rollout_id ref_id,device_id ref_id,profile jsonb NOT NULL,created_by ref_id NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(org_id,rollout_id,device_id),
  FOREIGN KEY(org_id,created_by) REFERENCES members,
  FOREIGN KEY(org_id,rollout_id,device_id) REFERENCES rollout_targets
);
