ALTER TABLE ops.device_events ADD COLUMN historical boolean NOT NULL DEFAULT false;
CREATE INDEX corrections_time ON ops.metric_corrections(org_id,device_id,window_start);

-- Prefer live data. Replays are visible without advancing freshness or the alert streak.
CREATE VIEW ops.metric_points AS
SELECT w.org_id,w.device_id,w.window_start,w.config_version::bigint,w.window_s,
       m.key AS metric,d.key AS dimension,d.value AS sample,false AS historical,true AS trusted
FROM ops.metric_windows w
CROSS JOIN LATERAL jsonb_each(w.summaries) m
CROSS JOIN LATERAL jsonb_each(m.value) d
UNION ALL
SELECT DISTINCT ON (h.org_id,h.device_id,h.window_start,(h.body->>'config_version')::bigint,
                    (h.body->>'window_s')::integer,i->>'metric',i->>'dimension')
       h.org_id,h.device_id,h.window_start,(h.body->>'config_version')::bigint,
       (h.body->>'window_s')::integer,i->>'metric',i->>'dimension',i-'metric'-'dimension',
       true,(h.body->>'clock_trusted')::boolean
FROM ops.metric_corrections h
CROSS JOIN LATERAL jsonb_array_elements(h.body->'items') i
WHERE NOT EXISTS (
    SELECT 1 FROM ops.metric_windows w
    WHERE w.org_id=h.org_id AND w.device_id=h.device_id AND w.window_start=h.window_start
      AND w.config_version=(h.body->>'config_version')::bigint AND w.window_s=(h.body->>'window_s')::integer
      AND w.summaries->(i->>'metric') ? (i->>'dimension')
);

ALTER TABLE ops.notification_deliveries
  ADD COLUMN delivery_id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  ADD COLUMN group_id ops.ref_id,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD CONSTRAINT notification_group FOREIGN KEY (org_id,group_id) REFERENCES ops.device_groups;

-- The route contains no URL or credentials. The worker joins it to local deployment config.
CREATE FUNCTION ops.enqueue_alert() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.kind NOT IN ('fired','recovered') THEN RETURN NEW; END IF;
    IF NEW.kind='recovered' THEN
        UPDATE ops.notification_deliveries SET status='cancelled',updated_at=now()
        WHERE org_id=NEW.org_id AND alert_id=NEW.alert_id AND status='queued' AND version<NEW.version;
    END IF;
    INSERT INTO ops.notification_deliveries
        (org_id,alert_id,version,escalation,channel,recipient,status,next_at,route_version,group_id)
    SELECT NEW.org_id,NEW.alert_id,NEW.version,0,'webhook',r.policy->>'recipient','queued',now(),r.version,d.group_id
    FROM ops.alert_instances a JOIN ops.devices d USING(org_id,device_id)
    JOIN ops.notification_routes r USING(org_id,group_id)
    WHERE a.org_id=NEW.org_id AND a.alert_id=NEW.alert_id AND r.active AND r.policy->>'channel'='webhook'
    ON CONFLICT DO NOTHING;
    RETURN NEW;
END
$$;
CREATE TRIGGER alert_notification AFTER INSERT ON ops.alert_events
FOR EACH ROW EXECUTE FUNCTION ops.enqueue_alert();
