SET LOCAL search_path = ops, pg_catalog, public;

-- 告警与值班
CREATE TABLE alert_rules (
    org_id ref_id REFERENCES organizations, rule_id ref_id, version seq_no,
    status text NOT NULL CHECK (status IN ('draft','review','active','disabled')),
    definition jsonb NOT NULL, PRIMARY KEY (org_id,rule_id,version)
);
CREATE UNIQUE INDEX rule_current ON alert_rules(org_id,rule_id) WHERE status='active';
CREATE TABLE alert_progress (
    org_id ref_id, device_id ref_id, rule_id ref_id, rule_version seq_no, dimension text DEFAULT '',
    last_window timestamptz NOT NULL, above_count integer NOT NULL DEFAULT 0, below_count integer NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id,device_id,rule_id,rule_version,dimension),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,rule_id,rule_version) REFERENCES alert_rules,
    CHECK (above_count>=0 AND below_count>=0)
);
CREATE TABLE alert_instances (
    org_id ref_id, alert_id ref_id, device_id ref_id NOT NULL, rule_id ref_id NOT NULL, rule_version seq_no NOT NULL,
    dimension text NOT NULL DEFAULT '', severity text NOT NULL CHECK (severity IN ('critical','warning','info')),
    fired_at timestamptz NOT NULL, recovered_at timestamptz, ack_by ref_id, ack_at timestamptz,
    version seq_no NOT NULL DEFAULT 1, PRIMARY KEY (org_id,alert_id),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,rule_id,rule_version) REFERENCES alert_rules,
    FOREIGN KEY (org_id,ack_by) REFERENCES members, CHECK ((ack_at IS NULL)=(ack_by IS NULL))
);
CREATE UNIQUE INDEX one_firing_alert ON alert_instances(org_id,device_id,rule_id,dimension) WHERE recovered_at IS NULL;
CREATE INDEX alerts_page ON alert_instances(org_id,fired_at DESC,alert_id DESC);
CREATE TABLE alert_events (
    org_id ref_id, alert_id ref_id, version seq_no, kind text NOT NULL,
    at timestamptz NOT NULL, evidence jsonb NOT NULL, PRIMARY KEY (org_id,alert_id,version),
    FOREIGN KEY (org_id,alert_id) REFERENCES alert_instances
);
CREATE TABLE notification_deliveries (
    org_id ref_id, alert_id ref_id, version seq_no, escalation smallint, channel ref_id, recipient ref_id,
    status text NOT NULL CHECK (status IN ('queued','submitted','delivered','failed','unknown','cancelled')),
    attempts integer NOT NULL DEFAULT 0, next_at timestamptz, route_version seq_no NOT NULL,
    PRIMARY KEY (org_id,alert_id,version,escalation,channel,recipient),
    FOREIGN KEY (org_id,alert_id,version) REFERENCES alert_events,
    FOREIGN KEY (org_id,recipient) REFERENCES members
);
CREATE INDEX notification_due ON notification_deliveries(next_at) WHERE status='queued';
CREATE TABLE notification_routes (
    org_id ref_id, route_id ref_id, version seq_no, group_id ref_id NOT NULL,
    policy jsonb NOT NULL, active boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_id,route_id,version), FOREIGN KEY (org_id,group_id) REFERENCES device_groups
);
CREATE UNIQUE INDEX route_current ON notification_routes(org_id,group_id) WHERE active;
CREATE TABLE duty_shifts (
    org_id ref_id, shift_id ref_id, group_id ref_id NOT NULL, user_id ref_id NOT NULL,
    tier smallint NOT NULL, starts_at timestamptz NOT NULL, ends_at timestamptz NOT NULL,
    PRIMARY KEY (org_id,shift_id), CHECK (starts_at < ends_at AND tier>=0),
    FOREIGN KEY (org_id,group_id) REFERENCES device_groups, FOREIGN KEY (org_id,user_id) REFERENCES members
);
CREATE TABLE maintenance_windows (
    org_id ref_id, window_id ref_id, device_id ref_id NOT NULL, starts_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL, reason text NOT NULL, rule_ids jsonb NOT NULL, owner_id ref_id NOT NULL,
    PRIMARY KEY (org_id,window_id), CHECK (starts_at < ends_at),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,owner_id) REFERENCES members
);
