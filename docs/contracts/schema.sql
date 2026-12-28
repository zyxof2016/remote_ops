-- PostgreSQL 16 设计基线。仅在空的隔离数据库验证，不作为生产迁移执行。
BEGIN;
CREATE SCHEMA ops;
SET LOCAL search_path = ops, pg_catalog;
CREATE DOMAIN ref_id AS text CHECK (VALUE ~ '^[A-Za-z0-9_-]{1,64}$');
CREATE DOMAIN seq_no AS bigint CHECK (VALUE BETWEEN 1 AND 9007199254740991);
CREATE DOMAIN platform AS text CHECK (VALUE IN ('linux_x86_64','linux_arm64','windows_x86_64'));

-- 组织、人员与资产
CREATE TABLE organizations (
    org_id ref_id PRIMARY KEY, name text NOT NULL, policy_version seq_no NOT NULL DEFAULT 1
);
CREATE TABLE members (
    org_id ref_id REFERENCES organizations, user_id ref_id,
    active boolean NOT NULL DEFAULT true, PRIMARY KEY (org_id,user_id)
);
CREATE TABLE device_groups (
    org_id ref_id REFERENCES organizations, group_id ref_id, name text NOT NULL,
    PRIMARY KEY (org_id,group_id), UNIQUE (org_id,name)
);
CREATE TABLE devices (
    device_id ref_id PRIMARY KEY, org_id ref_id NOT NULL REFERENCES organizations,
    group_id ref_id NOT NULL, owner_id ref_id NOT NULL, asset_code text NOT NULL,
    name text NOT NULL, site text, tags text[] NOT NULL DEFAULT '{}', target platform NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','enabled','quarantined','disabled','retired')),
    version seq_no NOT NULL DEFAULT 1, created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id,device_id), CHECK (length(btrim(asset_code)) BETWEEN 1 AND 64),
    FOREIGN KEY (org_id,group_id) REFERENCES device_groups,
    FOREIGN KEY (org_id,owner_id) REFERENCES members
);
CREATE UNIQUE INDEX device_asset_live ON devices(org_id,asset_code) WHERE state <> 'retired';
CREATE INDEX devices_page ON devices(org_id,group_id,device_id);
CREATE TABLE role_bindings (
    org_id ref_id, binding_id ref_id, user_id ref_id NOT NULL, role text NOT NULL,
    scope text NOT NULL CHECK (scope IN ('org','group','device')), group_id ref_id, device_id ref_id,
    granted_by ref_id NOT NULL, valid_from timestamptz NOT NULL, valid_until timestamptz NOT NULL,
    revoked_at timestamptz, version seq_no NOT NULL DEFAULT 1, PRIMARY KEY (org_id,binding_id),
    FOREIGN KEY (org_id,user_id) REFERENCES members, FOREIGN KEY (org_id,granted_by) REFERENCES members,
    FOREIGN KEY (org_id,group_id) REFERENCES device_groups, FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    CHECK (valid_from < valid_until),
    CHECK ((scope='device') = (device_id IS NOT NULL) AND (scope='group') = (group_id IS NOT NULL))
);
CREATE INDEX binding_subject ON role_bindings(org_id,user_id,valid_until) WHERE revoked_at IS NULL;
CREATE TABLE device_credentials (
    org_id ref_id, device_id ref_id, identity_epoch seq_no, issuer_serial text NOT NULL UNIQUE,
    state text NOT NULL CHECK (state IN ('staged','active','revoked','expired')),
    expires_at timestamptz NOT NULL, broker_confirmed_at timestamptz,
    PRIMARY KEY (org_id,device_id,identity_epoch),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id)
);
CREATE UNIQUE INDEX credential_active ON device_credentials(org_id,device_id) WHERE state='active';
CREATE TABLE deployments (
    org_id ref_id, device_id ref_id, deployment_id ref_id, target platform NOT NULL,
    agent_version text NOT NULL, started_at timestamptz NOT NULL, ended_at timestamptz,
    PRIMARY KEY (org_id,device_id,deployment_id), CHECK (ended_at IS NULL OR ended_at >= started_at),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id)
);
CREATE UNIQUE INDEX deployment_current ON deployments(org_id,device_id) WHERE ended_at IS NULL;
CREATE TABLE acceptance_revisions (
    org_id ref_id, device_id ref_id, deployment_id ref_id, item ref_id, revision seq_no,
    source_id ref_id NOT NULL, decision text NOT NULL CHECK (decision IN ('reported','withdrawn','invalid')),
    record jsonb, received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id,device_id,deployment_id,item,revision),
    FOREIGN KEY (org_id,device_id,deployment_id) REFERENCES deployments,
    CHECK (decision <> 'reported' OR record IS NOT NULL)
);
CREATE TABLE acceptance_heads (
    org_id ref_id, device_id ref_id, deployment_id ref_id, item ref_id,
    revision seq_no NOT NULL, conflicted boolean NOT NULL DEFAULT false,
    PRIMARY KEY (org_id,device_id,deployment_id,item),
    FOREIGN KEY (org_id,device_id,deployment_id,item,revision) REFERENCES acceptance_revisions
);

-- 运行状态、不可变故障事件及时间窗口
CREATE TABLE device_latest (
    org_id ref_id, device_id ref_id, identity_epoch seq_no NOT NULL, connect_seq seq_no NOT NULL,
    connection_id ref_id NOT NULL, link text NOT NULL CHECK (link IN ('pending','online','lost','offline','unknown')),
    closed boolean NOT NULL DEFAULT false, presence_seq seq_no, heartbeat_at timestamptz,
    snapshot jsonb NOT NULL DEFAULT '{}', version seq_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id,device_id), CHECK (NOT closed OR link IN ('offline','unknown')),
    FOREIGN KEY (org_id,device_id,identity_epoch) REFERENCES device_credentials
);
CREATE INDEX heartbeat_due ON device_latest(heartbeat_at) WHERE link='online';
CREATE TABLE device_events (
    org_id ref_id, device_id ref_id, event_id ref_id, origin_epoch seq_no NOT NULL,
    event_seq seq_no NOT NULL, occurred_at timestamptz NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
    body jsonb NOT NULL, processed_at timestamptz,
    PRIMARY KEY (org_id,device_id,event_id), UNIQUE (org_id,device_id,origin_epoch,event_seq),
    FOREIGN KEY (org_id,device_id,origin_epoch) REFERENCES device_credentials
);
CREATE INDEX recent_events ON device_events(org_id,device_id,occurred_at DESC,event_id);
CREATE TABLE metric_windows (
    org_id ref_id, device_id ref_id, window_start timestamptz, config_version seq_no,
    window_s integer NOT NULL CHECK (window_s IN (30,60)), summaries jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(), finalized_at timestamptz,
    PRIMARY KEY (org_id,device_id,window_start,config_version,window_s),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    CHECK (jsonb_typeof(summaries)='object')
) PARTITION BY RANGE (window_start);
-- 仅为契约样例提供一个分区。部署时按 UTC 预建当天及后续分区。
CREATE TABLE metric_windows_20260101 PARTITION OF metric_windows
    FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2026-01-02 00:00:00+00');
CREATE TABLE metric_corrections (
    org_id ref_id, device_id ref_id, correction_id ref_id, window_start timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(), body jsonb NOT NULL,
    PRIMARY KEY (org_id,device_id,correction_id),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id)
);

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
-- 审批、共享占用、变更及人工核实
CREATE TABLE approvals (
    org_id ref_id, approval_id ref_id, applicant ref_id NOT NULL, reviewer ref_id,
    action ref_id NOT NULL, scope jsonb NOT NULL, ticket text NOT NULL, reason text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','approved','denied','revoked','expired')),
    redeem_by timestamptz NOT NULL, authorized_until timestamptz NOT NULL, version seq_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id,approval_id), UNIQUE (approval_id), FOREIGN KEY (org_id,applicant) REFERENCES members,
    FOREIGN KEY (org_id,reviewer) REFERENCES members, CHECK (reviewer IS NULL OR reviewer<>applicant),
    CHECK (state NOT IN ('approved','denied') OR reviewer IS NOT NULL), CHECK (redeem_by <= authorized_until)
);
CREATE TABLE approval_items (
    org_id ref_id, approval_id ref_id, item_id ref_id, device_id ref_id, deployment_id ref_id,
    consumed_at timestamptz, consumed_by ref_id,
    PRIMARY KEY (org_id,approval_id,item_id), UNIQUE (org_id,approval_id,item_id,device_id),
    UNIQUE (org_id,consumed_by), UNIQUE (org_id,approval_id,item_id,device_id,consumed_by),
    FOREIGN KEY (org_id,approval_id) REFERENCES approvals,
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,device_id,deployment_id) REFERENCES deployments,
    CHECK (device_id IS NOT NULL OR deployment_id IS NULL),
    CHECK ((consumed_at IS NULL)=(consumed_by IS NULL))
);
CREATE UNIQUE INDEX approval_one_per_device ON approval_items(org_id,approval_id,device_id) WHERE device_id IS NOT NULL;
CREATE TABLE device_operations (
    org_id ref_id, operation_id ref_id, device_id ref_id NOT NULL, kind text NOT NULL,
    approval_id ref_id NOT NULL, item_id ref_id NOT NULL, original_connection ref_id,
    phase text NOT NULL CHECK (phase IN ('reserved','running','verifying','unconfirmed','closed')),
    created_at timestamptz NOT NULL DEFAULT now(), released_at timestamptz, version seq_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id,operation_id), UNIQUE (org_id,device_id,operation_id), UNIQUE (org_id,approval_id,item_id),
    UNIQUE (org_id,device_id,operation_id,approval_id),
    FOREIGN KEY (org_id,approval_id,item_id,device_id,operation_id)
        REFERENCES approval_items(org_id,approval_id,item_id,device_id,consumed_by),
    CHECK ((phase='closed')=(released_at IS NOT NULL)), CHECK (released_at IS NULL OR released_at>=created_at)
);
CREATE UNIQUE INDEX device_one_open_operation ON device_operations(org_id,device_id) WHERE released_at IS NULL;
CREATE TABLE commands (
    org_id ref_id, command_id ref_id, device_id ref_id NOT NULL, operation_id ref_id,
    action text NOT NULL CHECK (action IN ('get_service_status','restart_service')),
    target ref_id NOT NULL, connection_id ref_id NOT NULL, expires_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('accepted','dispatching','running','unconfirmed','succeeded','failed','cancelled','expired','unknown')),
    health text NOT NULL DEFAULT 'unknown' CHECK (health IN ('healthy','unhealthy','unknown')),
    version seq_no NOT NULL DEFAULT 1, PRIMARY KEY (org_id,command_id),
    UNIQUE (org_id,device_id,command_id), UNIQUE (org_id,operation_id),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,device_id,operation_id) REFERENCES device_operations(org_id,device_id,operation_id),
    CHECK ((action='restart_service')=(operation_id IS NOT NULL))
);
CREATE TABLE command_events (
    org_id ref_id, device_id ref_id NOT NULL, command_id ref_id, event_seq seq_no,
    occurred_at timestamptz NOT NULL, body jsonb NOT NULL, PRIMARY KEY (org_id,command_id,event_seq),
    FOREIGN KEY (org_id,device_id,command_id) REFERENCES commands(org_id,device_id,command_id)
);
CREATE TABLE reconciliations (
    org_id ref_id, reconciliation_id ref_id, operation_id ref_id NOT NULL, reporter ref_id NOT NULL,
    reviewer ref_id, evidence jsonb NOT NULL, decision text CHECK (decision IN ('release','retain')),
    PRIMARY KEY (org_id,reconciliation_id), FOREIGN KEY (org_id,operation_id) REFERENCES device_operations,
    FOREIGN KEY (org_id,reporter) REFERENCES members, FOREIGN KEY (org_id,reviewer) REFERENCES members,
    CHECK (reporter<>reviewer), CHECK ((decision IS NULL)=(reviewer IS NULL))
);
-- 维护申请复用 approvals，request_id 映射相同的 approval_id
CREATE TABLE maintenance_sessions (
    org_id ref_id, session_id ref_id, device_id ref_id NOT NULL, operation_id ref_id NOT NULL,
    request_id ref_id NOT NULL UNIQUE, state text NOT NULL CHECK (state IN ('reserved','active','closing','unconfirmed','closed')),
    expires_at timestamptz NOT NULL, close_reason text, cleanup_evidence jsonb,
    version seq_no NOT NULL DEFAULT 1, PRIMARY KEY (org_id,session_id), UNIQUE (org_id,operation_id),
    FOREIGN KEY (org_id,request_id) REFERENCES approvals,
    FOREIGN KEY (org_id,device_id,operation_id,request_id) REFERENCES device_operations(org_id,device_id,operation_id,approval_id),
    CHECK (state<>'closed' OR cleanup_evidence IS NOT NULL)
);
CREATE UNIQUE INDEX maintenance_device_busy ON maintenance_sessions(org_id,device_id)
    WHERE state IN ('reserved','active','closing','unconfirmed');
CREATE TABLE operation_events (
    org_id ref_id, operation_id ref_id, version seq_no, kind ref_id NOT NULL,
    evidence jsonb NOT NULL, at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id,operation_id,version), FOREIGN KEY (org_id,operation_id) REFERENCES device_operations
);

-- 配置、部署批次与登记流程
CREATE TABLE config_revisions (
    org_id ref_id REFERENCES organizations, config_id ref_id, version seq_no,
    target platform NOT NULL, definition jsonb NOT NULL, PRIMARY KEY (org_id,config_id,version)
);
CREATE TABLE rollouts (
    org_id ref_id, rollout_id ref_id, approval_id ref_id NOT NULL, config_id ref_id, config_version seq_no,
    package_version text, state text NOT NULL CHECK (state IN ('planned','running','paused','completed','failed')),
    version seq_no NOT NULL DEFAULT 1, PRIMARY KEY (org_id,rollout_id),
    FOREIGN KEY (org_id,approval_id) REFERENCES approvals,
    FOREIGN KEY (org_id,config_id,config_version) REFERENCES config_revisions,
    CHECK ((config_id IS NULL)=(config_version IS NULL)), CHECK (package_version IS NOT NULL OR config_id IS NOT NULL)
);
CREATE TABLE rollout_targets (
    org_id ref_id, rollout_id ref_id, device_id ref_id, operation_id ref_id,
    deployment_id ref_id, state text NOT NULL, evidence jsonb,
    PRIMARY KEY (org_id,rollout_id,device_id), UNIQUE (org_id,operation_id),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,rollout_id) REFERENCES rollouts,
    FOREIGN KEY (org_id,device_id,deployment_id) REFERENCES deployments,
    FOREIGN KEY (org_id,device_id,operation_id) REFERENCES device_operations(org_id,device_id,operation_id)
);
CREATE TABLE device_changes (
    org_id ref_id, change_id ref_id, device_id ref_id NOT NULL, kind ref_id NOT NULL,
    operation_id ref_id, state text NOT NULL, version seq_no NOT NULL DEFAULT 1, details jsonb NOT NULL,
    PRIMARY KEY (org_id,change_id), FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    FOREIGN KEY (org_id,device_id,operation_id) REFERENCES device_operations(org_id,device_id,operation_id)
);

-- 跨用例基础设施
CREATE TABLE idempotency_keys (
    org_id ref_id REFERENCES organizations, actor_id ref_id, method text, path text, idem_key text,
    request_fingerprint text NOT NULL, resource_path text NOT NULL, expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id,actor_id,method,path,idem_key), CHECK (length(idem_key) BETWEEN 8 AND 128)
);
CREATE INDEX idem_expiry ON idempotency_keys(expires_at);
CREATE TABLE outbox (
    org_id ref_id REFERENCES organizations, message_id ref_id, kind ref_id NOT NULL, dedup_key text NOT NULL,
    payload jsonb NOT NULL, state text NOT NULL CHECK (state IN ('ready','sending','done','cancelled','unconfirmed')),
    next_at timestamptz NOT NULL DEFAULT now(), attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY (org_id,message_id), UNIQUE (org_id,kind,dedup_key)
);
CREATE INDEX outbox_due ON outbox(next_at,message_id) WHERE state='ready';
CREATE TABLE audit_log (
    org_id ref_id REFERENCES organizations, audit_ref ref_id, at timestamptz NOT NULL DEFAULT now(),
    actor_id ref_id NOT NULL, device_id ref_id, action ref_id NOT NULL, outcome ref_id NOT NULL,
    trace_id ref_id NOT NULL, details jsonb NOT NULL, PRIMARY KEY (org_id,audit_ref),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id)
);
CREATE INDEX audit_device ON audit_log(org_id,device_id,at DESC,audit_ref);
CREATE INDEX audit_trace ON audit_log(org_id,trace_id);
COMMIT;
