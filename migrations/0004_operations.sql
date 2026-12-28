SET LOCAL search_path = ops, pg_catalog, public;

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
