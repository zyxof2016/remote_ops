CREATE SCHEMA ops;
SET LOCAL search_path = ops, pg_catalog, public;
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
