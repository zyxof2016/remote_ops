SET LOCAL search_path = ops, pg_catalog, public;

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
