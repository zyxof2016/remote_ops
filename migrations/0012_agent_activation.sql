-- One live grant per device. Neither the activation code nor the recovery secret is stored.
CREATE TABLE ops.agent_activation (
    org_id ops.ref_id NOT NULL,
    device_id ops.ref_id PRIMARY KEY,
    issued_by ops.ref_id NOT NULL,
    device_version ops.seq_no NOT NULL,
    code_digest text UNIQUE CHECK(length(code_digest)=64),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    recovery_digest text UNIQUE CHECK(length(recovery_digest)=64),
    certificate jsonb,
    FOREIGN KEY(org_id,device_id) REFERENCES ops.devices(org_id,device_id),
    FOREIGN KEY(org_id,issued_by) REFERENCES ops.members(org_id,user_id),
    CHECK ((used_at IS NULL AND recovery_digest IS NULL AND certificate IS NULL)
        OR (used_at IS NOT NULL AND code_digest IS NULL AND recovery_digest IS NOT NULL AND certificate IS NOT NULL))
);
