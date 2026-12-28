SET LOCAL search_path = ops, pg_catalog, public;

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
