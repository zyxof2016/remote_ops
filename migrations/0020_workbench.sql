SET LOCAL search_path = ops, pg_catalog, public;
SET LOCAL lock_timeout = '3s';

-- Only metadata enters the approval and audit streams. Content is immutable.
CREATE TABLE work_documents (
    org_id ref_id, document_id ref_id, device_id ref_id NOT NULL, deployment_id ref_id NOT NULL,
    revision seq_no NOT NULL, filename text NOT NULL, body text NOT NULL,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY(org_id,document_id), UNIQUE(org_id,device_id,revision),
    FOREIGN KEY(org_id,device_id,deployment_id) REFERENCES deployments,
    CHECK(octet_length(body) BETWEEN 1 AND 16384)
);
CREATE TABLE work_rooms (
    org_id ref_id, approval_id ref_id, login_digest text NOT NULL,
    opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen_at timestamptz, deadline timestamptz NOT NULL,
    PRIMARY KEY(org_id,approval_id),
    FOREIGN KEY(org_id,approval_id) REFERENCES approvals
);
CREATE INDEX work_rooms_online ON work_rooms(org_id,seen_at DESC);
-- A new ticket can supersede an unused one. A claimed ticket cannot be reissued.
CREATE TABLE work_tickets (
    org_id ref_id, approval_id ref_id, kind text CHECK(kind IN ('document','terminal')),
    login_digest text NOT NULL, digest text NOT NULL UNIQUE, expires_at timestamptz NOT NULL,
    claimed_at timestamptz, closed_at timestamptz, recording_id ref_id,
    PRIMARY KEY(org_id,approval_id,kind),
    FOREIGN KEY(org_id,approval_id) REFERENCES work_rooms,
    CHECK(closed_at IS NULL OR claimed_at IS NOT NULL)
);
