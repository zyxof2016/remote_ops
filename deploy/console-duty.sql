-- Additive console extension. Keep the SQLx ledger shared with device services unchanged.
BEGIN;
SET LOCAL lock_timeout='2s';
CREATE TABLE IF NOT EXISTS ops.patrol_shifts (
 org_id ops.ref_id, id ops.ref_id, owner ops.ref_id NOT NULL,
 devices text[] NOT NULL CHECK(cardinality(devices) BETWEEN 1 AND 1000),
 started timestamptz NOT NULL, due timestamptz NOT NULL CHECK(due>started),
 ended timestamptz, recipient ops.ref_id, accepted timestamptz,
 previous ops.ref_id, note text, summary jsonb, version bigint NOT NULL DEFAULT 1,
 PRIMARY KEY(org_id,id), UNIQUE(org_id,previous),
 FOREIGN KEY(org_id,previous) REFERENCES ops.patrol_shifts,
 FOREIGN KEY(org_id,owner) REFERENCES ops.members,
 FOREIGN KEY(org_id,recipient) REFERENCES ops.members,
 CHECK(recipient IS NULL OR (recipient<>owner AND ended IS NOT NULL)),
 CHECK(accepted IS NULL OR recipient IS NOT NULL),
 CHECK((ended IS NULL)=(summary IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS patrol_on_duty ON ops.patrol_shifts(org_id,owner) WHERE ended IS NULL;
CREATE INDEX IF NOT EXISTS patrol_recipient ON ops.patrol_shifts(org_id,recipient,ended DESC);
CREATE INDEX IF NOT EXISTS patrol_by_owner ON ops.patrol_shifts(org_id,owner,started DESC);
CREATE TABLE IF NOT EXISTS ops.patrol_links (
 org_id ops.ref_id, run_id ops.ref_id, issue_id ops.ref_id,
 PRIMARY KEY(org_id,run_id,issue_id),
 FOREIGN KEY(org_id,run_id) REFERENCES ops.patrol_runs,
 FOREIGN KEY(org_id,issue_id) REFERENCES ops.patrol_issues
);
CREATE INDEX IF NOT EXISTS patrol_by_device ON ops.patrol_issues(org_id,device_id);
CREATE INDEX IF NOT EXISTS patrol_checked ON ops.patrol_items(org_id,device_id,checked DESC) WHERE checked IS NOT NULL;
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
   GRANT SELECT,INSERT,UPDATE(ended,note,recipient,accepted,summary,version) ON ops.patrol_shifts TO ops_runtime;
   GRANT SELECT,INSERT ON ops.patrol_links TO ops_runtime;
 END IF;
END $$;
COMMIT;
