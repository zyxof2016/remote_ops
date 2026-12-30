-- Console extension only. Do not advance the SQLx ledger used by device services.
BEGIN;
SET LOCAL lock_timeout='2s';
-- Add two patrol-only roles to the existing scope resolver. Refuse to turn
-- an unrecognized pre-existing binding into a new permission on upgrade.
DO $roles$
BEGIN
 IF to_regclass('ops.patrol_templates') IS NULL AND EXISTS(
    SELECT FROM ops.role_bindings WHERE role IN ('patrol_operator','patrol_manager'))
 THEN RAISE EXCEPTION 'review legacy patrol role names'; END IF;
END $roles$;
CREATE OR REPLACE VIEW ops.current_bindings AS
 SELECT r.* FROM ops.role_bindings r JOIN ops.members m USING(org_id,user_id)
 WHERE m.active AND r.revoked_at IS NULL AND r.valid_from<=statement_timestamp()
 AND r.valid_until>statement_timestamp()
 AND r.role IN ('viewer','operator','monitoring_admin','device_admin','approver','security_admin','auditor','release_manager',
                'patrol_operator','patrol_manager');
CREATE TABLE IF NOT EXISTS ops.patrol_templates (
 org_id ops.ref_id REFERENCES ops.organizations, id ops.ref_id, name text NOT NULL,
 personal_owner ops.ref_id, FOREIGN KEY(org_id,personal_owner) REFERENCES ops.members,
 rules jsonb NOT NULL, version bigint NOT NULL DEFAULT 1, active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(org_id,id)
);
CREATE UNIQUE INDEX IF NOT EXISTS patrol_name ON ops.patrol_templates(org_id,coalesce(personal_owner,''),name) WHERE active;
CREATE TABLE IF NOT EXISTS ops.patrol_plans (
 org_id ops.ref_id,id ops.ref_id,owner ops.ref_id NOT NULL,name text NOT NULL,
 devices text[] NOT NULL CHECK(cardinality(devices) BETWEEN 1 AND 1000),
 template jsonb NOT NULL, schedule text NOT NULL, next_at timestamptz,
 state text NOT NULL CHECK(state IN ('active','paused','blocked')), version bigint NOT NULL DEFAULT 1,
 PRIMARY KEY(org_id,id),FOREIGN KEY(org_id,owner) REFERENCES ops.members
);
CREATE INDEX IF NOT EXISTS patrol_due ON ops.patrol_plans(next_at) WHERE state='active';
CREATE TABLE IF NOT EXISTS ops.patrol_runs (
 org_id ops.ref_id,id ops.ref_id,owner ops.ref_id NOT NULL,source text NOT NULL,
 plan_id ops.ref_id,slot timestamptz,template jsonb NOT NULL,
 created timestamptz NOT NULL DEFAULT clock_timestamp(),finished timestamptz,
 PRIMARY KEY(org_id,id), FOREIGN KEY(org_id,owner) REFERENCES ops.members,
 FOREIGN KEY(org_id,plan_id) REFERENCES ops.patrol_plans,
 UNIQUE(org_id,plan_id,slot)
);
CREATE INDEX IF NOT EXISTS patrol_history ON ops.patrol_runs(org_id,created DESC,id);
CREATE INDEX IF NOT EXISTS patrol_queue ON ops.patrol_runs(created) WHERE finished IS NULL;
CREATE TABLE IF NOT EXISTS ops.patrol_items (
 org_id ops.ref_id,run_id ops.ref_id,device_id ops.ref_id,asset text NOT NULL,
 deployment text, status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','normal','warning','abnormal','unknown','failed')),
 result jsonb,checked timestamptz,PRIMARY KEY(org_id,run_id,device_id),
 FOREIGN KEY(org_id,run_id) REFERENCES ops.patrol_runs,
 FOREIGN KEY(org_id,device_id) REFERENCES ops.devices(org_id,device_id),
 CHECK((status='queued')=(checked IS NULL)),CHECK((status='queued')=(result IS NULL))
);
CREATE INDEX IF NOT EXISTS patrol_latest ON ops.patrol_items(org_id,device_id,checked DESC) WHERE checked IS NOT NULL;
-- One outstanding finding for a device, deployment, immutable template revision and check.
CREATE TABLE IF NOT EXISTS ops.patrol_issues (
 org_id ops.ref_id,id ops.ref_id,device_id ops.ref_id NOT NULL,deployment text NOT NULL,
 template_id text NOT NULL,revision bigint NOT NULL,kind text NOT NULL,
 first_run ops.ref_id NOT NULL,last_run ops.ref_id NOT NULL,verified_run ops.ref_id,
 alert_id ops.ref_id,owner ops.ref_id,opened timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated timestamptz NOT NULL DEFAULT clock_timestamp(),closed timestamptz,events jsonb NOT NULL DEFAULT '[]',
 version bigint NOT NULL DEFAULT 1,PRIMARY KEY(org_id,id),
 FOREIGN KEY(org_id,first_run,device_id) REFERENCES ops.patrol_items,
 FOREIGN KEY(org_id,last_run,device_id) REFERENCES ops.patrol_items,
 FOREIGN KEY(org_id,verified_run,device_id) REFERENCES ops.patrol_items,
 FOREIGN KEY(org_id,owner) REFERENCES ops.members,FOREIGN KEY(org_id,alert_id) REFERENCES ops.alert_instances
);
CREATE UNIQUE INDEX IF NOT EXISTS patrol_open ON ops.patrol_issues(org_id,device_id,deployment,template_id,revision,kind) WHERE closed IS NULL;
CREATE INDEX IF NOT EXISTS patrol_follow ON ops.patrol_issues(org_id,updated DESC);
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
   GRANT SELECT,INSERT,UPDATE ON ops.patrol_templates,ops.patrol_plans,ops.patrol_issues TO ops_runtime;
   GRANT SELECT,INSERT,UPDATE(finished) ON ops.patrol_runs TO ops_runtime;
   GRANT SELECT,INSERT,UPDATE(status,result,checked) ON ops.patrol_items TO ops_runtime;
 END IF;
END $$;
COMMIT;
