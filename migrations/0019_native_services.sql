SET LOCAL search_path=ops,pg_catalog,public;
SET LOCAL lock_timeout='4s';
ALTER TABLE remediation_clients ADD COLUMN native jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE remediation_plans
 ADD COLUMN service text,
 DROP CONSTRAINT remediation_plans_action_check,
 ADD CONSTRAINT remediation_plans_action_check CHECK (
   (action IN ('recheck','diagnose','restart') AND service IS NULL) OR
   (action IN ('service_start','service_restart','service_recover') AND
    service IS NOT NULL AND service ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'));
-- A changed local mapping needs its own plan and approval. Keep the old plan for audit.
ALTER TABLE remediation_plans DROP CONSTRAINT remediation_plans_org_id_device_id_probe_action_key;
CREATE UNIQUE INDEX unique_repair_binding ON remediation_plans(org_id,device_id,probe,action,coalesce(service,''));
