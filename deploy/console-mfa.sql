-- Optional console extension for local password authentication. Kept separate
-- from the shared SQLx ledger so existing ingestion and edge binaries can restart.
BEGIN;
SET LOCAL lock_timeout = '3s';
CREATE TABLE IF NOT EXISTS ops.console_totp (
    org_id ops.ref_id, user_id ops.ref_id, sealed bytea NOT NULL CHECK(octet_length(sealed)=48),
    pending_login text, pending_until timestamptz, enabled_at timestamptz, last_step bigint,
    PRIMARY KEY (org_id,user_id), FOREIGN KEY (org_id,user_id) REFERENCES ops.members,
    CHECK ((enabled_at IS NULL) = (pending_login IS NOT NULL)),
    CHECK ((enabled_at IS NULL) = (pending_until IS NOT NULL)),
    CHECK ((enabled_at IS NULL) = (last_step IS NULL))
);
-- Permission to *apply* only. The console cannot add its own candidates.
CREATE TABLE IF NOT EXISTS ops.console_inspectors (
    org_id ops.ref_id, user_id ops.ref_id, device_id ops.ref_id, deployment_id ops.ref_id,
    valid_until timestamptz NOT NULL,
    PRIMARY KEY (org_id,user_id,device_id,deployment_id),
    FOREIGN KEY (org_id,user_id) REFERENCES ops.members,
    FOREIGN KEY (org_id,device_id,deployment_id) REFERENCES ops.deployments
);
-- Fail closed for an enrolled password user even if an old binary is started.
CREATE OR REPLACE FUNCTION ops.check_console_login() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.provider_tag IS NULL
    AND current_setting('remote_ops.verified_login',true) IS DISTINCT FROM NEW.digest
    AND EXISTS (SELECT FROM ops.console_totp WHERE org_id=NEW.org_id AND user_id=NEW.user_id AND enabled_at IS NOT NULL)
 THEN RAISE EXCEPTION 'second factor required' USING ERRCODE='insufficient_privilege';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ops.check_console_login() FROM PUBLIC;
CREATE OR REPLACE TRIGGER require_console_factor BEFORE INSERT ON ops.web_sessions
FOR EACH ROW EXECUTE FUNCTION ops.check_console_login();
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
    GRANT SELECT,INSERT,UPDATE,DELETE ON ops.console_totp TO ops_runtime;
    GRANT SELECT ON ops.console_inspectors TO ops_runtime;
 END IF;
END $$;
COMMIT;
