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
-- Permission to *apply* only. Grant transitions require the independent approval workflow.
CREATE TABLE IF NOT EXISTS ops.console_inspectors (
    org_id ops.ref_id, user_id ops.ref_id, device_id ops.ref_id, deployment_id ops.ref_id,
    valid_until timestamptz NOT NULL,
    PRIMARY KEY (org_id,user_id,device_id,deployment_id),
    FOREIGN KEY (org_id,user_id) REFERENCES ops.members,
    FOREIGN KEY (org_id,device_id,deployment_id) REFERENCES ops.deployments
);
-- A confirmed replacement stays sealed until two independent reviews.
-- Never put its secret, request proof, or password in the approval.
CREATE TABLE IF NOT EXISTS ops.console_rebind (
    org_id ops.ref_id, user_id ops.ref_id, request_id ops.ref_id UNIQUE NOT NULL,
    sealed bytea NOT NULL CHECK(octet_length(sealed)=48),
    previous_factor timestamptz NOT NULL, credential_tag text NOT NULL,
    expires_at timestamptz NOT NULL, confirmed_step bigint,
    PRIMARY KEY(org_id,user_id), FOREIGN KEY(org_id,user_id) REFERENCES ops.members
);
CREATE TABLE IF NOT EXISTS ops.console_backup_status (
    kind text PRIMARY KEY CHECK(kind IN ('database','sealed','drill')),
    completed_at timestamptz NOT NULL, archive_sha256 text NOT NULL CHECK(length(archive_sha256)=64)
);
-- Fail closed for an enrolled password user even if an old binary is started.
CREATE OR REPLACE FUNCTION ops.check_console_login() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.provider_tag IS NULL
    AND current_setting('remote_ops.verified_login',true) IS DISTINCT FROM NEW.digest
    AND (EXISTS (SELECT FROM ops.console_identities i JOIN ops.console_totp t
             ON t.org_id=i.home_org AND t.user_id=i.user_id
             WHERE i.org_id=NEW.org_id AND i.user_id=NEW.user_id AND t.enabled_at IS NOT NULL)
         OR EXISTS (SELECT FROM ops.console_login_policy WHERE org_id=NEW.org_id AND required))
 THEN RAISE EXCEPTION 'second factor required' USING ERRCODE='insufficient_privilege';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION ops.check_console_login() FROM PUBLIC;
CREATE OR REPLACE TRIGGER require_console_factor BEFORE INSERT ON ops.web_sessions
FOR EACH ROW EXECUTE FUNCTION ops.check_console_login();
CREATE OR REPLACE TRIGGER expire_linked_factor AFTER UPDATE OF enabled_at ON ops.console_totp
 FOR EACH ROW WHEN (OLD.enabled_at IS DISTINCT FROM NEW.enabled_at) EXECUTE FUNCTION ops.expire_linked_sessions();
CREATE OR REPLACE TRIGGER expire_linked_factor_delete AFTER DELETE ON ops.console_totp
 FOR EACH ROW EXECUTE FUNCTION ops.expire_linked_sessions();
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
    GRANT SELECT,INSERT,UPDATE,DELETE ON ops.console_totp TO ops_runtime;
    GRANT SELECT ON ops.console_backup_status TO ops_runtime;
    GRANT SELECT,INSERT,UPDATE,DELETE ON ops.console_rebind,ops.console_inspectors TO ops_runtime;
 END IF;
END $$;
COMMIT;
