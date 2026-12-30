-- Additive console tables. Keep the shared Agent / ingestion migration ledger unchanged.
BEGIN;
SET LOCAL lock_timeout = '3s';
CREATE TABLE IF NOT EXISTS ops.console_signins (
    digest text PRIMARY KEY, user_id ops.ref_id NOT NULL, choices jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS console_signins_expiry ON ops.console_signins(expires_at);
CREATE INDEX IF NOT EXISTS console_password_user ON ops.passwords(user_id);
CREATE TABLE IF NOT EXISTS ops.console_login_policy (
    org_id ops.ref_id PRIMARY KEY REFERENCES ops.organizations,
    required boolean NOT NULL, version bigint NOT NULL CHECK (version > 0)
);
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
    GRANT SELECT, INSERT, UPDATE(digest), DELETE ON ops.console_signins TO ops_runtime;
    GRANT SELECT, INSERT, UPDATE ON ops.console_login_policy TO ops_runtime;
 END IF;
END $$;
COMMIT;
