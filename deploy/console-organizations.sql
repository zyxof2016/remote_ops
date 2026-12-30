-- Apply after console-login.sql as the schema owner. Never infer a shared
-- identity from a matching username or from a matching password.
BEGIN;
SET LOCAL lock_timeout='3s';
CREATE TABLE IF NOT EXISTS ops.console_org_state (
 org_id ops.ref_id PRIMARY KEY REFERENCES ops.organizations,
 enabled boolean NOT NULL DEFAULT true,
 revision bigint NOT NULL DEFAULT 1 CHECK (revision>0)
);
CREATE TABLE IF NOT EXISTS ops.console_accounts (
 home_org ops.ref_id, user_id ops.ref_id,
 account_id text UNIQUE NOT NULL DEFAULT replace(gen_random_uuid()::text,'-',''),
 PRIMARY KEY(home_org,user_id),
 FOREIGN KEY(home_org,user_id) REFERENCES ops.members(org_id,user_id)
);
-- A secondary membership has no copy of a password or MFA seed.
CREATE TABLE IF NOT EXISTS ops.console_links (
 org_id ops.ref_id, user_id ops.ref_id, home_org ops.ref_id NOT NULL,
 PRIMARY KEY(org_id,user_id), CHECK(home_org<>org_id),
 FOREIGN KEY(org_id,user_id) REFERENCES ops.members,
 FOREIGN KEY(home_org,user_id) REFERENCES ops.console_accounts
);
CREATE INDEX IF NOT EXISTS console_link_home ON ops.console_links(home_org,user_id);
-- Provisioned offline. No application role can issue or extend this grant.
CREATE TABLE IF NOT EXISTS ops.console_platform_admins (
 account_id text PRIMARY KEY REFERENCES ops.console_accounts(account_id),
 valid_until timestamptz NOT NULL, revoked_at timestamptz
);
CREATE OR REPLACE FUNCTION ops.init_console_org() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 INSERT INTO ops.console_org_state(org_id) VALUES(NEW.org_id) ON CONFLICT DO NOTHING;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER init_console_org AFTER INSERT ON ops.organizations
 FOR EACH ROW EXECUTE FUNCTION ops.init_console_org();
INSERT INTO ops.console_org_state(org_id) SELECT org_id FROM ops.organizations ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION ops.init_console_account() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF EXISTS(SELECT FROM ops.console_links WHERE org_id=NEW.org_id AND user_id=NEW.user_id)
 THEN RAISE EXCEPTION 'linked membership has no local password'; END IF;
 INSERT INTO ops.console_accounts(home_org,user_id) VALUES(NEW.org_id,NEW.user_id) ON CONFLICT DO NOTHING;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER init_console_account AFTER INSERT ON ops.passwords
 FOR EACH ROW EXECUTE FUNCTION ops.init_console_account();
INSERT INTO ops.console_accounts(home_org,user_id) SELECT org_id,user_id FROM ops.passwords ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION ops.console_home(o text,u text) RETURNS text
 LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT coalesce((SELECT home_org::text FROM ops.console_links WHERE org_id=o AND user_id=u),o)
$$;
CREATE OR REPLACE VIEW ops.console_identities AS
 SELECT m.org_id,m.user_id,a.home_org,a.account_id
 FROM ops.members m LEFT JOIN ops.console_links l USING(org_id,user_id)
 JOIN ops.console_accounts a ON a.home_org=coalesce(l.home_org,m.org_id) AND a.user_id=m.user_id;
CREATE OR REPLACE VIEW ops.console_credentials AS
 SELECT i.org_id,i.user_id,i.home_org,i.account_id,p.phc
 FROM ops.console_identities i JOIN ops.passwords p ON p.org_id=i.home_org AND p.user_id=i.user_id
 JOIN ops.members h ON h.org_id=i.home_org AND h.user_id=i.user_id AND h.active
 JOIN ops.console_org_state hs ON hs.org_id=i.home_org AND hs.enabled
 JOIN ops.console_org_state os ON os.org_id=i.org_id AND os.enabled;

CREATE OR REPLACE FUNCTION ops.expire_linked_sessions() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 DELETE FROM ops.web_sessions s USING ops.console_links l
 WHERE l.home_org=OLD.org_id AND l.user_id=OLD.user_id AND s.org_id=l.org_id AND s.user_id=l.user_id;
 RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER expire_linked_password AFTER UPDATE OF phc OR DELETE ON ops.passwords
 FOR EACH ROW EXECUTE FUNCTION ops.expire_linked_sessions();
CREATE OR REPLACE TRIGGER expire_linked_member AFTER UPDATE OF active ON ops.members
 FOR EACH ROW WHEN (NOT NEW.active) EXECUTE FUNCTION ops.expire_linked_sessions();
REVOKE ALL ON FUNCTION ops.init_console_org(),ops.init_console_account(),ops.expire_linked_sessions() FROM PUBLIC;
DO $$
BEGIN
 IF EXISTS(SELECT FROM pg_roles WHERE rolname='ops_runtime') THEN
   GRANT SELECT ON ops.console_accounts,ops.console_identities,ops.console_credentials,ops.console_platform_admins TO ops_runtime;
   GRANT SELECT,INSERT ON ops.console_links TO ops_runtime;
   GRANT SELECT,UPDATE(enabled,revision) ON ops.console_org_state TO ops_runtime;
   GRANT INSERT(org_id,name),UPDATE(name) ON ops.organizations TO ops_runtime;
 END IF;
END $$;
COMMIT;
