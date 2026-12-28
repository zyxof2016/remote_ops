SET LOCAL search_path = ops, pg_catalog, public;
ALTER TABLE members ADD COLUMN display_name text NOT NULL DEFAULT '',
    ADD COLUMN revision bigint NOT NULL DEFAULT 1;
CREATE TRIGGER member_policy AFTER UPDATE OF active ON members
    FOR EACH ROW WHEN (OLD.active IS DISTINCT FROM NEW.active) EXECUTE FUNCTION policy_changed();
CREATE TABLE user_invitations (
    org_id ref_id, user_id ref_id, digest text UNIQUE NOT NULL CHECK(length(digest)=64),
    expires_at timestamptz NOT NULL, PRIMARY KEY (org_id,user_id),
    FOREIGN KEY(org_id,user_id) REFERENCES members
);
-- The CLI recovery path must also invalidate outstanding invitations.
CREATE FUNCTION clear_invite() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 DELETE FROM ops.user_invitations WHERE org_id=NEW.org_id AND user_id=NEW.user_id;
 RETURN NULL;
END $$;
CREATE TRIGGER password_set AFTER INSERT OR UPDATE ON passwords FOR EACH ROW EXECUTE FUNCTION clear_invite();
CREATE TABLE package_chunks (
    org_id ref_id, user_id ref_id, upload_id ref_id, part int CHECK(part BETWEEN 0 AND 255),
    content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 163840),
    expires_at timestamptz NOT NULL DEFAULT now()+interval '30 minutes',
    PRIMARY KEY(org_id,user_id,upload_id,part), FOREIGN KEY(org_id,user_id) REFERENCES members
);
CREATE INDEX package_chunk_expiry ON package_chunks(expires_at);
CREATE TABLE package_assets (
    org_id ref_id, target platform, package_version text, installer_sha256 text NOT NULL,
    installer_signature text NOT NULL, agent_signature text NOT NULL,
    installer bytea NOT NULL, agent bytea NOT NULL, imported_by ref_id NOT NULL,
    archived boolean NOT NULL DEFAULT false,
    imported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(org_id,target,package_version),
    FOREIGN KEY(org_id,target,package_version) REFERENCES packages
);
CREATE TABLE installer_defaults (
    org_id ref_id, target platform, package_version text NOT NULL, PRIMARY KEY(org_id,target),
    FOREIGN KEY(org_id,target,package_version) REFERENCES package_assets
);
ALTER TABLE agent_activation ADD COLUMN installer_version text;
