SET LOCAL search_path = ops, pg_catalog, public;
CREATE TABLE passwords (
    org_id ref_id, user_id ref_id, phc text NOT NULL,
    PRIMARY KEY(org_id,user_id), FOREIGN KEY(org_id,user_id) REFERENCES members
);
CREATE TABLE web_sessions (
    digest text PRIMARY KEY, org_id ref_id NOT NULL, user_id ref_id NOT NULL,
    expires_at timestamptz NOT NULL, idle_until timestamptz NOT NULL,
    FOREIGN KEY(org_id,user_id) REFERENCES passwords ON DELETE CASCADE
);
CREATE INDEX web_session_user ON web_sessions(org_id,user_id);
CREATE INDEX session_expiry ON web_sessions(idle_until);
CREATE TABLE login_limits (
    subject text PRIMARY KEY, attempts int NOT NULL, reset_at timestamptz NOT NULL
);
CREATE INDEX limits_expiry ON login_limits(reset_at);
CREATE UNIQUE INDEX credential_staged ON device_credentials(org_id,device_id) WHERE state='staged';
ALTER TABLE device_credentials ADD COLUMN revoked_at timestamptz,
    ADD COLUMN removal_confirmed_at timestamptz;
ALTER TABLE maintenance_windows ADD COLUMN cancelled_at timestamptz;
CREATE INDEX maintenance_active ON maintenance_windows(org_id,device_id,ends_at) WHERE cancelled_at IS NULL;
CREATE INDEX approvals_page ON approvals(org_id,redeem_by DESC,approval_id);
CREATE VIEW current_bindings AS
SELECT r.* FROM role_bindings r JOIN members m USING(org_id,user_id)
 WHERE m.active AND r.revoked_at IS NULL AND r.valid_from<=statement_timestamp()
 AND r.valid_until>statement_timestamp()
 AND r.role IN ('viewer','operator','monitoring_admin','device_admin','approver','security_admin','auditor');

-- A permission and its scope must come from one live binding. NULL narrows to the parent scope.
CREATE FUNCTION allowed(o text, actor text, action text, g text, d text) RETURNS boolean
LANGUAGE sql STABLE AS $$
 SELECT EXISTS (SELECT 1 FROM ops.current_bindings r
 WHERE r.org_id=o AND r.user_id=actor AND (action='read' OR r.role=action)
 AND (r.scope='org' OR (r.scope='group' AND r.group_id=g) OR (r.scope='device' AND r.device_id=d)))
$$;
CREATE FUNCTION visible_device(o text, actor text, d text) RETURNS boolean
LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM ops.devices x WHERE x.org_id=o AND x.device_id=d
               AND ops.allowed(o,actor,'read',x.group_id,d))
$$;
CREATE FUNCTION utc_stamp(timestamptz) RETURNS text LANGUAGE sql STABLE STRICT AS $$
 SELECT to_char($1 AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
$$;
-- Include the full binding in the cursor generation and invalidate cursors on scope changes.
CREATE FUNCTION policy_changed() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 UPDATE ops.organizations SET policy_version=policy_version+1 WHERE org_id=COALESCE(NEW.org_id,OLD.org_id);
 RETURN NULL;
END $$;
CREATE TRIGGER grant_changed AFTER INSERT OR UPDATE OR DELETE ON role_bindings
FOR EACH ROW EXECUTE FUNCTION policy_changed();
CREATE TRIGGER group_changed AFTER UPDATE OF group_id ON devices
FOR EACH ROW WHEN (OLD.group_id IS DISTINCT FROM NEW.group_id) EXECUTE FUNCTION policy_changed();
CREATE FUNCTION invalidate_sessions() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 DELETE FROM ops.web_sessions WHERE org_id=NEW.org_id AND user_id=NEW.user_id;
 RETURN NULL;
END $$;
CREATE TRIGGER deactivate AFTER UPDATE OF active ON members
FOR EACH ROW WHEN (NOT NEW.active) EXECUTE FUNCTION invalidate_sessions();
CREATE TRIGGER reset_password AFTER UPDATE OF phc ON passwords
FOR EACH ROW EXECUTE FUNCTION invalidate_sessions();

-- An outage that ends inside the window is retained in the timeline only.
CREATE FUNCTION defer_notification() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE until_at timestamptz; event_kind text;
BEGIN
 SELECT max(w.ends_at),e.kind INTO until_at,event_kind FROM ops.alert_events e
 JOIN ops.alert_instances a USING(org_id,alert_id)
 JOIN ops.maintenance_windows w USING(org_id,device_id)
 WHERE e.org_id=NEW.org_id AND e.alert_id=NEW.alert_id AND e.version=NEW.version
 AND w.cancelled_at IS NULL AND w.rule_ids ? a.rule_id::text AND w.starts_at<=e.at AND w.ends_at>e.at
 GROUP BY e.kind;
 IF until_at IS NOT NULL THEN
    IF event_kind='recovered' THEN NEW.status='cancelled';
    ELSE NEW.next_at=until_at; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER suppress_on_enqueue BEFORE INSERT ON notification_deliveries
FOR EACH ROW EXECUTE FUNCTION defer_notification();
