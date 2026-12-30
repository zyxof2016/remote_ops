-- Standalone psql script for an approved offline grant or revocation.
-- Do not run this as part of console migrations. Bind org_id, user_id,
-- operation (grant/revoke) and reason with -v. No password or OTP inputs.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout='3s';
SELECT set_config('remote_ops.control_org', :'org_id', true),
       set_config('remote_ops.control_user', :'user_id', true),
       set_config('remote_ops.control_action', :'operation', true),
       set_config('remote_ops.control_reason', :'reason', true);
DO $grant$
DECLARE
 o text:=current_setting('remote_ops.control_org');
 u text:=current_setting('remote_ops.control_user');
 op text:=current_setting('remote_ops.control_action');
 why text:=current_setting('remote_ops.control_reason');
 a text;
 expiry timestamptz;
BEGIN
 IF length(btrim(why)) NOT BETWEEN 1 AND 512 THEN RAISE EXCEPTION 'reason required'; END IF;
 PERFORM 1 FROM ops.organizations WHERE org_id=o FOR UPDATE;
 SELECT account_id INTO STRICT a FROM ops.console_accounts WHERE home_org=o AND user_id=u;
 IF op='grant' THEN
   IF NOT EXISTS(SELECT FROM ops.console_credentials c JOIN ops.console_totp f USING(org_id,user_id)
      JOIN ops.current_bindings b USING(org_id,user_id) WHERE c.org_id=o AND c.user_id=u
      AND f.enabled_at IS NOT NULL AND b.role='security_admin' AND b.scope='org')
   THEN RAISE EXCEPTION 'active home security administrator and MFA required'; END IF;
   INSERT INTO ops.console_platform_admins AS p(account_id,valid_until)
    VALUES(a,now()+interval '1 year')
    ON CONFLICT(account_id) DO UPDATE SET valid_until=excluded.valid_until,revoked_at=NULL
    WHERE p.revoked_at IS NOT NULL OR p.valid_until<=now()
    RETURNING valid_until INTO expiry;
 ELSIF op='revoke' THEN
   UPDATE ops.console_platform_admins SET revoked_at=now()
   WHERE account_id=a AND revoked_at IS NULL RETURNING valid_until INTO expiry;
 ELSE RAISE EXCEPTION 'unknown action';
 END IF;
 IF expiry IS NOT NULL THEN
   DELETE FROM ops.web_sessions WHERE org_id=o AND user_id=u;
   INSERT INTO ops.audit_log(org_id,audit_ref,actor_id,action,outcome,trace_id,details)
   VALUES(o,gen_random_uuid()::text,'provisioner','platform_admin_'||op,'ok',gen_random_uuid()::text,
      jsonb_build_object('user_id',u,'valid_until',expiry,'reason',why));
 END IF;
END $grant$;
COMMIT;
