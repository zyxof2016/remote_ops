SET LOCAL search_path = ops, pg_catalog, public;

-- Passwordless enterprise principals still need an active, pre-provisioned membership.
ALTER TABLE web_sessions DROP CONSTRAINT web_sessions_org_id_user_id_fkey,
    ADD FOREIGN KEY(org_id,user_id) REFERENCES members ON DELETE CASCADE,
    ADD COLUMN provider_tag text;
CREATE OR REPLACE FUNCTION invalidate_sessions() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 DELETE FROM ops.web_sessions WHERE org_id=coalesce(NEW.org_id,OLD.org_id) AND user_id=coalesce(NEW.user_id,OLD.user_id);
 RETURN NULL;
END $$;
CREATE TRIGGER remove_password_sessions AFTER DELETE ON passwords
    FOR EACH ROW EXECUTE FUNCTION invalidate_sessions();
CREATE TABLE oidc_requests (
    state_hash text PRIMARY KEY, browser_hash text NOT NULL, nonce text NOT NULL,
    provider_tag text NOT NULL, expires_at timestamptz NOT NULL
);
CREATE INDEX oidc_expiry ON oidc_requests(expires_at);
ALTER TABLE rollouts ADD COLUMN rollback_of ref_id,
    ADD FOREIGN KEY(org_id,rollback_of) REFERENCES rollouts;
-- One fenced writer per platform database. Epoch is never reused, even by the same process.
CREATE TABLE ingest_lease (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    owner_id ref_id, epoch bigint NOT NULL DEFAULT 0,
    expires_at timestamptz NOT NULL DEFAULT '-infinity', subscribed_at timestamptz,
    frozen boolean NOT NULL DEFAULT false
);
INSERT INTO ingest_lease DEFAULT VALUES;
CREATE VIEW active_ingest AS SELECT owner_id,epoch,subscribed_at FROM ingest_lease
    WHERE NOT frozen AND subscribed_at IS NOT NULL AND expires_at>statement_timestamp();

CREATE TABLE metric_hourly (
    org_id ref_id, device_id ref_id, bucket timestamptz, config_version seq_no,
    window_s integer, metric text, dimension text, windows integer NOT NULL,
    complete_windows integer NOT NULL, historical_windows integer NOT NULL,
    untrusted_windows integer NOT NULL, samples bigint NOT NULL, low double precision,
    high double precision, mean double precision,
    PRIMARY KEY(org_id,device_id,bucket,config_version,window_s,metric,dimension),
    FOREIGN KEY(org_id,device_id) REFERENCES devices(org_id,device_id)
);
CREATE INDEX hourly_expiry ON metric_hourly(bucket);
CREATE INDEX corrections_window ON metric_corrections(window_start);
CREATE TABLE rollup_days (
    day date PRIMARY KEY, updated_at timestamptz NOT NULL, points bigint NOT NULL,
    samples bigint NOT NULL, retired_at timestamptz
);

-- Group by config, period and dimension. Empty/untrusted samples never become zeros.
CREATE FUNCTION summarize_day(day_utc date) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog SET timezone='UTC' AS $$
DECLARE
    n bigint;
    total bigint;
BEGIN
    IF day_utc IS NULL OR day_utc>current_date OR day_utc<current_date-90 THEN
        RAISE EXCEPTION 'invalid summary day';
    END IF;
    PERFORM pg_advisory_xact_lock(184510002);
    IF EXISTS(SELECT FROM ops.rollup_days WHERE day=day_utc AND retired_at IS NOT NULL) THEN
        RAISE EXCEPTION 'raw day already retired';
    END IF;
    DELETE FROM ops.metric_hourly WHERE bucket>=day_utc AND bucket<day_utc+1;
    WITH points AS (
        SELECT p.*,CASE WHEN trusted THEN (sample->>'count')::int ELSE 0 END AS n_samples
        FROM ops.metric_points p
        WHERE window_start>=day_utc AND window_start<day_utc+1
    ), saved AS (
        INSERT INTO ops.metric_hourly
        SELECT org_id,device_id,date_trunc('hour',window_start),config_version,window_s,metric,dimension,
            count(*),count(*) FILTER(WHERE trusted AND position('0' in sample->>'slots')=0),
            count(*) FILTER(WHERE historical),count(*) FILTER(WHERE NOT trusted),sum(n_samples),
            min((sample#>>'{stats,min}')::float8) FILTER(WHERE n_samples>0),
            max((sample#>>'{stats,max}')::float8) FILTER(WHERE n_samples>0),
            sum((sample#>>'{stats,mean}')::float8*n_samples) FILTER(WHERE n_samples>0)/nullif(sum(n_samples),0)
        FROM points GROUP BY 1,2,3,4,5,6,7
        RETURNING windows,samples
    )
    SELECT coalesce(sum(windows),0),coalesce(sum(samples),0) INTO n,total FROM saved;
    INSERT INTO ops.rollup_days(day,updated_at,points,samples) VALUES(day_utc,now(),n,total)
        ON CONFLICT(day) DO UPDATE SET updated_at=now(),points=n,samples=total;
    RETURN n;
END $$;

-- Only explicit CLI maintenance may retire a whole, closed UTC day.
CREATE FUNCTION retire_day(day_utc date) RETURNS bigint
LANGUAGE plpgsql SET search_path=pg_catalog SET timezone='UTC' AS $$
DECLARE
    part text := 'metric_windows_' || to_char(day_utc,'YYYYMMDD');
    expected bigint;
    actual bigint;
BEGIN
    IF day_utc IS NULL OR day_utc>=current_date-7 OR day_utc<current_date-90 THEN
        RAISE EXCEPTION 'day outside retention job range';
    END IF;
    PERFORM pg_advisory_xact_lock(184510002);
    IF EXISTS(SELECT FROM ops.rollup_days WHERE day=day_utc AND retired_at IS NOT NULL) THEN RETURN 0; END IF;
    IF NOT EXISTS(SELECT FROM pg_inherits WHERE inhparent='ops.metric_windows'::regclass
            AND inhrelid=to_regclass(format('ops.%I',part))) THEN RAISE EXCEPTION 'not a metric partition'; END IF;
    EXECUTE format('LOCK TABLE ops.%I IN ACCESS EXCLUSIVE MODE',part);
    IF NOT EXISTS(SELECT FROM pg_class c JOIN pg_inherits i ON i.inhrelid=c.oid
        WHERE i.inhparent='ops.metric_windows'::regclass AND c.oid=to_regclass(format('ops.%I',part))
          AND pg_get_expr(c.relpartbound,c.oid)=format('FOR VALUES FROM (%L) TO (%L)',
            day_utc::timestamptz,(day_utc+1)::timestamptz)) THEN
        RAISE EXCEPTION 'partition bounds do not match UTC day';
    END IF;
    LOCK TABLE ops.metric_corrections IN SHARE MODE;
    SELECT count(*) INTO expected FROM ops.metric_points WHERE window_start>=day_utc AND window_start<day_utc+1;
    actual:=ops.summarize_day(day_utc);
    IF actual<>expected THEN RAISE EXCEPTION 'summary count mismatch'; END IF;
    EXECUTE format('DROP TABLE ops.%I',part);
    DELETE FROM ops.metric_corrections WHERE window_start>=day_utc AND window_start<day_utc+1;
    UPDATE ops.rollup_days SET retired_at=now() WHERE day=day_utc;
    DELETE FROM ops.metric_hourly WHERE bucket<current_date-90;
    RETURN actual;
END $$;
REVOKE EXECUTE ON FUNCTION retire_day(date),summarize_day(date) FROM PUBLIC;
