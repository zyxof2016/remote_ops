-- Called by the migration role, never by the ingest or HTTP handlers.
CREATE FUNCTION ops.ensure_windows(start_day date, days integer) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog SET timezone = 'UTC' AS $$
DECLARE
    day date;
BEGIN
    IF days NOT BETWEEN 1 AND 366 OR days IS NULL OR start_day IS NULL THEN
        RAISE EXCEPTION 'invalid partition range';
    END IF;
    PERFORM pg_advisory_xact_lock(184510002);
    FOR i IN 0..days-1 LOOP
        day := start_day + i;
        EXECUTE format('CREATE TABLE IF NOT EXISTS ops.%I PARTITION OF ops.metric_windows FOR VALUES FROM (%L) TO (%L)',
            'metric_windows_' || to_char(day, 'YYYYMMDD'), day::timestamptz, (day+1)::timestamptz);
    END LOOP;
END
$$;
SELECT ops.ensure_windows((now() AT TIME ZONE 'UTC')::date-7, 22);
CREATE INDEX device_events_todo ON ops.device_events(received_at) WHERE processed_at IS NULL;
CREATE INDEX device_changes_by_device ON ops.device_changes(org_id,device_id);
