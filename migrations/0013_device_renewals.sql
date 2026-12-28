-- A new key and serial for the same logical device and telemetry epoch.
-- A staged serial can only prove possession. It cannot open an MQTT session.
CREATE TABLE ops.device_renewals (
    org_id ops.ref_id NOT NULL,
    device_id ops.ref_id NOT NULL,
    identity_epoch ops.seq_no NOT NULL,
    old_serial text NOT NULL,
    new_serial text PRIMARY KEY,
    request_hash bytea NOT NULL CHECK (octet_length(request_hash)=32),
    certificate text NOT NULL,
    expires_at timestamptz NOT NULL,
    staged_at timestamptz NOT NULL DEFAULT now(),
    committed_at timestamptz,
    abandoned_at timestamptz,
    CHECK (old_serial<>new_serial AND NOT (abandoned_at IS NOT NULL AND committed_at IS NOT NULL)),
    FOREIGN KEY(org_id,device_id,identity_epoch) REFERENCES ops.device_credentials
);
CREATE UNIQUE INDEX renewal_live ON ops.device_renewals(old_serial) WHERE abandoned_at IS NULL;
CREATE INDEX renewal_history ON ops.device_renewals(device_id,staged_at);
