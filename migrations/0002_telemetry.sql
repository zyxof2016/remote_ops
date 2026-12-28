SET LOCAL search_path = ops, pg_catalog, public;

-- 运行状态、不可变故障事件及时间窗口
CREATE TABLE device_latest (
    org_id ref_id, device_id ref_id, identity_epoch seq_no NOT NULL, connect_seq seq_no NOT NULL,
    connection_id ref_id NOT NULL, link text NOT NULL CHECK (link IN ('pending','online','lost','offline','unknown')),
    closed boolean NOT NULL DEFAULT false, presence_seq seq_no, heartbeat_at timestamptz,
    snapshot jsonb NOT NULL DEFAULT '{}', version seq_no NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id,device_id), CHECK (NOT closed OR link IN ('offline','unknown')),
    FOREIGN KEY (org_id,device_id,identity_epoch) REFERENCES device_credentials
);
CREATE INDEX heartbeat_due ON device_latest(heartbeat_at) WHERE link='online';
CREATE TABLE device_events (
    org_id ref_id, device_id ref_id, event_id ref_id, origin_epoch seq_no NOT NULL,
    event_seq seq_no NOT NULL, occurred_at timestamptz NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
    body jsonb NOT NULL, processed_at timestamptz,
    PRIMARY KEY (org_id,device_id,event_id), UNIQUE (org_id,device_id,origin_epoch,event_seq),
    FOREIGN KEY (org_id,device_id,origin_epoch) REFERENCES device_credentials
);
CREATE INDEX recent_events ON device_events(org_id,device_id,occurred_at DESC,event_id);
CREATE TABLE metric_windows (
    org_id ref_id, device_id ref_id, window_start timestamptz, config_version seq_no,
    window_s integer NOT NULL CHECK (window_s IN (30,60)), summaries jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(), finalized_at timestamptz,
    PRIMARY KEY (org_id,device_id,window_start,config_version,window_s),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id),
    CHECK (jsonb_typeof(summaries)='object')
) PARTITION BY RANGE (window_start);
CREATE TABLE metric_corrections (
    org_id ref_id, device_id ref_id, correction_id ref_id, window_start timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(), body jsonb NOT NULL,
    PRIMARY KEY (org_id,device_id,correction_id),
    FOREIGN KEY (org_id,device_id) REFERENCES devices(org_id,device_id)
);
