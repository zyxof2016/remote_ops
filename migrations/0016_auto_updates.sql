SET LOCAL search_path = ops, pg_catalog, public;

CREATE TABLE update_clients (
 org_id ref_id, device_id ref_id, deployment_id ref_id NOT NULL,
 free_bytes bigint NOT NULL CHECK(free_bytes>=0), digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'), updater text NOT NULL,
 seen_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(org_id,device_id),
 FOREIGN KEY(org_id,device_id) REFERENCES devices(org_id,device_id)
);

-- Keep the original approval and operation. Recovery consumes no second rollout.
CREATE TABLE auto_updates (
 org_id ref_id, rollout_id ref_id, device_id ref_id, source_hash text NOT NULL,
 phase text NOT NULL DEFAULT 'queued' CHECK(phase IN
 ('queued','downloading','trial','accept','committed','revert','restoring','restored','failed','cancelled','blocked')),
 recovery ref_id NOT NULL, touched_at timestamptz NOT NULL DEFAULT now(),
 reason text, permit jsonb, PRIMARY KEY(org_id,rollout_id,device_id),
 FOREIGN KEY(org_id,rollout_id,device_id) REFERENCES rollout_targets
);
CREATE UNIQUE INDEX single_auto_update ON auto_updates(org_id,device_id)
 WHERE phase NOT IN ('committed','restored','failed','cancelled');
