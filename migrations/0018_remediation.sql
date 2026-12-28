SET LOCAL search_path=ops,pg_catalog,public;

CREATE TABLE remediation_clients (
 org_id ref_id,device_id ref_id,deployment_id ref_id NOT NULL,agent_version text NOT NULL,
 probes jsonb NOT NULL,last_seen timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org_id,device_id),
 FOREIGN KEY(org_id,device_id,deployment_id) REFERENCES deployments
);
CREATE TABLE remediation_plans (
 org_id ref_id,plan_id ref_id,device_id ref_id NOT NULL,probe ref_id NOT NULL,
 name text NOT NULL,action text NOT NULL CHECK(action IN ('recheck','diagnose','restart')),
 enabled boolean NOT NULL,version seq_no NOT NULL DEFAULT 1,
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(org_id,plan_id),UNIQUE(org_id,device_id,probe,action),
 FOREIGN KEY(org_id,device_id) REFERENCES devices(org_id,device_id)
);
-- One task per approval. The approval contains an immutable plan snapshot.
CREATE TABLE remediation_jobs (
 org_id ref_id,approval_id ref_id,device_id ref_id NOT NULL,incident_id ref_id NOT NULL,
 operation_id ref_id NOT NULL,plan_id ref_id NOT NULL,deployment_id ref_id NOT NULL,
 state text NOT NULL CHECK(state IN ('queued','issued','observing','passed','failed','unconfirmed','skipped')),
 queued_at timestamptz NOT NULL DEFAULT now(),issued_at timestamptz,received_at timestamptz,
 deadline timestamptz NOT NULL,report jsonb,reason text NOT NULL DEFAULT '',
 last_check timestamptz,checks int NOT NULL DEFAULT 0,evidence jsonb,ended_at timestamptz,
 PRIMARY KEY(org_id,approval_id),
 FOREIGN KEY(org_id,device_id,operation_id,approval_id) REFERENCES device_operations(org_id,device_id,operation_id,approval_id),
 FOREIGN KEY(org_id,incident_id) REFERENCES incidents,
 FOREIGN KEY(org_id,plan_id) REFERENCES remediation_plans,
 FOREIGN KEY(org_id,device_id,deployment_id) REFERENCES deployments
);
CREATE UNIQUE INDEX one_active_repair ON remediation_jobs(org_id,device_id) WHERE ended_at IS NULL;
CREATE INDEX pending_repair ON remediation_jobs(deadline) WHERE ended_at IS NULL;
