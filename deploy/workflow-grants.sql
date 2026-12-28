GRANT SELECT,INSERT,UPDATE ON ops.incidents,ops.inbox_routes,ops.probe_plans TO ops_runtime;
GRANT SELECT,INSERT ON ops.incident_events,ops.deployment_handoffs TO ops_runtime;
GRANT SELECT,INSERT,UPDATE(read_at) ON ops.inbox_events TO ops_runtime;
GRANT SELECT ON ops.rollback_assets TO ops_runtime;
GRANT SELECT,INSERT,UPDATE ON ops.update_clients,ops.auto_updates TO ops_runtime;
GRANT SELECT,INSERT,UPDATE ON ops.remediation_clients,ops.remediation_plans,ops.remediation_jobs TO ops_runtime;
