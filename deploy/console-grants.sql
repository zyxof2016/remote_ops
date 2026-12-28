-- Apply as the schema owner after migration 0014 on split-role installations.
GRANT INSERT(org_id,user_id,display_name), UPDATE(active,display_name,revision) ON ops.members TO ops_runtime;
GRANT INSERT, UPDATE(phc), DELETE ON ops.passwords TO ops_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON ops.user_invitations TO ops_runtime;
GRANT SELECT,INSERT,DELETE ON ops.package_chunks TO ops_runtime;
GRANT SELECT,INSERT,UPDATE(archived) ON ops.package_assets TO ops_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON ops.installer_defaults TO ops_runtime;
GRANT SELECT,INSERT ON ops.packages TO ops_runtime;
