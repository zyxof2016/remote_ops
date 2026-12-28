use ops_protocol::DeploymentProfile;
#[test]
fn typed_local_profile_is_bound_to_device_platform_and_agent() {
    let mut p = DeploymentProfile {
        device_id: "dev".into(),
        target: "linux_arm64".into(),
        previous_deployment: "before".into(),
        deployment_id: "after".into(),
        operation_id: "op".into(),
        agent_version: "0.2.0".into(),
        config_version: 2,
        probe_interval_secs: Some(10),
    };
    assert!(p.validate("dev", "linux_arm64", "0.2.0").is_ok());
    assert!(p.validate("other", "linux_arm64", "0.2.0").is_err());
    assert!(p.validate("dev", "linux_x86_64", "0.2.0").is_err());
    assert!(p.validate("dev", "linux_arm64", "0.1.0").is_err());
    let mut v = serde_json::to_value(&p).unwrap();
    v["url"] = serde_json::json!("invalid");
    assert!(serde_json::from_value::<DeploymentProfile>(v).is_err());
    for n in [None, Some(4), Some(31)] {
        p.probe_interval_secs = n;
        assert!(p.validate("dev", "linux_arm64", "0.2.0").is_err());
    }
}
