use std::time::{Duration, SystemTime, UNIX_EPOCH};
use terminal_profile::{
    AcceptanceIssue as Issue, AcceptanceOutcome as Outcome, DeployedTerminal, Deployment,
    NativeTerminal, PlatformReport, Probe, ProbePolicy, ServiceTerminalStatus as Status, Target,
    TerminalAcceptance, TerminalPlatform,
};

fn deployment(target: Target) -> Deployment {
    Deployment {
        org_id: "org_01".into(),
        device_id: "edge_17".into(),
        deployment_id: "deploy_42".into(),
        target,
    }
}

fn record(current: &Deployment, terminal_result: Outcome) -> TerminalAcceptance {
    TerminalAcceptance {
        deployment: current.clone(),
        terminal_result,
        checked_at: 1,
        expires_at: u64::MAX,
    }
}

fn report(target: Target) -> PlatformReport {
    PlatformReport {
        target,
        probe: Probe::Unavailable,
    }
}

#[test]
fn only_the_terminal_result_affects_the_service_status() {
    for target in [
        Target::LinuxX86_64,
        Target::LinuxArm64,
        Target::WindowsX86_64,
    ] {
        let current = deployment(target);
        for probe in [
            Probe::Unavailable,
            Probe::DisabledByPolicy,
            Probe::Verified { resizable: true },
        ] {
            let snapshot = PlatformReport { target, probe };
            for (outcome, expected) in [
                (Outcome::Passed, Status::Available),
                (Outcome::Failed, Status::Unavailable),
                (Outcome::Inconclusive, Status::Unverified),
            ] {
                let acceptance = record(&current, outcome);
                let view: &dyn TerminalPlatform = &DeployedTerminal {
                    platform: &snapshot as &dyn TerminalPlatform,
                    current: &current,
                    acceptance: Some(&acceptance),
                };
                assert_eq!(view.service_terminal_status(), expected);
                assert_eq!(view.target(), target);
                assert_eq!(view.probe(), probe);
                assert_eq!(view.capabilities(), snapshot.capabilities());
                assert_eq!(snapshot.service_terminal_status(), Status::Unverified);
            }
        }
    }
}

#[test]
fn missing_or_incomplete_acceptance_leaves_the_native_snapshot_intact() {
    let native = NativeTerminal::detect(ProbePolicy::Enabled);
    let current = deployment(native.target());
    let incomplete = record(&current, Outcome::Inconclusive);
    let mut view = DeployedTerminal {
        platform: &native,
        current: &current,
        acceptance: None,
    };
    assert_eq!(view.assessment_at(SystemTime::now()), Err(Issue::Missing));
    assert_eq!(view.service_terminal_status(), Status::Unverified);
    view.acceptance = Some(&incomplete);
    if native.target() != Target::Unsupported {
        assert_eq!(
            view.assessment_at(SystemTime::now()),
            Err(Issue::Inconclusive)
        );
    }
    assert_eq!(view.service_terminal_status(), Status::Unverified);
    assert_eq!(view.viewport(), native.viewport());
    assert_eq!(view.capabilities(), native.capabilities());
}

#[test]
fn current_inventory_record_and_platform_must_agree() {
    let current = deployment(Target::LinuxArm64);
    let acceptance = record(&current, Outcome::Passed);
    let platform = report(current.target);
    for changed in [
        Deployment {
            org_id: "org_02".into(),
            ..current.clone()
        },
        Deployment {
            device_id: "edge_18".into(),
            ..current.clone()
        },
        Deployment {
            deployment_id: "deploy_43".into(),
            ..current.clone()
        },
        deployment(Target::LinuxX86_64),
    ] {
        let view = DeployedTerminal {
            platform: &report(changed.target),
            current: &changed,
            acceptance: Some(&acceptance),
        };
        assert_eq!(
            view.assessment_at(SystemTime::now()),
            Err(Issue::DeploymentMismatch)
        );
        assert_eq!(view.service_terminal_status(), Status::Unverified);
    }
    let other = report(Target::WindowsX86_64);
    let mut view = DeployedTerminal {
        platform: &other,
        current: &current,
        acceptance: Some(&acceptance),
    };
    assert_eq!(
        view.assessment_at(SystemTime::now()),
        Err(Issue::DeploymentMismatch)
    );
    view.platform = &platform;
    assert_eq!(view.service_terminal_status(), Status::Available);
    view.acceptance = None;
    assert_eq!(view.service_terminal_status(), Status::Unverified);
}

#[test]
fn matching_empty_ids_and_unsupported_platforms_are_never_conclusive() {
    for current in [
        Deployment {
            org_id: " ".into(),
            ..deployment(Target::LinuxArm64)
        },
        Deployment {
            device_id: "".into(),
            ..deployment(Target::LinuxArm64)
        },
        Deployment {
            deployment_id: "".into(),
            ..deployment(Target::LinuxArm64)
        },
        deployment(Target::Unsupported),
    ] {
        let acceptance = record(&current, Outcome::Failed);
        let view = DeployedTerminal {
            platform: &report(current.target),
            current: &current,
            acceptance: Some(&acceptance),
        };
        let issue = if current.target == Target::Unsupported {
            Issue::UnsupportedTarget
        } else {
            Issue::InvalidIdentity
        };
        assert_eq!(view.assessment_at(SystemTime::now()), Err(issue));
        assert_eq!(view.service_terminal_status(), Status::Unverified);
    }
}

#[test]
fn valid_from_check_until_but_excluding_expiration_for_both_results() {
    let current = deployment(Target::WindowsX86_64);
    let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
    for (outcome, expected) in [
        (Outcome::Passed, Status::Available),
        (Outcome::Failed, Status::Unavailable),
    ] {
        let acceptance = TerminalAcceptance {
            checked_at: 100,
            expires_at: 200,
            ..record(&current, outcome)
        };
        let view = DeployedTerminal {
            platform: &report(current.target),
            current: &current,
            acceptance: Some(&acceptance),
        };
        assert_eq!(view.assessment_at(at(99)), Err(Issue::NotYetValid));
        assert_eq!(view.assessment_at(at(100)), Ok(expected));
        assert_eq!(view.assessment_at(at(199)), Ok(expected));
        assert_eq!(view.assessment_at(at(200)), Err(Issue::Expired));
        assert_eq!(view.service_terminal_status(), Status::Unverified);
    }
    for expires_at in [99, 100] {
        let acceptance = TerminalAcceptance {
            checked_at: 100,
            expires_at,
            ..record(&current, Outcome::Passed)
        };
        let view = DeployedTerminal {
            platform: &report(current.target),
            current: &current,
            acceptance: Some(&acceptance),
        };
        assert_eq!(view.assessment_at(at(100)), Err(Issue::InvalidTimeRange));
    }
}

#[cfg(feature = "acceptance-json")]
#[test]
fn json_requires_an_explicit_terminal_result_and_complete_deployment() {
    for (name, target, result, outcome) in [
        (
            "linux_x86_64",
            Target::LinuxX86_64,
            "passed",
            Outcome::Passed,
        ),
        ("linux_arm64", Target::LinuxArm64, "failed", Outcome::Failed),
        (
            "windows_x86_64",
            Target::WindowsX86_64,
            "inconclusive",
            Outcome::Inconclusive,
        ),
    ] {
        let input = serde_json::json!({
            "deployment": {
                "org_id": "org_01", "device_id": "edge_17", "deployment_id": "deploy_42", "target": name
            },
            "terminal_result": result, "checked_at": 1, "expires_at": u64::MAX
        }).to_string();
        assert_eq!(
            TerminalAcceptance::from_json(input.as_bytes()).unwrap(),
            record(&deployment(target), outcome)
        );
        for invalid in [
            input.replace("terminal_result", "deployment_result"),
            input.replace("deployment_id", "version"),
            input.replace(result, "timed_out"),
            input.replace("18446744073709551615", "-1"),
            input.replace("org_id", "unknown"),
        ] {
            assert!(TerminalAcceptance::from_json(invalid.as_bytes()).is_err());
        }
    }
}
