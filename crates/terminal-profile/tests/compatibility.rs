use terminal_profile::{
    Capabilities, NativeTerminal, PlatformReport, Probe, ProbePolicy, ServiceTerminalStatus,
    SizeError, Target, TerminalPlatform, Unavailable,
};

const TARGETS: [Target; 3] = [
    Target::LinuxX86_64,
    Target::LinuxArm64,
    Target::WindowsX86_64,
];

fn verified(target: Target) -> Capabilities {
    PlatformReport {
        target,
        probe: Probe::Verified { resizable: true },
    }
    .capabilities()
    .unwrap()
}

#[test]
fn local_build_identifies_the_target() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    assert_eq!(Target::current(), Target::LinuxX86_64);
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    assert_eq!(Target::current(), Target::LinuxArm64);
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    assert_eq!(Target::current(), Target::WindowsX86_64);
}

#[test]
fn local_snapshot_respects_stream_redirection() {
    use std::io::{self, IsTerminal};

    let snapshot = NativeTerminal::detect(ProbePolicy::Enabled);
    let platform: &dyn TerminalPlatform = &snapshot;
    assert_eq!(platform.target(), Target::current());
    assert_eq!(
        platform.service_terminal_status(),
        ServiceTerminalStatus::Unverified
    );
    if platform.target() == Target::Unsupported {
        assert_eq!(platform.capabilities(), Err(Unavailable::UnsupportedTarget));
    } else if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        assert_eq!(platform.probe(), Probe::Unavailable);
        assert_eq!(
            platform.capabilities(),
            Err(Unavailable::ConsoleNotDetected)
        );
        assert_eq!(platform.viewport(), None);
    } else if platform.viewport().is_some() {
        assert_eq!(platform.probe(), Probe::Verified { resizable: false });
    } else {
        assert_eq!(platform.probe(), Probe::Unverified);
    }
}

#[test]
fn target_alone_never_implies_availability() {
    for target in TARGETS {
        for (probe, reason) in [
            (Probe::default(), Unavailable::Unverified),
            (Probe::Unavailable, Unavailable::ConsoleNotDetected),
            (Probe::DisabledByPolicy, Unavailable::DisabledByPolicy),
        ] {
            let report = PlatformReport { target, probe };
            let platform: &dyn TerminalPlatform = &report;
            assert_eq!(platform.target(), target);
            assert_eq!(platform.capabilities(), Err(reason));
        }
    }
    let other = PlatformReport {
        target: Target::Unsupported,
        probe: Probe::Verified { resizable: true },
    };
    assert_eq!(other.capabilities(), Err(Unavailable::UnsupportedTarget));
}

#[test]
fn console_observations_never_establish_service_availability() {
    for target in TARGETS {
        for probe in [
            Probe::Unavailable,
            Probe::Unverified,
            Probe::DisabledByPolicy,
            Probe::Verified { resizable: true },
            Probe::Verified { resizable: false },
        ] {
            let report = PlatformReport { target, probe };
            let platform: &dyn TerminalPlatform = &report;
            assert_eq!(
                platform.service_terminal_status(),
                ServiceTerminalStatus::Unverified
            );
        }
    }
}

#[test]
#[allow(deprecated)]
fn legacy_qualified_console_error_still_matches() {
    let report = PlatformReport {
        target: Target::LinuxArm64,
        probe: Probe::Unavailable,
    };
    assert!(matches!(
        report.capabilities(),
        Err(Unavailable::BackendUnavailable)
    ));
}

#[test]
fn fixed_size_is_distinct_from_unavailable() {
    for target in TARGETS {
        let caps = PlatformReport {
            target,
            probe: Probe::Verified { resizable: false },
        }
        .capabilities()
        .unwrap();
        assert!(!caps.resizable);
        let size = caps.check_size(120, 32).unwrap();
        assert_eq!((size.columns.get(), size.rows.get()), (120, 32));
    }
}

#[test]
fn invalid_dimensions_do_not_wrap_or_truncate() {
    for target in TARGETS {
        let caps = verified(target);
        for invalid in [i64::MIN, -1, 0, 65536, 65537, i64::MAX] {
            assert_eq!(caps.check_size(invalid, 24), Err(SizeError::InvalidColumns));
            assert_eq!(caps.check_size(80, invalid), Err(SizeError::InvalidRows));
        }
    }
}

#[test]
fn linux_architectures_share_limits_and_windows_checks_signed_range() {
    let linux = verified(Target::LinuxX86_64);
    assert_eq!(linux, verified(Target::LinuxArm64));
    assert!(linux.check_size(65535, 1).is_ok());
    let windows = verified(Target::WindowsX86_64);
    assert!(windows.check_size(32767, 1).is_ok());
    assert_eq!(windows.check_size(32768, 1), Err(SizeError::InvalidColumns));
    assert_eq!(windows.check_size(1, 32768), Err(SizeError::InvalidRows));
}
