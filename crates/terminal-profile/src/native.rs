use crate::{PlatformReport, Probe, Target, TerminalPlatform, Viewport};

/// Local permission to inspect standard streams. This does not authorize a session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ProbePolicy {
    #[default]
    Disabled,
    Enabled,
}

/// One read-only observation of the process's existing console.
///
/// A missing console yields [`crate::Unavailable::ConsoleNotDetected`] from
/// [`TerminalPlatform::capabilities`]. The service terminal remains unverified.
/// Collect a new snapshot after a change of policy or display size.
///
/// ```
/// use terminal_profile::{NativeTerminal, ProbePolicy, TerminalPlatform, Unavailable};
///
/// let snapshot = NativeTerminal::detect(ProbePolicy::Disabled);
/// assert_eq!(snapshot.capabilities(), Err(Unavailable::DisabledByPolicy));
/// assert!(snapshot.viewport().is_none());
/// ```
#[derive(Debug, Clone, Copy)]
pub struct NativeTerminal {
    report: PlatformReport,
    viewport: Option<Viewport>,
}

enum Observation {
    Detached,
    Attached(Option<(u16, u16)>),
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn observe() -> Observation {
    use std::io::{self, IsTerminal};
    use terminal_size::{terminal_size_of, Height, Width};

    let stdout = io::stdout();
    if !io::stdin().is_terminal() || !stdout.is_terminal() {
        return Observation::Detached;
    }
    // Query stdout explicitly. Falling back to stderr could report another window.
    let size = terminal_size_of(stdout).map(|(Width(cols), Height(rows))| (cols, rows));
    Observation::Attached(size)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn observe() -> Observation {
    Observation::Detached
}

impl NativeTerminal {
    pub fn detect(policy: ProbePolicy) -> Self {
        Self::inspect(Target::current(), policy, observe)
    }

    fn inspect(target: Target, policy: ProbePolicy, read: impl FnOnce() -> Observation) -> Self {
        let without_size = |probe| Self {
            report: PlatformReport { target, probe },
            viewport: None,
        };
        if policy == ProbePolicy::Disabled {
            return without_size(Probe::DisabledByPolicy);
        }
        let Some(max_axis) = target.max_axis() else {
            return without_size(Probe::Unverified);
        };
        let (columns, rows) = match read() {
            Observation::Detached => return without_size(Probe::Unavailable),
            Observation::Attached(None) => return without_size(Probe::Unverified),
            Observation::Attached(Some(size)) => size,
        };
        let Ok(size) = Viewport::checked(columns.into(), rows.into(), max_axis) else {
            return without_size(Probe::Unverified);
        };
        Self {
            report: PlatformReport {
                target,
                probe: Probe::Verified { resizable: false },
            },
            viewport: Some(size),
        }
    }
}

impl TerminalPlatform for NativeTerminal {
    fn target(&self) -> Target {
        self.report.target
    }

    fn probe(&self) -> Probe {
        self.report.probe
    }

    fn viewport(&self) -> Option<Viewport> {
        self.viewport
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Unavailable;

    #[test]
    fn disabled_or_unsupported_skips_os_access() {
        let skip = || panic!("unexpected standard stream access");
        let disabled = NativeTerminal::inspect(Target::LinuxArm64, ProbePolicy::default(), skip);
        assert_eq!(disabled.capabilities(), Err(Unavailable::DisabledByPolicy));
        assert_eq!(disabled.viewport(), None);
        let unsupported = NativeTerminal::inspect(Target::Unsupported, ProbePolicy::Enabled, skip);
        assert_eq!(
            unsupported.capabilities(),
            Err(Unavailable::UnsupportedTarget)
        );
        assert_eq!(unsupported.viewport(), None);
    }

    #[test]
    fn unattached_and_unknown_size_are_distinct() {
        let inspect = |observation| {
            NativeTerminal::inspect(Target::LinuxX86_64, ProbePolicy::Enabled, || observation)
        };
        let detached = inspect(Observation::Detached);
        assert_eq!(
            detached.capabilities(),
            Err(Unavailable::ConsoleNotDetected)
        );
        assert_eq!(detached.viewport(), None);
        for size in [None, Some((0, 24)), Some((80, 0))] {
            let unknown = inspect(Observation::Attached(size));
            assert_eq!(unknown.capabilities(), Err(Unavailable::Unverified));
            assert_eq!(unknown.viewport(), None);
        }
    }

    #[test]
    fn dimensions_are_checked_by_the_platform_and_never_grant_resize() {
        for target in [
            Target::LinuxX86_64,
            Target::LinuxArm64,
            Target::WindowsX86_64,
        ] {
            let current = NativeTerminal::inspect(target, ProbePolicy::Enabled, || {
                Observation::Attached(Some((120, 32)))
            });
            let platform: &dyn TerminalPlatform = &current;
            assert_eq!(platform.target(), target);
            let caps = platform.capabilities().unwrap();
            assert!(!caps.resizable);
            assert_eq!(platform.viewport(), Some(caps.check_size(120, 32).unwrap()));
        }
        let invalid = NativeTerminal::inspect(Target::WindowsX86_64, ProbePolicy::Enabled, || {
            Observation::Attached(Some((32768, 1)))
        });
        assert_eq!(invalid.probe(), Probe::Unverified);
        assert_eq!(invalid.viewport(), None);
    }
}
