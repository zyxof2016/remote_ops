//! Read-only terminal compatibility information. No access grants.
//! [`NativeTerminal`] inspects only the current process's attached terminal.
//! Its presence or absence says nothing about the background service's terminal.
//! [`DeployedTerminal`] adds independent deployment acceptance evidence.
//!
//! A supported target may still lack a verified terminal capability.
//! ```
//! use terminal_profile::{PlatformReport, Probe, ServiceTerminalStatus, Target, TerminalPlatform, Unavailable};
//!
//! let report = PlatformReport { target: Target::LinuxArm64, probe: Probe::Unavailable };
//! assert_eq!(report.capabilities(), Err(Unavailable::ConsoleNotDetected));
//! assert_eq!(report.service_terminal_status(), ServiceTerminalStatus::Unverified);
//! ```
#![forbid(unsafe_code)]

use std::num::NonZeroU16;

mod acceptance;
mod native;
pub use acceptance::{
    AcceptanceIssue, AcceptanceOutcome, DeployedTerminal, Deployment, TerminalAcceptance,
};
pub use native::{NativeTerminal, ProbePolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "acceptance-json", derive(serde::Deserialize))]
#[cfg_attr(feature = "acceptance-json", serde(rename_all = "snake_case"))]
pub enum Target {
    LinuxX86_64,
    LinuxArm64,
    WindowsX86_64,
    Unsupported,
}

impl Target {
    /// The build target of this binary. On the server, use the device's report instead.
    pub fn current() -> Self {
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("linux", "x86_64") => Self::LinuxX86_64,
            ("linux", "aarch64") => Self::LinuxArm64,
            ("windows", "x86_64") => Self::WindowsX86_64,
            _ => Self::Unsupported,
        }
    }

    fn max_axis(self) -> Option<u16> {
        match self {
            Self::LinuxX86_64 | Self::LinuxArm64 => Some(u16::MAX),
            Self::WindowsX86_64 => Some(i16::MAX as u16),
            Self::Unsupported => None,
        }
    }
}

/// Local console observation, independent of service terminal availability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Probe {
    #[default]
    Unverified,
    Unavailable,
    DisabledByPolicy,
    Verified {
        resizable: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    UnsupportedTarget,
    Unverified,
    /// The process standard streams did not identify an interactive console.
    ConsoleNotDetected,
    DisabledByPolicy,
}

impl Unavailable {
    /// Compatibility alias for existing qualified references.
    #[deprecated(note = "Use ConsoleNotDetected for the local console")]
    #[allow(non_upper_case_globals)]
    pub const BackendUnavailable: Self = Self::ConsoleNotDetected;
}

/// Diagnostic status for the service environment, never an access grant.
/// Both conclusive values require evidence independent of the local console.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ServiceTerminalStatus {
    #[default]
    Unverified,
    Available,
    Unavailable,
}

/// The common view used by diagnostics and the management UI.
pub trait TerminalPlatform {
    fn target(&self) -> Target;
    fn probe(&self) -> Probe;

    /// Neither standard streams nor the compilation target establish this status.
    /// Wrap a snapshot in [`DeployedTerminal`] to include deployment acceptance.
    fn service_terminal_status(&self) -> ServiceTerminalStatus {
        ServiceTerminalStatus::Unverified
    }

    /// The observed size in character cells, if present in this snapshot.
    fn viewport(&self) -> Option<Viewport> {
        None
    }

    /// Display capabilities of the attached console only.
    fn capabilities(&self) -> Result<Capabilities, Unavailable> {
        let max_axis = self
            .target()
            .max_axis()
            .ok_or(Unavailable::UnsupportedTarget)?;
        match self.probe() {
            Probe::Unverified => Err(Unavailable::Unverified),
            Probe::Unavailable => Err(Unavailable::ConsoleNotDetected),
            Probe::DisabledByPolicy => Err(Unavailable::DisabledByPolicy),
            Probe::Verified { resizable } => Ok(Capabilities {
                resizable,
                max_axis,
            }),
        }
    }
}

/// Adapts a local diagnostic snapshot. This does not probe or open an OS terminal.
#[derive(Debug, Clone, Copy)]
pub struct PlatformReport {
    pub target: Target,
    pub probe: Probe,
}

impl TerminalPlatform for PlatformReport {
    fn target(&self) -> Target {
        self.target
    }

    fn probe(&self) -> Probe {
        self.probe
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Whether this provider supports changing the size, independent of reading it.
    pub resizable: bool,
    max_axis: u16,
}

/// Dimensions in character cells, independent of font and screen resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Viewport {
    pub columns: NonZeroU16,
    pub rows: NonZeroU16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeError {
    InvalidColumns,
    InvalidRows,
}

impl Capabilities {
    /// Checks numeric representation only. Enforce resource limits separately
    /// before allocating display buffers. A fixed-size display also has a size.
    pub fn check_size(self, columns: i64, rows: i64) -> Result<Viewport, SizeError> {
        Viewport::checked(columns, rows, self.max_axis)
    }
}

impl Viewport {
    fn checked(columns: i64, rows: i64, max_axis: u16) -> Result<Self, SizeError> {
        let axis = |n| {
            u16::try_from(n)
                .ok()
                .filter(|&value| value <= max_axis)
                .and_then(NonZeroU16::new)
        };
        Ok(Viewport {
            columns: axis(columns).ok_or(SizeError::InvalidColumns)?,
            rows: axis(rows).ok_or(SizeError::InvalidRows)?,
        })
    }
}
