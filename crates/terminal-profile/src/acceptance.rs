use crate::{
    Capabilities, Probe, ServiceTerminalStatus, Target, TerminalPlatform, Unavailable, Viewport,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Inventory identity. Use a new deployment ID whenever the service environment changes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "acceptance-json", derive(serde::Deserialize))]
#[cfg_attr(feature = "acceptance-json", serde(deny_unknown_fields))]
pub struct Deployment {
    pub org_id: String,
    pub device_id: String,
    pub deployment_id: String,
    pub target: Target,
}

/// Outcome of the service terminal check only. An incomplete test is inconclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "acceptance-json", derive(serde::Deserialize))]
#[cfg_attr(feature = "acceptance-json", serde(rename_all = "snake_case"))]
pub enum AcceptanceOutcome {
    Passed,
    Failed,
    Inconclusive,
}

/// One deployment acceptance record. Timestamps are UTC Unix seconds.
/// The caller is responsible for authenticating the source of this record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "acceptance-json", derive(serde::Deserialize))]
#[cfg_attr(feature = "acceptance-json", serde(deny_unknown_fields))]
pub struct TerminalAcceptance {
    pub deployment: Deployment,
    pub terminal_result: AcceptanceOutcome,
    pub checked_at: u64,
    pub expires_at: u64,
}

#[cfg(feature = "acceptance-json")]
impl TerminalAcceptance {
    /// Parse the record only. Its applicability is checked by [`DeployedTerminal`].
    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

/// Why no conclusive diagnostic can be displayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceIssue {
    Missing,
    InvalidIdentity,
    UnsupportedTarget,
    DeploymentMismatch,
    InvalidTimeRange,
    NotYetValid,
    Expired,
    Inconclusive,
}

/// Read-only view over a platform snapshot and the latest trusted acceptance.
/// Supply the current deployment independently from inventory. Refresh both
/// references after deployment, reassessment or withdrawal of the record.
pub struct DeployedTerminal<'a, P: ?Sized> {
    pub platform: &'a P,
    pub current: &'a Deployment,
    pub acceptance: Option<&'a TerminalAcceptance>,
}

impl<P: TerminalPlatform + ?Sized> DeployedTerminal<'_, P> {
    /// Evaluate a point in time without caching the result. Every error maps
    /// to `Unverified` in [`TerminalPlatform::service_terminal_status`].
    pub fn assessment_at(&self, now: SystemTime) -> Result<ServiceTerminalStatus, AcceptanceIssue> {
        let record = self.acceptance.ok_or(AcceptanceIssue::Missing)?;
        let current = self.current;
        let target = self.platform.target();
        if current.target == Target::Unsupported || target == Target::Unsupported {
            return Err(AcceptanceIssue::UnsupportedTarget);
        }
        if current.org_id.trim().is_empty()
            || current.device_id.trim().is_empty()
            || current.deployment_id.trim().is_empty()
        {
            return Err(AcceptanceIssue::InvalidIdentity);
        }
        if &record.deployment != current || target != current.target {
            return Err(AcceptanceIssue::DeploymentMismatch);
        }
        if record.checked_at >= record.expires_at {
            return Err(AcceptanceIssue::InvalidTimeRange);
        }
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AcceptanceIssue::NotYetValid)?
            .as_secs();
        if now < record.checked_at {
            return Err(AcceptanceIssue::NotYetValid);
        }
        if now >= record.expires_at {
            return Err(AcceptanceIssue::Expired);
        }
        match record.terminal_result {
            AcceptanceOutcome::Passed => Ok(ServiceTerminalStatus::Available),
            AcceptanceOutcome::Failed => Ok(ServiceTerminalStatus::Unavailable),
            AcceptanceOutcome::Inconclusive => Err(AcceptanceIssue::Inconclusive),
        }
    }
}

impl<P: TerminalPlatform + ?Sized> TerminalPlatform for DeployedTerminal<'_, P> {
    fn target(&self) -> Target {
        self.platform.target()
    }

    fn probe(&self) -> Probe {
        self.platform.probe()
    }

    fn viewport(&self) -> Option<Viewport> {
        self.platform.viewport()
    }

    fn capabilities(&self) -> Result<Capabilities, Unavailable> {
        self.platform.capabilities()
    }

    fn service_terminal_status(&self) -> ServiceTerminalStatus {
        self.assessment_at(SystemTime::now()).unwrap_or_default()
    }
}
