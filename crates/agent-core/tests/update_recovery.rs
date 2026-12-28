//! Protocol experiments only. No downloads, installation, service control or trust decisions.
//! Each event denotes a completed check or durable write. A restart loses volatile state.
use chrono::{DateTime, Utc};
use ops_agent_core::{journal::Journal, Counter};
use ops_protocol::{DeploymentProfile, Health, Origin};
use std::{fs, path::PathBuf};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Original,
    Staged,
    Trial,
    Committed,
    Restoring,
    Restored,
    NeedsHelp,
}

#[derive(Clone, Copy)]
enum Event {
    VerifiedDownload,
    PermitAndRecoveryReady,
    HealthFailure,
    Offline,
    Expired,
    MatchingCommit,
    Restart,
    RestoreComplete,
    RestoreFailed,
}

impl Phase {
    fn next(self, event: Event) -> Self {
        use Event::*;
        use Phase::*;
        match (self, event) {
            (Original, VerifiedDownload) => Staged,
            (Staged, PermitAndRecoveryReady) => Trial,
            (Staged, Expired) => Original,
            (Trial, MatchingCommit) => Committed,
            (Trial, Expired | HealthFailure | Restart) => Restoring,
            (Restoring, RestoreComplete) => Restored,
            (Restoring, RestoreFailed) => NeedsHelp,
            _ => self,
        }
    }
}

#[test]
fn disconnect_does_not_decide_the_result_and_expiry_cannot_reverse_a_durable_commit() {
    use Event::*;
    use Phase::*;
    assert_eq!(Original.next(PermitAndRecoveryReady), Original);
    let staged = Original.next(VerifiedDownload);
    assert_eq!(staged.next(Restart).next(Expired), Original);
    let trial = staged.next(PermitAndRecoveryReady);
    assert_eq!(trial.next(Offline), Trial);
    assert_eq!(trial.next(Offline).next(Expired), Restoring);
    // Commit reached the device, but the reply was lost. Retry the receipt after boot.
    assert_eq!(
        trial
            .next(MatchingCommit)
            .next(Offline)
            .next(Restart)
            .next(Expired),
        Committed
    );
}

#[test]
fn late_success_and_duplicate_switches_never_reopen_a_failed_trial() {
    use Event::*;
    use Phase::*;
    for failure in [HealthFailure, Expired, Restart] {
        let restoring = Trial.next(failure);
        assert_eq!(restoring, Restoring);
        for phase in [
            restoring,
            restoring.next(RestoreComplete),
            restoring.next(RestoreFailed),
        ] {
            assert_eq!(
                phase
                    .next(Restart)
                    .next(MatchingCommit)
                    .next(VerifiedDownload)
                    .next(PermitAndRecoveryReady),
                phase
            );
        }
        assert_eq!(restoring.next(RestoreFailed).next(Restart), NeedsHelp);
    }
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

// Exercise the real Agent deployment checks and SQLite outbox. A new rollback
// deployment must be admissible both before and after the candidate opens SQLite.
#[test]
fn recovery_across_the_journal_commit_boundary_preserves_identity_and_buffered_events() {
    for candidate_opened in [false, true] {
        let dir = Temp(std::env::temp_dir().join(format!("ops-trial-{}", Uuid::new_v4())));
        let time = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        let original = {
            let identity = Counter::open(&dir.0).unwrap();
            let mut journal = Journal::open(&dir.0, "dev", "d0").unwrap();
            let origin = Origin {
                identity_epoch: 1,
                connect_seq: identity.reserve().unwrap(),
                connection_id: "initial".into(),
            };
            journal
                .observe(&origin, "api", Health::Unhealthy, time, false)
                .unwrap();
            journal.pending(true, time).unwrap().unwrap()
        };
        assert!(!original.historical);
        if candidate_opened {
            let identity = Counter::open(&dir.0).unwrap();
            let _candidate = Journal::open_profile(&dir.0, "dev", "d1", Some("d0")).unwrap();
            assert_eq!(identity.reserve().unwrap(), 2);
        }

        // An interrupted trial could leave either d0 or d1 in SQLite.
        let previous = if candidate_opened { "d1" } else { "d0" };
        let wrong = if candidate_opened { "d0" } else { "d1" };
        let recovered = DeploymentProfile {
            device_id: "dev".into(),
            target: "linux_x86_64".into(),
            previous_deployment: previous.into(),
            deployment_id: "d2".into(),
            operation_id: "recover_once".into(),
            agent_version: "0.2.2".into(),
            config_version: 1,
            probe_interval_secs: None,
        };
        recovered.validate("dev", "linux_x86_64", "0.2.2").unwrap();
        let reopen = || {
            Journal::open_profile(
                &dir.0,
                "dev",
                &recovered.deployment_id,
                Some(&recovered.previous_deployment),
            )
        };
        {
            let identity = Counter::open(&dir.0).unwrap();
            assert!(Journal::open_profile(&dir.0, "dev", "d2", Some(wrong)).is_err());
            let journal = reopen().unwrap();
            assert_eq!(
                identity.reserve().unwrap(),
                if candidate_opened { 3 } else { 2 }
            );
            let pending = journal.pending(true, time).unwrap().unwrap();
            assert!(pending.historical);
            assert_eq!(pending.id, original.id);
            assert_eq!(pending.origin(), original.origin());
        }
        // Restart after writing d2 but before the platform received the receipt.
        let restored = reopen().unwrap();
        assert_eq!(restored.count(true).unwrap(), 1);
        drop(restored);
        assert!(Journal::open_profile(&dir.0, "dev", "d1", Some("d0")).is_err());
    }
}
