//! Windows SCM entry point for the same read-only collector.
use std::{ffi::OsString, time::Duration};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
const NAME: &str = "RemoteOpsAgent";
define_windows_service!(entry, service_main);
pub fn dispatch() -> anyhow::Result<()> {
    service_dispatcher::start(NAME, entry)?;
    Ok(())
}

fn service_main(_: Vec<OsString>) {
    let (stop, mut wait) = tokio::sync::mpsc::channel(1);
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.try_send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(NAME, handler) else {
        return;
    };
    let report = |state, code| {
        let pending = matches!(
            state,
            ServiceState::StartPending | ServiceState::StopPending
        );
        handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                Duration::from_secs(20)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
    };
    let result = (|| -> anyhow::Result<()> {
        report(ServiceState::StartPending, 0)?;
        super::runtime()?.block_on(super::run(
            async {
                wait.recv().await;
                let _ = report(ServiceState::StopPending, 0);
            },
            || {
                report(ServiceState::Running, 0)?;
                Ok(())
            },
        ))
    })();
    let _ = report(ServiceState::Stopped, if result.is_ok() { 0 } else { 1 });
}
