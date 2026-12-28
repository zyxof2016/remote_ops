//! Use only local SCM handles. Windows rejects STOP with running dependents.
use super::*;
use windows_service::{
    service::{
        ServiceAccess as Access, ServiceControlAccept, ServiceStartType, ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};

fn manager() -> windows_service::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
}
fn read(b: &Binding, permissions: bool) -> Result<NativeStatus> {
    let m = manager()?;
    let svc = m.open_service(&b.service, Access::QUERY_STATUS | Access::QUERY_CONFIG)?;
    let config = svc.query_config()?;
    let status = svc.query_status()?;
    ensure!(
        status.service_type.contains(ServiceType::OWN_PROCESS),
        "requires an independent service"
    );
    let state = match status.current_state {
        ServiceState::Running => S::Running,
        ServiceState::Stopped => S::Stopped,
        _ => S::Pending,
    };
    if config.start_type == ServiceStartType::Disabled {
        return Ok(b.status(
            if state == S::Stopped {
                S::Disabled
            } else {
                state
            },
            status.process_id,
            false,
            false,
            Some(R::Disabled),
        ));
    }
    let start = permissions && b.start && m.open_service(&b.service, Access::START).is_ok();
    let restart = permissions
        && b.restart
        && m.open_service(&b.service, Access::START | Access::STOP)
            .is_ok()
        && (state != S::Running
            || status
                .controls_accepted
                .contains(ServiceControlAccept::STOP));
    let blocked =
        (permissions && (b.start && !start || b.restart && !restart)).then_some(R::Denied);
    Ok(b.status(
        state,
        status.process_id.filter(|v| *v != 0),
        start,
        restart,
        blocked,
    ))
}
pub async fn inspect(b: &Binding, permissions: bool) -> Result<NativeStatus> {
    let b = b.clone();
    tokio::task::spawn_blocking(move || read(&b, permissions)).await?
}
fn error(e: windows_service::Error) -> R {
    match e {
        windows_service::Error::Winapi(x) => match x.raw_os_error() {
            Some(5) => R::Denied,
            Some(1051) => R::Dependency,
            Some(1058) => R::Disabled,
            Some(1053) => R::Uncertain,
            _ => R::Failed,
        },
        _ => R::Uncertain,
    }
}
pub async fn apply(b: &Binding, restart: bool, until: i64) -> R {
    let b = b.clone();
    tokio::task::spawn_blocking(move || {
        let Ok(m) = manager() else {
            return R::Unavailable;
        };
        let mut rights = Access::START | Access::QUERY_STATUS | Access::QUERY_CONFIG;
        if restart {
            rights |= Access::STOP;
        }
        let Ok(svc) = m.open_service(&b.service, rights) else {
            return R::Denied;
        };
        let Ok(cfg) = svc.query_config() else {
            return R::Denied;
        };
        if cfg.start_type == ServiceStartType::Disabled {
            return R::Disabled;
        }
        let Ok(status) = svc.query_status() else {
            return R::Unavailable;
        };
        if !status.service_type.contains(ServiceType::OWN_PROCESS) {
            return R::Denied;
        }
        if chrono::Utc::now().timestamp() >= until {
            return R::Expired;
        }
        let began = Instant::now();
        if restart {
            if status.current_state != ServiceState::Running
                || !status
                    .controls_accepted
                    .contains(ServiceControlAccept::STOP)
            {
                return R::Busy;
            }
            if let Err(e) = svc.stop() {
                return error(e);
            }
            loop {
                let Ok(s) = svc.query_status() else {
                    return R::Uncertain;
                };
                if s.current_state == ServiceState::Stopped {
                    break;
                }
                if began.elapsed() > Duration::from_secs(14) {
                    return R::Uncertain;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        } else if status.current_state != ServiceState::Stopped {
            return R::Busy;
        }
        // Once STOP succeeds the authorized restart must finish its START step.
        if !restart && chrono::Utc::now().timestamp() >= until {
            return R::Expired;
        }
        if let Err(e) = svc.start::<&str>(&[]) {
            return error(e);
        }
        loop {
            match svc.query_status().map(|x| x.current_state) {
                Ok(ServiceState::Running) => {
                    return if restart { R::Restarted } else { R::Started }
                }
                Ok(ServiceState::Stopped) => return R::Failed,
                Err(_) => return R::Uncertain,
                _ => {}
            }
            if began.elapsed() > Duration::from_secs(30) {
                return R::Uncertain;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    })
    .await
    .unwrap_or(R::Uncertain)
}
