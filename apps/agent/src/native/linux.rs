//! Communicate only with the local system bus. Do not spawn systemctl or sudo.
use super::*;

use zbus::{zvariant::OwnedObjectPath, Connection as Bus, Proxy};
const DEST: &str = "org.freedesktop.systemd1";
async fn manager(c: &Bus) -> Result<Proxy<'_>> {
    Ok(Proxy::new(
        c,
        DEST,
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await?)
}
async fn read(c: &Bus, b: &Binding, permissions: bool) -> Result<NativeStatus> {
    let name = b.service.as_str();
    let path: OwnedObjectPath = manager(c).await?.call("LoadUnit", &(name,)).await?;
    let u = Proxy::new(c, DEST, path.clone(), "org.freedesktop.systemd1.Unit").await?;
    ensure!(
        u.get_property::<String>("Id").await? == name,
        "aliases are not permitted"
    );
    let loaded = u.get_property::<String>("LoadState").await?;
    let mode = u.get_property::<String>("UnitFileState").await?;
    let active = u.get_property::<String>("ActiveState").await?;
    let sub = u.get_property::<String>("SubState").await?;
    let svc = Proxy::new(c, DEST, path, "org.freedesktop.systemd1.Service").await?;
    let pid = svc.get_property::<u32>("MainPID").await?;
    let state = match active.as_str() {
        "active" if sub == "running" && pid > 0 => S::Running,
        "active" | "reloading" | "activating" | "deactivating" | "refreshing" => S::Pending,
        "failed" => S::Failed,
        "inactive" => S::Stopped,
        _ => S::Unknown,
    };
    let disabled = loaded != "loaded"
        || mode.starts_with("masked")
        || mode.starts_with("disabled")
        || mode == "bad";
    let pid = (pid != 0).then_some(pid);
    if disabled {
        return Ok(b.status(
            if state == S::Stopped {
                S::Disabled
            } else {
                state
            },
            pid,
            false,
            false,
            Some(R::Disabled),
        ));
    }
    if !permissions || !(b.start || b.restart) {
        return Ok(b.status(state, pid, false, false, None));
    }
    // Reject jobs that may stop other units, including indirect restart propagation.
    let mut cascade = false;
    for property in [
        "RequiredBy",
        "RequisiteOf",
        "BoundBy",
        "ConsistsOf",
        "PropagatesStopTo",
    ] {
        if !u.get_property::<Vec<String>>(property).await?.is_empty() {
            cascade = true;
        }
    }
    for property in ["Conflicts", "ConflictedBy"] {
        if u.get_property::<Vec<String>>(property)
            .await?
            .iter()
            .any(|x| x != "shutdown.target")
        {
            return Ok(b.status(state, pid, false, false, Some(R::Dependency)));
        }
    }
    // polkit only accepts unit/verb details from trusted callers. The local
    // installer checks the agent identity. PID 1 checks it on every actual call.
    let startable = u.get_property::<bool>("CanStart").await?;
    let start = b.start && startable;
    let restart = b.restart && !cascade && startable && u.get_property::<bool>("CanStop").await?;
    let block = if b.restart && cascade {
        Some(R::Dependency)
    } else if b.start && !start || b.restart && !restart {
        Some(R::Denied)
    } else {
        None
    };
    Ok(b.status(state, pid, start, restart, block))
}
pub async fn inspect(b: &Binding, permissions: bool) -> Result<NativeStatus> {
    let bus = Bus::system().await?;
    read(&bus, b, permissions).await
}
pub async fn apply(b: &Binding, restart: bool, until: i64) -> R {
    async fn submit(b: &Binding, restart: bool, until: i64) -> Result<R> {
        let bus = Bus::system().await?;
        let before = read(&bus, b, true).await?;
        let method = if restart {
            if before.state != S::Running || !before.restart {
                return Ok(R::Busy);
            }
            "TryRestartUnit"
        } else {
            if !matches!(before.state, S::Stopped | S::Failed) || !before.start {
                return Ok(R::Busy);
            }
            "StartUnit"
        };
        let mgr = manager(&bus).await?;
        if chrono::Utc::now().timestamp() >= until {
            return Ok(R::Expired);
        }
        // "fail" leaves existing conflicting jobs intact.
        let _job: OwnedObjectPath = match mgr.call(method, &(b.service.as_str(), "fail")).await {
            Ok(path) => path,
            Err(zbus::Error::MethodError(name, _, _)) => {
                return Ok(match name.as_str() {
                    "org.freedesktop.DBus.Error.AccessDenied"
                    | "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired" => R::Denied,
                    "org.freedesktop.systemd1.TransactionIsDestructive" => R::Dependency,
                    "org.freedesktop.DBus.Error.NoReply" | "org.freedesktop.DBus.Error.Timeout" => {
                        R::Uncertain
                    }
                    _ => R::Failed,
                })
            }
            Err(_) => return Ok(R::Uncertain),
        };
        let path: OwnedObjectPath = mgr.call("LoadUnit", &(b.service.as_str(),)).await?;
        loop {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let u = Proxy::new(&bus, DEST, path.clone(), "org.freedesktop.systemd1.Unit").await?;
            let (id, _): (u32, OwnedObjectPath) = u.get_property("Job").await?;
            if id != 0 {
                continue;
            }
            let after = read(&bus, b, false).await?;
            return Ok(match after.state {
                S::Running if !restart => R::Started,
                S::Running if before.pid != after.pid => R::Restarted,
                S::Stopped | S::Failed => R::Failed,
                _ => R::Uncertain,
            });
        }
    }
    submit(b, restart, until).await.unwrap_or(R::Uncertain)
}
