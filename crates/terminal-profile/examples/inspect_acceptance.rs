//! Read a deployment record for this machine. The inventory IDs are separate inputs.
use std::{env, fs, process::ExitCode, time::SystemTime};
use terminal_profile::{
    DeployedTerminal, Deployment, NativeTerminal, ProbePolicy, ServiceTerminalStatus,
    TerminalAcceptance, TerminalPlatform,
};

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let [org_id, device_id, deployment_id, path] = args.as_slice() else {
        eprintln!("用法  inspect_acceptance <组织 ID> <设备 ID> <部署 ID> <验收记录.json>");
        return ExitCode::FAILURE;
    };
    let platform = NativeTerminal::detect(ProbePolicy::Enabled);
    let current = Deployment {
        org_id: org_id.clone(),
        device_id: device_id.clone(),
        deployment_id: deployment_id.clone(),
        target: platform.target(),
    };
    let record = match fs::read(path)
        .map_err(|err| err.to_string())
        .and_then(|bytes| TerminalAcceptance::from_json(&bytes).map_err(|err| err.to_string()))
    {
        Ok(record) => record,
        Err(err) => {
            eprintln!("后台终端能力 未验证（无法读取验收记录，{err}）");
            return ExitCode::FAILURE;
        }
    };
    let view = DeployedTerminal {
        platform: &platform,
        current: &current,
        acceptance: Some(&record),
    };
    let result = view.assessment_at(SystemTime::now());
    let label = match result.unwrap_or_default() {
        ServiceTerminalStatus::Available => "可用",
        ServiceTerminalStatus::Unavailable => "不可用",
        ServiceTerminalStatus::Unverified => "未验证",
    };
    println!(
        "平台 {:?}  本地控制台 {:?}  后台终端能力 {label}",
        view.target(),
        view.probe()
    );
    if let Err(issue) = result {
        println!("验收记录未采信（{issue:?}）");
    }
    ExitCode::SUCCESS
}
