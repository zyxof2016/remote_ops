use terminal_profile::{
    NativeTerminal, ProbePolicy, ServiceTerminalStatus, TerminalPlatform, Unavailable,
};

fn main() {
    let console = NativeTerminal::detect(ProbePolicy::Enabled);
    let local = match console.capabilities() {
        Ok(_) => "已检测到",
        Err(Unavailable::ConsoleNotDetected) => "未检测到",
        Err(Unavailable::DisabledByPolicy) => "探测已禁用",
        Err(Unavailable::UnsupportedTarget) => "不支持此平台",
        Err(Unavailable::Unverified) => "未验证",
    };
    let service = match console.service_terminal_status() {
        ServiceTerminalStatus::Unverified => "未验证",
        ServiceTerminalStatus::Available => "可用",
        ServiceTerminalStatus::Unavailable => "不可用",
    };
    println!(
        "平台 {:?}  本地控制台 {local}  后台终端能力 {service}",
        console.target()
    );
    if let Some(size) = console.viewport() {
        println!("columns={} rows={}", size.columns, size.rows);
    }
}
