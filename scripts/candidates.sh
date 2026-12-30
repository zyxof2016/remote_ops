#!/usr/bin/env bash
# No production credentials or signing material on the build host.
set -euo pipefail
cd "$(dirname "$0")/.."
output=${1:?usage: bash scripts/candidates.sh NEW_DIRECTORY}
mkdir -m 700 -- "$output"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
# Keep the installer's HTTP/TLS feature set out of the long-running Agent.
for package in ops-agent ops-enroll; do
    cargo build --release --locked -p "$package" --target x86_64-unknown-linux-gnu \
        --target aarch64-unknown-linux-gnu --target x86_64-pc-windows-gnu
done
cargo build --release --locked -p ops-server
for arch in linux_x86_64 linux_arm64 windows_x86_64; do
    python3 scripts/distribute.py pack "$arch" "$output/$arch"
done
mkdir -m 700 "$output/server"
install -m 755 target/release/ops-server "$output/server/ops-server"
python3 -B scripts/console_bundle.py "$output/server/ops-server" "$output/server/console.js"
chmod 644 "$output/server/console.js"
mkdir -p "$output/server/deploy/ha"
install -m 644 deploy/console-script.conf "$output/server/deploy/"
mkdir "$output/server/lifecycle"
install -m 644 deploy/lifecycle/{update.conf.example,device.conf,device.acl,bridge.acl,remote-ops-*.service,remote-ops-*.timer,remote-ops-*.path,apply_host.py,legacy_connection.sh} "$output/server/lifecycle/"
mkdir "$output/server/enrollment"
install -m 644 deploy/enrollment/{activation-location.conf,agent.acl,install.cmd,install.ps1,install.sh,issuer.py,public-listener.conf,remote-ops-issuer.socket,remote-ops-issuer@.service,stream.conf} "$output/server/enrollment/"
if [[ -n "${OPS_PUBLIC_ORIGIN:-}" ]]; then
    python3 -B scripts/enrollment_bundle.py "$OPS_PUBLIC_ORIGIN" "${OPS_DEVICE_PORT:-28883}" "$output/server/installers"
fi
install -m 644 deploy/{ops-agent.service,ops-server.service,ops-maintenance.service,ops-maintenance.timer,server.env.example,agent.env.example,windows-agent.env.example,platform-alerts.yml,oidc.example.json,rotation.example.json} "$output/server/deploy/"
install -m 644 deploy/ha/{haproxy.cfg,mosquitto.conf} "$output/server/deploy/ha/"
install -m 644 docs/AGENT_ENROLLMENT.md docs/FIELD_GUIDE.md docs/CONSOLE_ADMIN.md docs/MAINTENANCE_SESSIONS.md docs/P0_WORKFLOW.md docs/AGENT_AUTO_UPDATE.md deploy/console-grants.sql deploy/workflow-grants.sql deploy/console-login.sql deploy/console-organizations.sql deploy/console-patrol.sql deploy/console-duty.sql deploy/console-notifications.sql deploy/console-platform.sql deploy/console-mfa.sql scripts/{ops,database,backup_seal,authority,distribute,stage_server,portable,receive_document}.py "$output/server/"
(
    cd "$output"
    find server linux_x86_64 linux_arm64 windows_x86_64 -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
    sha256sum -c SHA256SUMS
)
