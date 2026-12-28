#!/usr/bin/env bash
# Fresh, read-only installation. Never replace an existing device identity.
set -euo pipefail
unset CDPATH
umask 077
cd -- "$(dirname -- "$0")"
source_dir=$(pwd -P)
fail() { printf '%s\n' "$1" >&2; exit 1; }
action=fresh
if [[ ${1:-} == --check ]]; then action=check; shift; fi
if [[ ${1:-} == --migrate ]]; then action=migrate; shift; fi
mode=system
if [[ ${1:-} == --server ]]; then mode=server; shift; fi
if [[ ${1:-} == --user ]]; then mode=user; shift; fi
[[ $# == 0 ]] || fail 'Use sudo bash install.sh or bash install.sh --user'
[[ $(uname -s) == Linux && $(uname -m) == '@ARCH@' ]] || fail 'Wrong platform. Download the matching package.'
command -v systemctl >/dev/null || fail 'systemd is required.'
command -v sha256sum >/dev/null || fail 'sha256sum is required.'
[[ ! -L ops-agent && ! -L ops-enroll ]] || fail 'Invalid installer contents.'
printf '%s  %s\n' '@AGENT@' ops-agent '@HELPER@' ops-enroll | sha256sum -c -
chmod +x ops-enroll
./ops-enroll --verify
unit=remote-ops-agent.service
control=(systemctl)
as_agent=()
if [[ $mode == user ]]; then
  [[ $EUID != 0 && "$HOME" =~ ^/[A-Za-z0-9_./-]+$ ]] || fail 'User mode requires a non-root user with a standard home path.'
  dir="$HOME/.local/share/remote-ops-agent"
  units="$HOME/.config/systemd/user"
  owner=$(id -un)
  control+=(--user)
  settings=''
  boot='default.target'
else
  [[ $EUID == 0 ]] || fail 'Run sudo bash install.sh, or bash install.sh --user for a user service.'
  dir=/var/lib/remote-ops-agent
  if [[ $mode == server ]]; then
    [[ -d /data/remote-ops && $(stat -c %u /data/remote-ops) == 0 ]] || fail "Remote Ops host not found."
    dir=/data/remote-ops/agent
    mode=system
  fi
  units=/etc/systemd/system
  owner=remote-ops-agent
  as_agent=(runuser -u "$owner" --)
  settings=$'User=remote-ops-agent\nGroup=remote-ops-agent\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nMemoryMax=128M\nCPUQuota=15%\nNice=8\nReadWritePaths='"$dir/identity/state"
  boot='multi-user.target'
fi
# The transition kit is part of the locally verified installer. The timer never
# receives a path or command from the platform. Reuse the existing identity.
migrate_update() {
  local pin='@UPDATE_PIN@' drop=/etc/systemd/system/remote-ops-agent.service.d
  [[ -n $pin && $EUID == 0 ]] || fail 'This installer has no update pin or requires system privileges.'
  local p
  for p in "$dir" "$dir/identity" "$dir/identity/agent.env" "$dir/ops-agent"; do
    [[ ! -L "$p" && $(stat -c %u "$p") == 0 && -z $(find "$p" -maxdepth 0 -perm /022 -print) ]] || fail 'Untrusted installation ownership.'
  done
  [[ -d $dir/identity/state && ! -L $dir/identity/state && ! -e $dir/update && ! -L $dir/update ]] || fail 'Existing updater or missing identity. No change.'
  [[ $(systemctl show "$unit" -p WorkingDirectory --value) == "$dir" && $(systemctl show "$unit" -p User --value) == remote-ops-agent ]] || fail 'Unexpected monitoring service.'
  systemctl is-active --quiet "$unit" || fail 'Wait for an active service.'
  [[ $(systemctl show remote-ops-update.service -p LoadState --value) == not-found && ! -e $drop/70-update.conf ]] || fail 'Existing maintenance unit.'
  [[ $(df -Pk "$dir" | awk 'END{print $4}') -gt 262144 ]] || fail 'Need at least 256 MiB free.'
  sha256sum "$dir/ops-agent"
  if [[ $action == check ]]; then printf 'Local preflight passed. No change.\n'; return; fi
  install -d -m 0755 "$dir/update" "$drop"
  install -m 0755 "$source_dir/ops-agent" "$dir/update/ops-updater"
  printf '%s  %s\n' '@AGENT@' "$dir/update/ops-updater" | sha256sum -c - --quiet
  printf '%s' "$pin" | base64 -d >"$dir/update/permit.der"
  [[ $(stat -c %s "$dir/update/permit.der") == 44 ]] || fail 'Invalid update key.'
  cat >"$drop/70-update.conf" <<UNIT
[Unit]
Requires=remote-ops-recover.service
After=remote-ops-recover.service
[Service]
EnvironmentFile=-$dir/update/managed.env
UNIT
  for name in recover update; do
    {
      printf '[Unit]\nDescription=Remote Ops %s\nRequiresMountsFor=%s\n' "$name" "$dir"
      [[ $name == recover ]] || printf 'After=network-online.target remote-ops-recover.service\nRequires=remote-ops-recover.service\n'
      cat <<UNIT
[Service]
Type=oneshot
WorkingDirectory=$dir
EnvironmentFile=$dir/identity/agent.env
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
ProtectSystem=strict
ReadWritePaths=$dir
ReadOnlyPaths=$dir/identity
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
UMask=0077
MemoryMax=256M
TimeoutStartSec=34min
UNIT
      if [[ $name == recover ]]; then
        printf 'RemainAfterExit=yes\nExecStart=%s/update/ops-updater --recover-update\n' "$dir"
      else
        printf 'ExecStart=%s/update/ops-updater --update-once\n' "$dir"
      fi
    } >"/etc/systemd/system/remote-ops-$name.service"
  done
  cat >/etc/systemd/system/remote-ops-update.timer <<UNIT
[Unit]
Description=Remote Ops signed update check
[Timer]
OnActiveSec=5s
OnUnitInactiveSec=60s
RandomizedDelaySec=10s
AccuracySec=5s
[Install]
WantedBy=timers.target
UNIT
  chmod 0644 "$drop/70-update.conf" /etc/systemd/system/remote-ops-{recover.service,update.service,update.timer}
  systemctl daemon-reload
  systemctl start remote-ops-recover.service
  systemctl enable --now remote-ops-update.timer
  printf 'Updater installed. Check readiness in the console. Existing service was not restarted.\n'
}
if [[ $action != fresh ]]; then
  [[ $mode == system ]] || fail 'Use a system service for automatic updates.'
  migrate_update
  exit
fi
"${control[@]}" show-environment >/dev/null || fail 'The systemd manager is unavailable.'
for service in ops-agent.service "$unit"; do
  [[ $("${control[@]}" show "$service" -p LoadState --value) == not-found ]] || fail "Existing $service found. Nothing changed."
done
[[ ! -e "$units/$unit" && ! -L "$units/$unit" && ! -L "$dir" ]] || fail 'Existing installation or symlink found.'
if [[ -e "$dir" ]]; then
  [[ -f "$dir/.installing" && ! -L "$dir/.installing" && $(cat "$dir/.installing") == '@ORIGIN@' && $(stat -c %u "$dir") == "$EUID" ]] || fail 'Existing installation found. Refusing to replace it.'
else
  if [[ $mode == system ]]; then
    if getent passwd "$owner" >/dev/null || getent group "$owner" >/dev/null; then fail 'Service account already exists.'; fi
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$owner"
  fi
  mkdir -p -- "$dir"
  echo '@ORIGIN@' > "$dir/.installing"
  chmod 0755 "$dir"
fi
if [[ $mode == system ]]; then
  install -d -m 0700 -o "$owner" -g "$owner" "$dir/identity"
else
  mkdir -p "$dir/identity"; chmod 0700 "$dir/identity"
fi
install -m 0755 "$source_dir/ops-enroll" "$dir/ops-enroll"
install -m 0755 "$source_dir/ops-agent" "$dir/ops-agent"
cd "$dir"
printf '%s  %s\n' '@AGENT@' ops-agent '@HELPER@' ops-enroll | sha256sum -c - --quiet
./ops-agent --version
if [[ ! -f identity/agent.env ]]; then
  printf 'Activation code (hidden, Enter to resume): ' >&2
  IFS= read -r -s code || exit 1
  printf '\n' >&2
  printf '%s\n' "$code" | "${as_agent[@]}" "$dir/ops-enroll" '@ORIGIN@' "$dir/identity" '@VERSION@'
  unset code
fi
rm -- "$dir/ops-enroll"
if [[ $mode == system ]]; then
  chown root:"$owner" identity
  chmod 0750 identity
  for file in agent.env ca.crt client.crt client.key; do
    [[ -f identity/$file && ! -L identity/$file ]] || fail 'Invalid identity files.'
    chown root:"$owner" "identity/$file"; chmod 0640 "identity/$file"
  done
  install -d -m 0700 -o "$owner" -g "$owner" "$dir/identity/state"
else
  mkdir -p identity/state "$units"
fi
cat > "$dir/$unit" <<EOF
[Unit]
Description=Remote Ops read-only metrics agent
After=network.target
RequiresMountsFor=$dir
[Service]
Type=exec
$settings
WorkingDirectory=$dir
EnvironmentFile=$dir/identity/agent.env
ExecStart=$dir/ops-agent
Restart=on-failure
RestartSec=15s
TimeoutStopSec=20s
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=$boot
EOF
install -m 0644 "$dir/$unit" "$units/$unit"
"${control[@]}" daemon-reload
"${control[@]}" enable --now "$unit"
"${control[@]}" is-active "$unit"
rm -- .installing
printf '%s\n' "Check heartbeat and fresh metrics in @ORIGIN@/console"

if [[ $mode == system && -n '@UPDATE_PIN@' ]]; then migrate_update; fi
