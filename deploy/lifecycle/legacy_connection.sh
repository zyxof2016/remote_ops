#!/usr/bin/env bash
# Transition helper for a single pre-cutover connection on this dedicated loopback listener.
# All inputs are root-owned. Do not select by device name or port alone.
set -euo pipefail
R=/data/remote-ops
cd "$R"
set -a
. etc/pg.env
set +a
PATH=$PATH:/usr/sbin:/sbin
read -r device inode port pid serial < etc/legacy-socket
[[ "$device" =~ ^dev_[a-f0-9]{32}$ && "$inode" =~ ^[0-9]+$ && "$port" =~ ^[0-9]+$ && "$pid" =~ ^[0-9]+$ && "$serial" =~ ^[A-F0-9]+$ ]]
test "$device" = "$(cat etc/legacy-connection)"
filter="( src 127.0.0.1 sport = :28884 and dst 127.0.0.1 dport = :$port )"
while true; do
    sockets=$(ss -Hntoe state established "$filter")
    if [[ "$sockets" != *" ino:$inode "* ]];then
        rm -- etc/legacy-connection
        echo "Pre-cutover session has drained."
        exit 0
    fi
    [[ "$(systemctl show -p MainPID --value remote-ops-mqtt.service)" = "$pid" && "$sockets" == *"remote-ops-mqtt.service"* ]]
    result=$(setpriv --reuid=rops-web --regid=rops-web --clear-groups env LD_LIBRARY_PATH="$LD_LIBRARY_PATH" "$R/deps/usr/lib/postgresql/16/bin/psql" -X -qAt -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U ops_runtime -d remote_ops -c "
        SELECT CASE WHEN c.state IN ('revoked','expired') OR d.state IN ('disabled','quarantined','retired')
            OR c.expires_at<=now() OR c.issuer_serial<>'$serial' THEN 'revoked' ELSE 'active' END
        FROM ops.devices d JOIN ops.device_credentials c USING(org_id,device_id)
        WHERE d.device_id='$device' AND c.identity_epoch=1")
    case "$result" in
        active) sleep 5 ;;
        revoked)
            # New connections are redirected. Recheck the unique old socket immediately before removal.
            ss -Hntoe state established "$filter" | grep -Fq " ino:$inode " || continue
            ss -K -tn state established "$filter" >/dev/null
            sleep 1 ;;
        *) exit 1 ;;
    esac
done
