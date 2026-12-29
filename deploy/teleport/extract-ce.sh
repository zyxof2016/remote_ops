#!/usr/bin/env bash
# Extract only the two reviewed CE executables. No installer hooks, apt or system service.
set -euo pipefail
umask 077
if [[ $# != 2 || -e $2 ]]; then
  echo "Usage: bash extract-ce.sh TELEPORT_19.1.0_AMD64.deb NEW_DIRECTORY" >&2
  exit 2
fi
# Pinned from the vendor-signed noble stable/v19 Packages index, 2026-12-23.
want=5bdd86fc668bf73117a77edff510d3680a30846a8fe5df4bf026d60611add50a
[[ $(sha256sum < "$1") == "$want  -" ]]
mkdir -m 700 -- "$2"
dpkg-deb --fsys-tarfile "$1" | tar -C "$2" --no-same-owner --strip-components=5 -xf - \
  ./opt/teleport/system/bin/teleport ./opt/teleport/system/bin/tctl
cd "$2"
sha256sum --strict -c - <<'HASHES'
2b09954f002e6f781f21820480406d24153b7380e6a181afd4b4ad501ab73afd  teleport
f54ae013771f5cec7018e4a1de7769ac2b2cfa036989d26d17ef18b2d65acbd8  tctl
HASHES
