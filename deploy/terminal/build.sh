#!/usr/bin/env bash
# Offline bundle for a single x86_64 Linux pilot. No credentials in the image.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:-target/gw}
mkdir -p "$out"/assets
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
fetch() {
  curl --fail --silent --show-error --proto '=https' --proto-redir '=https' \
    --location --retry 2 "$1" -o "$build/$2"
  (cd "$build" && printf '%s  %s\n' "$3" "$2" | sha256sum --check --strict)
}
fetch https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.x86_64 ttyd \
  8a217c968aba172e0dbf3f34447218dc015bc4d5e59bf51db2f2cd12b7be4f55
fetch https://raw.githubusercontent.com/tsl0922/ttyd/1.7.7/LICENSE ttyd.LICENSE \
  8b7e100f8311cb428c57609164d93099bada2599f948359045d1ac876a7a625b
fetch https://registry.npmjs.org/@xterm/xterm/-/xterm-6.0.0.tgz xterm.tgz \
  908e66e04af6c8dc6b00dd3b54de088e2e81e5ed866284fd6c2fb3c2d1c7a3f6
mv "$build/ttyd.LICENSE" "$out/"
for f in LICENSE lib/xterm.js css/xterm.css; do
  tar -xzOf "$build/xterm.tgz" "package/$f" >"$out/assets/${f##*/}"
done
rm "$build/xterm.tgz"
cp deploy/terminal/Dockerfile "$build/"
image=remote-ops-trial:ttyd177-r2
docker build --platform linux/amd64 --network none --tag "$image" "$build"
docker image save "$image" | gzip -n >"$out/trial2.tgz"
