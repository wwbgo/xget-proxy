#!/usr/bin/env bash
set -euo pipefail

# Validate both downloads without launching the GUI or editing system settings.
out=${1:?usage: smoke-macos.sh RELEASE_DIR VERSION}
version=${2:?usage: smoke-macos.sh RELEASE_DIR VERSION}
name="xget-proxy-$version-macos-arm64"
dmg="$out/$name.dmg"
cli_archive="$out/$name-cli.tar.gz"
[[ -s "$dmg" && -s "$cli_archive" && -s "$out/SHA256SUMS-macos-arm64.txt" ]] || {
  echo "Missing Apple Silicon DMG, CLI archive, or checksum" >&2
  exit 1
}
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]]
scratch=$(mktemp -d)
mount="$scratch/mount"
mounted=false
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  if [[ "$mounted" == true ]] && ! hdiutil detach "$mount"; then
    echo "Could not detach DMG at $mount" >&2
    return 1
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
bash "$(dirname "$0")/verify-macos-checksums.sh" "$out" "$version"
hdiutil verify "$dmg"
mkdir "$mount" "$scratch/Applications"
hdiutil attach "$dmg" -readonly -nobrowse -mountpoint "$mount"
mounted=true
[[ -L "$mount/Applications" && $(readlink "$mount/Applications") == /Applications ]]
app="$scratch/Applications/xget-proxy.app"
ditto "$mount/xget-proxy.app" "$app"
hdiutil detach "$mount"
mounted=false
tar -xzf "$cli_archive" -C "$scratch"
cli="$scratch/$name-cli/xget-proxy"
gui="$app/Contents/MacOS/xget-proxy-gui"
for bin in "$cli" "$gui"; do
  [[ -x "$bin" && $(lipo -archs "$bin") == arm64 ]]
done
[[ $("$cli" --version) == "xget-proxy $version" ]]
[[ $("$gui" --version) == "xget-proxy-gui $version" ]]
plist="$app/Contents/Info.plist"
plutil -lint "$plist"
[[ $(plutil -extract CFBundleExecutable raw -o - "$plist") == xget-proxy-gui ]]
[[ $(plutil -extract CFBundleIconFile raw -o - "$plist") == xget-proxy.icns ]]
icon="$app/Contents/Resources/xget-proxy.icns"
[[ -s "$icon" ]]
sips -s format png "$icon" --out "$scratch/app-icon.png" > /dev/null
[[ -s "$scratch/app-icon.png" ]]
codesign --verify --strict "$app"

# Verify two real listeners without authorizing or modifying /etc/hosts.
cat > "$scratch/smoke.toml" <<EOF
[proxy]
enabled = false
[transparent]
enabled = true
manage_hosts = false
[ca]
dir = "$scratch/ca"
EOF
"$cli" --config "$scratch/smoke.toml" > "$scratch/proxy.log" 2>&1 &
pid=$!
ready=false
for _ in {1..60}; do
  kill -0 "$pid" 2>/dev/null || break
  if nc -z -w 1 127.0.0.1 443 && nc -z -w 1 127.0.0.1 80; then ready=true; break; fi
  sleep 0.2
done
if [[ "$ready" != true ]]; then
  cat "$scratch/proxy.log" >&2
  exit 1
fi
# An authenticated request is rejected locally, proving the scoped HTTP
# listener actually processed it without requiring Internet access.
code=$(curl --noproxy '*' --silent --show-error --max-time 3 -o /dev/null -w '%{http_code}'   -H 'Host: github.com' -H 'Authorization: fixture' http://127.0.0.1/)
[[ "$code" == 403 ]]
kill -TERM "$pid"
wait "$pid"
pid=''
