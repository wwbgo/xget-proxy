#!/usr/bin/env bash
set -euo pipefail

# Validate the archive without launching the GUI or editing system settings.
out=${1:?usage: smoke-macos.sh RELEASE_DIR VERSION}
version=${2:?usage: smoke-macos.sh RELEASE_DIR VERSION}
name="xget-proxy-$version-macos-arm64"
[[ -s "$out/$name.tar.gz" && -s "$out/SHA256SUMS-macos-arm64.txt" ]] || {
  echo "Missing Apple Silicon archive or checksum" >&2
  exit 1
}
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]]
scratch=$(mktemp -d)
pid=''
cleanup() {
  if [[ -n "$pid" ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
(cd "$out" && shasum -a 256 -c SHA256SUMS-macos-arm64.txt)
tar -xzf "$out/$name.tar.gz" -C "$scratch"
cli="$scratch/$name/xget-proxy"
app="$scratch/$name/xget-proxy.app"
gui="$app/Contents/MacOS/xget-proxy-gui"
for bin in "$cli" "$gui"; do
  [[ -x "$bin" && $(lipo -archs "$bin") == arm64 ]]
done
[[ $("$cli" --version) == "xget-proxy $version" ]]
[[ $("$gui" --version) == "xget-proxy-gui $version" ]]
plutil -lint "$app/Contents/Info.plist"
[[ $(plutil -extract CFBundleExecutable raw -o - "$app/Contents/Info.plist") == xget-proxy-gui ]]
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
