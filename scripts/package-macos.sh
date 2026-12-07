#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || {
  echo 'Packaging requires a native Apple Silicon Mac.' >&2
  exit 1
}
version=$(awk '/^\[package\]/{package=1;next} /^\[/{package=0} package && /^version = /{split($0, fields, "\"");print fields[2];exit}' Cargo.toml)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]]
if [[ $# -gt 0 && "$1" != "v$version" ]]; then
  echo "Tag $1 does not match Cargo.toml version $version" >&2
  exit 1
fi

export MACOSX_DEPLOYMENT_TARGET=12.0
target=aarch64-apple-darwin
cargo build --locked --release --target "$target" --target-dir target --bins
binaries="target/$target/release"
out="target/release-macos"
name="xget-proxy-$version-macos-arm64"
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
desktop="$staging/desktop"
cli="$staging/$name-cli"
artifacts="$staging/artifacts"
bundle="$desktop/xget-proxy.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources" "$cli" "$artifacts"
install -m 755 "$binaries/xget-proxy" "$cli/xget-proxy"
install -m 755 "$binaries/xget-proxy-gui" "$bundle/Contents/MacOS/xget-proxy-gui"
install -m 644 assets/xget-proxy.icns "$bundle/Contents/Resources/xget-proxy.icns"
cp README.md xget-proxy.example.toml "$cli/"
cat > "$bundle/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>xget-proxy-gui</string>
  <key>CFBundleIdentifier</key><string>io.github.wwbgo.xget-proxy</string>
  <key>CFBundleName</key><string>xget-proxy</string>
  <key>CFBundleIconFile</key><string>xget-proxy.icns</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${version%%[-+]*}</string>
  <key>CFBundleVersion</key><string>${version%%[-+]*}</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
codesign --force --sign - --timestamp=none "$bundle"
ln -s /Applications "$desktop/Applications"
hdiutil create -volname "xget-proxy" -srcfolder "$desktop" -fs HFS+ -format UDZO "$artifacts/$name.dmg"
COPYFILE_DISABLE=1 tar -czf "$artifacts/$name-cli.tar.gz" -C "$staging" "$name-cli"
(cd "$artifacts" && shasum -a 256 "$name.dmg" "$name-cli.tar.gz" > SHA256SUMS-macos-arm64.txt)
bash scripts/smoke-macos.sh "$artifacts" "$version"
mkdir -p "$out"
mv -f "$artifacts/$name.dmg" "$artifacts/$name-cli.tar.gz" "$artifacts/SHA256SUMS-macos-arm64.txt" "$out/"
