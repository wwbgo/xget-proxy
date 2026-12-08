#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
version=0.0.1
deb="xget-proxy-$version-ubuntu-amd64.deb"
portable="xget-proxy-$version-linux-amd64"
mkdir -p stage/DEBIAN "$portable"
awk -v version="$version" '{ gsub(/@VERSION@/, version); print }' "$root/packaging/linux/control" > stage/DEBIAN/control
install -Dm0644 "$root/packaging/linux/xget-proxy.desktop" stage/usr/share/applications/xget-proxy.desktop
icon=stage/usr/share/icons/hicolor/256x256/apps/xget-proxy.png
install -Dm0644 "$root/packaging/linux/xget-proxy.png" "$icon"
for bin in xget-proxy xget-proxy-gui; do
  printf '#!/bin/sh\nprintf "fixture %s\\n"\n' "$version" > "$portable/$bin"
  chmod +x "$portable/$bin"
  install -Dm0755 "$portable/$bin" "stage/usr/bin/$bin"
done
install -m0644 "$root/README.md" "$root/xget-proxy.example.toml" "$root/packaging/linux/RUNTIME-DEPENDENCIES.txt" "$portable/"
smoke() {
  dpkg-deb --root-owner-group --build stage "$deb" >/dev/null
  tar -czf "$portable.tar.gz" "$portable"
  sha256sum -b -- "$deb" "$portable.tar.gz" > SHA256SUMS-linux-amd64.txt
  bash "$root/scripts/smoke-linux.sh" "$dir" "$version"
}
expect_rejection() {
  if smoke; then
    echo "Smoke unexpectedly accepted $1" >&2
    exit 1
  fi
}
smoke
rm "$icon"
expect_rejection 'missing icon'
install -m0644 "$root/packaging/linux/xget-proxy.png" "$icon"
printf '#!/bin/sh\nexit 123\n' > stage/DEBIAN/postinst
chmod +x stage/DEBIAN/postinst
expect_rejection 'unexpected maintainer script'
rm stage/DEBIAN/postinst "$portable/README.md"
expect_rejection 'missing portable documentation'
echo 'Linux package fixture tests passed'
