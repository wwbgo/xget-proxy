#!/usr/bin/env bash
set -euo pipefail
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
artifacts=$(cd -- "${1:?usage: smoke-linux.sh ARTIFACT_DIR VERSION}" && pwd)
version=${2:?usage: smoke-linux.sh ARTIFACT_DIR VERSION}
bash "$scripts/verify-linux-checksums.sh" "$artifacts" "$version"
deb="$artifacts/xget-proxy-$version-ubuntu-amd64.deb"
portable="xget-proxy-$version-linux-amd64"
archive="$artifacts/$portable.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
[[ "$(dpkg-deb -f "$deb" Package)" == xget-proxy ]]
[[ "$(dpkg-deb -f "$deb" Version)" == "$version" ]]
[[ "$(dpkg-deb -f "$deb" Architecture)" == amd64 ]]
deps=$(dpkg-deb -f "$deb" Depends)
for dependency in libgtk-3-0t64 libwebkit2gtk-4.1-0 libayatana-appindicator3-1 libxdo3 gsettings-desktop-schemas pkexec; do
  [[ ", $deps, " == *", $dependency, "* ]] || { echo "Missing dependency: $dependency" >&2; exit 1; }
done
dpkg-deb -e "$deb" "$tmp/control"
for script in preinst postinst prerm postrm config; do
  [[ ! -e "$tmp/control/$script" ]]
done
dpkg-deb -x "$deb" "$tmp/deb"
[[ ! -e "$tmp/deb/etc" ]]
desktop="$tmp/deb/usr/share/applications/xget-proxy.desktop"
desktop-file-validate "$desktop"
grep -Fxq 'Exec=/usr/bin/xget-proxy-gui' "$desktop"
test -s "$tmp/deb/usr/share/icons/hicolor/256x256/apps/xget-proxy.png"
mkdir "$tmp/portable" "$tmp/home"
tar -xzf "$archive" -C "$tmp/portable"
export HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/home/config" XDG_DATA_HOME="$tmp/home/data"
for bin in xget-proxy xget-proxy-gui; do
  for file in "$tmp/deb/usr/bin/$bin" "$tmp/portable/$portable/$bin"; do
    [[ -x "$file" ]]
    [[ "$("$file" --version)" == *" $version" ]]
  done
done
for file in README.md xget-proxy.example.toml RUNTIME-DEPENDENCIES.txt; do
  test -s "$tmp/portable/$portable/$file"
done
echo 'Ubuntu package smoke checks passed'
