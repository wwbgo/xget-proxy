#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 && "$(dpkg --print-architecture)" == amd64 ]] || {
  echo 'Linux packaging requires Ubuntu amd64' >&2; exit 1;
}
version=$(awk -F'"' '/^version = "/ { print $2; exit }' Cargo.toml)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || {
  echo 'Invalid package version' >&2; exit 1;
}
[[ $# == 0 || "$1" == "v$version" ]] || { echo "Tag must be v$version" >&2; exit 1; }
target=x86_64-unknown-linux-gnu
export CARGO_TARGET_DIR="$root/target"
cargo build --locked --release --target "$target" --bins
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
out="$root/target/release-linux"
mkdir -p -- "$out"
deb="$stage/deb"
portable="xget-proxy-$version-linux-amd64"
mkdir -p -- "$deb/DEBIAN" "$stage/$portable"
awk -v version="$version" '{ gsub(/@VERSION@/, version); print }' packaging/linux/control > "$deb/DEBIAN/control"
for bin in xget-proxy xget-proxy-gui; do
  install -Dm0755 "target/$target/release/$bin" "$deb/usr/bin/$bin"
  install -Dm0755 "target/$target/release/$bin" "$stage/$portable/$bin"
done
install -Dm0644 packaging/linux/xget-proxy.desktop "$deb/usr/share/applications/xget-proxy.desktop"
install -Dm0644 packaging/linux/xget-proxy.png "$deb/usr/share/icons/hicolor/256x256/apps/xget-proxy.png"
install -Dm0644 README.md "$deb/usr/share/doc/xget-proxy/README.md"
install -Dm0644 xget-proxy.example.toml "$deb/usr/share/doc/xget-proxy/xget-proxy.example.toml"
install -m0644 README.md xget-proxy.example.toml packaging/linux/RUNTIME-DEPENDENCIES.txt "$stage/$portable/"
deb_name="xget-proxy-$version-ubuntu-amd64.deb"
archive="$portable.tar.gz"
dpkg-deb --root-owner-group --build "$deb" "$stage/$deb_name"
tar -C "$stage" --owner=0 --group=0 --numeric-owner -czf "$stage/$archive" "$portable"
(
  cd "$stage"
  sha256sum -b -- "$deb_name" "$archive" > SHA256SUMS-linux-amd64.txt
)
bash scripts/smoke-linux.sh "$stage" "$version"
mv -- "$stage/$deb_name" "$stage/$archive" "$stage/SHA256SUMS-linux-amd64.txt" "$out/"
