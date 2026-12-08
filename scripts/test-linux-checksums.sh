#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
version=0.0.1
deb="xget-proxy-$version-ubuntu-amd64.deb"
tarball="xget-proxy-$version-linux-amd64.tar.gz"
sums=SHA256SUMS-linux-amd64.txt
cd "$dir"
printf 'deb fixture\n' > "$deb"
printf 'archive fixture\n' > "$tarball"
sha256sum -- "$deb" "$tarball" > "$sums"
cp "$sums" good
verify() { bash "$scripts/verify-linux-checksums.sh" "$dir" "$version"; }
reject() {
  if verify >/dev/null 2>&1; then
    echo "Unexpectedly accepted: $1" >&2
    exit 1
  fi
}

verify
head -n 1 good > "$sums"
reject 'missing manifest entry'
printf 'ignored\n' > extra
{ printf '%s\n' "$(<good)"; sha256sum -- extra; } > "$sums"
reject 'extra manifest entry'
{ printf '%s\n' "$(<good)"; head -n 1 good; } > "$sums"
reject 'duplicate manifest entry'
cp good "$sums"
printf 'changed\n' >> "$deb"
reject 'package hash mismatch'
printf 'deb fixture\n' > "$deb"
rm "$tarball"
reject 'missing artifact'
echo 'Linux checksum fixture tests passed'
