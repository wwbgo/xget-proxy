#!/usr/bin/env bash
set -euo pipefail
directory=${1:?usage: verify-linux-checksums.sh RELEASE_DIR VERSION}
version=${2:?usage: verify-linux-checksums.sh RELEASE_DIR VERSION}
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || exit 2
cd -- "$directory"
deb="xget-proxy-$version-ubuntu-amd64.deb"
archive="xget-proxy-$version-linux-amd64.tar.gz"
manifest=SHA256SUMS-linux-amd64.txt
for file in "$deb" "$archive" "$manifest"; do
  [[ -s "$file" ]] || { printf 'Missing or empty artifact: %s\n' "$file" >&2; exit 1; }
done
expected=$(sha256sum -b -- "$deb" "$archive" | LC_ALL=C sort)
actual=$(LC_ALL=C awk 'substr($0, 65, 2) == "  " { $0 = substr($0, 1, 64) " *" substr($0, 67) } { print }' "$manifest" | LC_ALL=C sort)
[[ "$actual" == "$expected" ]] || { echo "Incorrect Linux checksum manifest" >&2; exit 1; }
printf 'Verified SHA-256 for %s and %s\n' "$deb" "$archive"
