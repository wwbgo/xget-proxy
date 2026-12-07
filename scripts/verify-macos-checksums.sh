#!/usr/bin/env bash
set -euo pipefail

out=${1:?usage: verify-macos-checksums.sh RELEASE_DIR VERSION}
version=${2:?usage: verify-macos-checksums.sh RELEASE_DIR VERSION}
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || {
  echo 'Invalid macOS artifact version' >&2
  exit 1
}
name="xget-proxy-$version-macos-arm64"
manifest=SHA256SUMS-macos-arm64.txt
files=("$name.dmg" "$name-cli.tar.gz")
cd "$out"
for file in "$manifest" "${files[@]}"; do
  [[ -s "$file" ]] || { printf 'Missing or empty macOS artifact: %s\n' "$file" >&2; exit 1; }
done

if command -v sha256sum >/dev/null 2>&1; then
  sha256=(sha256sum)
else
  sha256=(shasum -a 256)
fi
# Both checksum tools support binary mode. Normalize the standard text-mode
# separator before comparing the complete set of entries.
expected=$("${sha256[@]}" -b "${files[@]}" | LC_ALL=C sort)
actual=$(LC_ALL=C awk 'substr($0, 65, 2) == "  " { $0 = substr($0, 1, 64) " *" substr($0, 67) } { print }' "$manifest" | LC_ALL=C sort)
if [[ "$actual" != "$expected" ]]; then
  printf '%s must contain exactly the matching SHA-256 digests for %s and %s\n' \
    "$manifest" "${files[@]}" >&2
  exit 1
fi
printf 'Verified SHA-256 for %s and %s\n' "${files[@]}"
