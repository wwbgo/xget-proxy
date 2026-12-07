#!/usr/bin/env bash
set -euo pipefail

verify="$(dirname "$0")/verify-macos-checksums.sh"
version=1.2.3
name="xget-proxy-$version-macos-arm64"
dmg="$name.dmg"
cli="$name-cli.tar.gz"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
manifest="$scratch/SHA256SUMS-macos-arm64.txt"

# Both fixtures initially contain a single lowercase 'a'.
hash=ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb
printf a > "$scratch/$dmg"
printf a > "$scratch/$cli"
entry() { printf '%s  %s\n' "$hash" "$1"; }
valid_manifest() { { entry "$cli"; entry "$dmg"; } > "$manifest"; }
reject() {
  if bash "$verify" "$scratch" "$version" > "$scratch/verify.log" 2>&1; then
    printf 'Unexpectedly accepted: %s\n' "$1" >&2
    exit 1
  fi
  printf 'Rejected: %s\n' "$1"
}

valid_manifest
bash "$verify" "$scratch" "$version"
printf '%s *%s\n' "$hash" "$dmg" "$hash" "$cli" > "$manifest"
bash "$verify" "$scratch" "$version"
entry "$dmg" > "$manifest"
reject 'missing CLI entry even though the file exists'
{ entry "$dmg"; entry "$cli"; entry "$cli"; } > "$manifest"
reject 'duplicate CLI entry'
printf a > "$scratch/unexpected.txt"
{ entry "$dmg"; entry "$cli"; entry unexpected.txt; } > "$manifest"
reject 'extra valid checksum entry'
{ entry "$dmg"; printf 'not-a-hash  %s\n' "$cli"; } > "$manifest"
reject 'malformed digest'
valid_manifest
printf b > "$scratch/$cli"
reject 'modified CLI archive'
printf a > "$scratch/$cli"
printf b > "$scratch/$dmg"
reject 'modified DMG'
