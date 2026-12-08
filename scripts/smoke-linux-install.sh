#!/usr/bin/env bash
set -euo pipefail
deb=$(realpath -- "${1:?usage: smoke-linux-install.sh PACKAGE.deb VERSION}")
version=${2:?usage: smoke-linux-install.sh PACKAGE.deb VERSION}
docker run --rm -i --platform linux/amd64 --mount "type=bind,src=$deb,dst=/tmp/xget-proxy.deb,readonly" ubuntu:24.04 bash -euo pipefail -s -- "$version" <<'SH'
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends /tmp/xget-proxy.deb
for bin in /usr/bin/xget-proxy /usr/bin/xget-proxy-gui; do
  [[ "$("$bin" --version)" == *" $1" ]]
  deps=$(ldd "$bin")
  if grep -Fq 'not found' <<< "$deps"; then
    printf '%s\n' "$deps"
    exit 1
  fi
done
mkdir -p /root/.config/xget-proxy
printf 'keep-me\n' > /root/.config/xget-proxy/test-sentinel
apt-get remove -y xget-proxy
test ! -e /usr/bin/xget-proxy
test ! -e /usr/bin/xget-proxy-gui
grep -Fxq keep-me /root/.config/xget-proxy/test-sentinel
SH
