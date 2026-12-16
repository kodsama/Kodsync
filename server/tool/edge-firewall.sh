#!/usr/bin/env bash
# Caps new TCP connections per source address on the published HTTPS port. Docker publishes
# ports through its own chain, which ufw does not filter, so the limit goes in DOCKER-USER,
# where Docker's accept rules come after it. Run as root on the host after each boot; the rules
# are not persisted. Re-running is harmless. Needs iptables and ip6tables with the hashlimit
# and conntrack modules, and Docker running (it creates DOCKER-USER).
set -euo pipefail

port="${KODSYNC_HTTPS_PORT:-443}"
# Rules match the original destination port: Docker's NAT has already rewritten it to the
# proxy's 8443 by the time DOCKER-USER sees the packet.
match=(-p tcp --syn -m conntrack --ctorigdstport "$port")

# 5 new connections a second per source, burst 20. IPv6 counts per /64, as the proxy does.
apply() {
  local bin="$1" name="$2"
  shift 2
  if "$bin" -C DOCKER-USER "${match[@]}" -m hashlimit --hashlimit-name "$name" \
       --hashlimit-mode srcip "$@" --hashlimit-above 5/sec --hashlimit-burst 20 -j DROP 2>/dev/null; then
    return 0
  fi
  "$bin" -I DOCKER-USER "${match[@]}" -m hashlimit --hashlimit-name "$name" \
    --hashlimit-mode srcip "$@" --hashlimit-above 5/sec --hashlimit-burst 20 -j DROP
}

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi
if ! iptables -S DOCKER-USER >/dev/null 2>&1; then
  echo "No DOCKER-USER chain. Start Docker first." >&2
  exit 1
fi

apply iptables kodsync-new4
apply ip6tables kodsync-new6 --hashlimit-srcmask 64
echo "New-connection limit on port $port: 5/s per IPv4 address, per IPv6 /64, burst 20."
