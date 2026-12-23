#!/usr/bin/env bash
# Builds and runs the server on 127.0.0.1:8080 for development without Docker, behind a TLS front
# on https://localhost:8443: the package speaks https only. Pool creation is open and the database
# is a scratch file, removed when the server stops (Ctrl+C). Never use these settings on a public
# address.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"

front_pid=""
cleanup() {
  if [[ -n "$front_pid" ]]; then kill "$front_pid" 2>/dev/null || true; fi
  # CI runners have no trash command; the scratch directory is ours alone.
  if command -v trash >/dev/null; then trash "$work"; else rm -rf -- "$work"; fi
}
trap cleanup EXIT

(cd "$root/server" && cargo build --locked --quiet)

(cd "$root/kodsync" && exec dart tool/tls_front.dart 8080 "$work/dev-cert.pem" 8443) >"$work/front.out" &
front_pid=$!
for _ in $(seq 1 100); do
  if [[ -s "$work/front.out" ]]; then break; fi
  sleep 0.2
done

echo "Dev server: $(head -n 1 "$work/front.out") (health: /healthz). Database: scratch, removed on exit."
echo "Trust its certificate: SyncConfig(trustAnchorsPem: [File('$work/dev-cert.pem').readAsStringSync()])."
echo "Next: docs/quickstart.md. Stop with Ctrl+C."
env KODSYNC_ADDR=127.0.0.1:8080 \
  KODSYNC_DATABASE="$work/kodsync.db" \
  KODSYNC_OPEN_POOL_CREATION=true \
  "$root/server/target/debug/kodsync"
