#!/usr/bin/env bash
# Builds and runs the server on 127.0.0.1:8080 for development without Docker. Pool creation is
# open and the database is a scratch file, removed when the server stops (Ctrl+C). Never use these
# settings on a public address.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"

cleanup() {
  # CI runners have no trash command; the scratch directory is ours alone.
  if command -v trash >/dev/null; then trash "$work"; else rm -rf -- "$work"; fi
}
trap cleanup EXIT

(cd "$root/server" && cargo build --locked --quiet)

echo "Dev server: http://127.0.0.1:8080 (health: /healthz). Database: scratch, removed on exit."
echo "Next: docs/quickstart.md. Stop with Ctrl+C."
env KODSYNC_ADDR=127.0.0.1:8080 \
  KODSYNC_DATABASE="$work/kodsync.db" \
  KODSYNC_OPEN_POOL_CREATION=true \
  "$root/server/target/debug/kodsync"
