#!/usr/bin/env bash
# Starts the sync server with Docker Compose and waits until it answers /healthz. Pool creation
# stays closed unless the environment opens it, so a fresh start cannot be filled by strangers.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
secrets="$root/server/secrets"
compose=(docker compose -f "$root/server/docker-compose.yml")

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is not installed. Install Docker, or run tool/dev-server.sh for a local server." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start it, or run tool/dev-server.sh for a local server." >&2
  exit 1
fi

# The proxy needs the operator's ML-DSA-87 certificate and key; see server/README.md, "TLS proxy".
for f in fullchain.pem privkey.pem; do
  if [[ ! -s "$secrets/tls/$f" ]]; then
    echo "Missing server/secrets/tls/$f. Put the ML-DSA-87 certificate chain and key there first." >&2
    exit 1
  fi
done
for f in sync/database_url postgres/postgres_password; do
  if [[ ! -s "$secrets/$f" ]]; then
    echo "Missing server/secrets/$f. See server/README.md, \"Secrets\"." >&2
    exit 1
  fi
done

# A bind mount keeps the host owner, so the container users must own what they read: sync runs
# as uid 65532, and the proxy's master process as root, the only user that can read a key
# with mode 600 once its capabilities are dropped.
owner_of() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }
fixes=()
for f in "$secrets"/sync/*; do
  [[ -f "$f" ]] || continue
  if [[ "$(owner_of "$f")" != 65532 ]]; then
    fixes+=("sudo chown 65532:65532 $f && sudo chmod 400 $f")
  fi
done
if [[ "$(owner_of "$secrets/tls/privkey.pem")" != 0 ]]; then
  fixes+=("sudo chown root:root $secrets/tls/privkey.pem && sudo chmod 600 $secrets/tls/privkey.pem")
fi
if (( ${#fixes[@]} > 0 )); then
  echo "Secret files have the wrong owner for their container. Run these, then start again:" >&2
  printf '  %s\n' "${fixes[@]}" >&2
  exit 1
fi

"${compose[@]}" up -d --build

# The sync container publishes nothing; the loopback listener on nginx's 8081 proxies its health route.
health="http://127.0.0.1:8081/healthz"
for _ in $(seq 1 60); do
  if curl -fsS "$health" >/dev/null 2>&1; then
    echo "Server is up: https://localhost (health: $health)"
    echo "Next: docs/quickstart.md. Stop it with: docker compose -f server/docker-compose.yml down"
    exit 0
  fi
  sleep 1
done

echo "Server did not answer $health. Last log lines:" >&2
"${compose[@]}" logs --tail 30 >&2
exit 1
