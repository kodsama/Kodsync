#!/usr/bin/env bash
# Checks a running compose stack from the host and from inside the sync service's network
# namespace: the health route through both proxy listeners, the admin port kept off the host,
# and no route out from sync. Start the stack first (server/docker-compose.yml); CI runs this
# against the image it just built, and the stack must use the local tag kodsync:local.
set -euo pipefail

server="$(cd "$(dirname "$0")/.." && pwd)"
compose=(docker compose -f "$server/docker-compose.yml")

fail() {
  echo "smoke: $*" >&2
  exit 1
}

# The loopback listener answers the health route once the database is up.
health=""
for _ in $(seq 1 60); do
  if health=$(curl --fail --silent http://127.0.0.1:8081/healthz); then break; fi
  sleep 1
done
[[ "$health" == ok ]] || fail "/healthz on 127.0.0.1:8081 did not answer ok"

# The public listener is TLS 1.3 with ML-KEM-1024 and the ML-DSA-87 certificate only. Plain
# curl from a runner's OpenSSL cannot offer ML-KEM, so the client is the OpenSSL that the
# workflow built, reached through OPENSSL_BIN.
openssl_bin="${OPENSSL_BIN:-openssl}"
# The host port compose publishes the proxy on; CI picks a free one, since a runner may hold 443.
https_port="${KODSYNC_HTTPS_PORT:-443}"
tls_out=$(printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
  LD_LIBRARY_PATH="${KODSYNC_OPENSSL_DIR:-}" "$openssl_bin" s_client \
    -connect "127.0.0.1:$https_port" -servername localhost -verify_hostname localhost \
    -CAfile "$server/secrets/tls/fullchain.pem" -verify_return_error -ign_eof \
    -tls1_3 -groups MLKEM1024 -sigalgs mldsa87 -ciphersuites TLS_AES_256_GCM_SHA384 2>&1) ||
  fail "the TLS handshake or request on 127.0.0.1:$https_port failed"
grep -q 'Negotiated TLS1.3 group: MLKEM1024' <<<"$tls_out" || fail "the handshake did not use ML-KEM-1024"
grep -q 'HTTP/1.1 200' <<<"$tls_out" || fail "/healthz through the public listener did not return 200"
grep -q '^ok' <<<"$tls_out" || fail "/healthz through the public listener did not return ok"

sync=$("${compose[@]}" ps --quiet sync)
[[ -n "$sync" ]] || fail "the sync service is not running"

# The container's own health check, which `compose up --wait` waits for, reports healthy.
health_status=$(docker inspect --format '{{.State.Health.Status}}' "$sync")
[[ "$health_status" == healthy ]] || fail "the sync container reports $health_status, not healthy"

# Every port of sync is exposed to the networks only. A host binding would let clients
# reach the admin port past the proxy. Docker's own record decides this: a probe of the
# host's ports would also hit whatever else listens there.
bindings=$(docker inspect --format '{{json .NetworkSettings.Ports}}' "$sync")
jq -e 'all(.[]; . == null)' <<<"$bindings" >/dev/null || fail "sync binds a host port: $bindings"

# A probe in sync's own network namespace, so it sees the networks sync is attached to and
# nothing else. The proxy image has bash and is already pulled.
image=$(docker inspect --format '{{.Image}}' "$("${compose[@]}" ps --quiet proxy)")
reaches() {
  docker run --rm --network "container:$sync" --entrypoint timeout "$image" 5 \
    bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" >/dev/null 2>&1
}
# The data network must answer, or the probe proves nothing about the outside.
reaches postgres 5432 || fail "the probe cannot reach postgres, so the outbound check is void"
if reaches 1.1.1.1 443; then fail "sync opened a TCP connection to 1.1.1.1:443"; fi
if reaches example.com 443; then fail "sync opened a TCP connection to example.com:443"; fi

echo "smoke: stack answers /healthz; admin and sync ports are not on the host; sync has no route out"
