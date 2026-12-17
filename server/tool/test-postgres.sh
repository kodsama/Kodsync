#!/usr/bin/env bash
# Runs the whole server suite on Postgres (KODSYNC_TEST_BACKEND=postgres), so
# every route is checked on both backends. The server comes from
# KODSYNC_TEST_POSTGRES_URL if set, else a scratch local cluster, else a
# Docker container pinned by digest. With none of them it prints SKIP: exit 0
# locally, exit 1 under CI=true or KODSYNC_TEST_POSTGRES_REQUIRED=1, so a Postgres
# leg that did not run cannot pass. Arguments replace the default `cargo test`;
# coverage.sh passes `cargo llvm-cov` so the Postgres leg is instrumented too.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
image='postgres:19.0-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8'
password='kodsync-test'
work=''
container=''

# shellcheck disable=SC2329 # Invoked by the EXIT trap below, which shellcheck cannot see.
cleanup() {
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
  if [[ -n "$work" ]]; then
    pg_ctl -D "$work/data" stop -m fast >/dev/null 2>&1 || true
    if command -v trash >/dev/null; then trash "$work"; else rm -rf -- "$work"; fi
  fi
}
trap cleanup EXIT

url="${KODSYNC_TEST_POSTGRES_URL:-}"
mode="KODSYNC_TEST_POSTGRES_URL"
if [[ -z "$url" ]] && command -v initdb >/dev/null && command -v pg_ctl >/dev/null; then
  work="$(mktemp -d)"
  port=$((20000 + RANDOM % 40000))
  initdb -D "$work/data" -U postgres --auth=trust >"$work/initdb.log" 2>&1
  # The socket goes in the scratch directory: macOS limits socket paths to 103 bytes.
  pg_ctl -D "$work/data" -o "-p $port -k $work -c max_connections=200" \
    -l "$work/server.log" -w start >/dev/null
  url="postgres://postgres@127.0.0.1:$port/postgres"
  mode="local cluster"
elif [[ -z "$url" ]] && docker info >/dev/null 2>&1; then
  container="kodsync-test-pg-$$"
  # The suite opens a pool per test; the default 100 connections are not enough for it.
  docker run -d --name "$container" -e POSTGRES_PASSWORD="$password" \
    -p 127.0.0.1::5432 "$image" -c max_connections=300 >/dev/null
  for _ in $(seq 1 120); do
    if docker exec "$container" psql -h 127.0.0.1 -U postgres -tAc 'select 1' >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  port="$(docker port "$container" 5432/tcp | sed 's/.*://')"
  url="postgres://postgres:$password@127.0.0.1:$port/postgres"
  mode="docker $image"
elif [[ -z "$url" ]]; then
  msg="no Postgres for the Postgres leg. Set KODSYNC_TEST_POSTGRES_URL, install Postgres (initdb, pg_ctl), or start Docker."
  if [[ "${CI:-}" == "true" || -n "${KODSYNC_TEST_POSTGRES_REQUIRED:-}" ]]; then
    echo "FAIL: $msg" >&2
    exit 1
  fi
  echo "SKIP: $msg" >&2
  exit 0
fi

echo "postgres leg: $mode" >&2
cd "$root"
if (($# == 0)); then set -- cargo test --locked; fi
status=0
KODSYNC_TEST_BACKEND=postgres KODSYNC_TEST_POSTGRES_URL="$url" "$@" || status=$?
# Each test leaves its database behind; drop them now that no test is running.
KODSYNC_TEST_POSTGRES_URL="$url" cargo test --locked --test postgres_cleanup -- --ignored >/dev/null || status=$?
exit "$status"
