#!/usr/bin/env bash
# Every gate, in the order a change fails cheapest first. Stops at the first failure and says which
# gate failed. --quick runs only the server and package gates: no Postgres or running server.
# Under CI=true a missing Postgres fails the run instead of skipping, so a leg cannot pass
# without running.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
quick=false
case "${1:-}" in
  "") ;;
  --quick) quick=true ;;
  *)
    echo "usage: tool/check.sh [--quick]" >&2
    exit 2
    ;;
esac

# The Dart package loads OpenSSL 3.5 or later from KODSYNC_OPENSSL_DIR (the directory holding
# libssl and libcrypto). Unset, use the Homebrew openssl@4 keg on macOS; CI exports it through
# the openssl action.
if [[ -z "${KODSYNC_OPENSSL_DIR:-}" ]] && command -v brew >/dev/null 2>&1 && brew --prefix openssl@4 >/dev/null 2>&1; then
  KODSYNC_OPENSSL_DIR="$(brew --prefix openssl@4)/lib"
  export KODSYNC_OPENSSL_DIR
fi

# step <name> <dir> <command...>: runs the command in dir, or stops the run with its name.
step() {
  local name="$1" dir="$2"
  shift 2
  echo "==> $name"
  if ! (cd "$dir" && "$@"); then
    echo "FAIL: $name" >&2
    exit 1
  fi
}

# A scratch Cargo target is large; clear it on every exit, pass or fail.
clean_target() {
  (cd "$root/server" && cargo clean >/dev/null 2>&1) || true
}
trap clean_target EXIT

step "server: format" "$root/server" cargo fmt --check
step "server: clippy" "$root/server" cargo clippy --locked --all-targets -- -D warnings
step "server: test" "$root/server" cargo test --locked

# CI runs cargo deny on pull requests, pushes to main and weekly. Locally it runs when
# installed, so a yanked crate fails here before it reaches CI.
if command -v cargo-deny >/dev/null 2>&1; then
  step "server: licenses, advisories, sources" "$root/server" cargo deny check
else
  echo "SKIP: server: cargo deny. Not installed; cargo install cargo-deny --locked."
fi

if [[ "$quick" == false ]]; then
  step "server: test on Postgres" "$root" server/tool/test-postgres.sh
fi

step "package: pub get" "$root/kodsync" dart pub get --enforce-lockfile
step "package: format" "$root/kodsync" dart format --output=none --set-exit-if-changed lib test tool
step "package: analyze" "$root/kodsync" dart analyze --fatal-infos
step "package: test" "$root/kodsync" dart test
step "openssl: cache rules" "$root" bash tool/openssl/cache_test.sh

if [[ "$quick" == false ]]; then
  step "end to end against the server" "$root" tool/e2e.sh
fi

echo "OK: all gates passed"
