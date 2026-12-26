#!/usr/bin/env bash
# Measures line coverage for the Dart package and the Rust server, writes LCOV files under
# coverage/, and fails when either number drops below the floor in tool/coverage-floor.txt. The
# floor only moves up: raise it when coverage rises, never lower it to pass a change.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/coverage"
floor_file="$root/tool/coverage-floor.txt"
mkdir -p "$out"
# The Dart package loads OpenSSL 3.5 or later from KODSYNC_OPENSSL_DIR (the directory holding
# libssl and libcrypto). Unset, use the Homebrew openssl@4 keg on macOS; CI exports it through
# the openssl action.
if [[ -z "${KODSYNC_OPENSSL_DIR:-}" ]] && command -v brew >/dev/null 2>&1 && brew --prefix openssl@4 >/dev/null 2>&1; then
  KODSYNC_OPENSSL_DIR="$(brew --prefix openssl@4)/lib"
  export KODSYNC_OPENSSL_DIR
fi

# A scratch Cargo target is large; clear it on every exit, pass or fail, as tool/check.sh does.
# shellcheck disable=SC2329 # Invoked by the EXIT trap below, which shellcheck cannot see.
clean_target() {
  (cd "$root/server" && cargo clean >/dev/null 2>&1) || true
}
trap clean_target EXIT

# lcov_percent <file>: line coverage, the share of DA line records with a hit. Counted from
# the line records, not the LF and LH summaries: cargo-llvm-cov 0.9 writes summaries that
# disagree with its own line records.
lcov_percent() {
  awk -F'[:,]' '
    /^DA:/ { found += 1; if ($3 > 0) hit += 1 }
    END {
      if (found == 0) { print "0.00"; exit }
      printf "%.2f\n", 100 * hit / found
    }' "$1"
}

# floor_for <name>: the floor line for dart or rust, read from the two-line floor file.
floor_for() {
  awk -v key="$1" '$1 == key { print $2 }' "$floor_file"
}

# below <value> <floor>: exits 0 when value is strictly under floor.
below() {
  awk -v v="$1" -v f="$2" 'BEGIN { exit !(v + 0 < f + 0) }'
}

# Every coverage exclusion in lib must state why the code cannot run in tests. The
# reason is an "Unreachable:" line in the comment block directly above the marker,
# or on the marker's own line.
check_ignore_reasons() {
  local bad=0
  while IFS= read -r hit; do
    local file="${hit%%:*}" rest="${hit#*:}"
    local line="${rest%%:*}"
    if grep -q "Unreachable:" <<< "$(sed -n "${line}p" "$file")"; then continue; fi
    local found=0 n=$((line - 1))
    while [ "$n" -ge 1 ] && grep -q "^[[:space:]]*//" <<< "$(sed -n "${n}p" "$file")"; do
      if grep -q "Unreachable:" <<< "$(sed -n "${n}p" "$file")"; then found=1; break; fi
      n=$((n - 1))
    done
    if [ "$found" -eq 0 ]; then
      echo "FAIL: $file:$line excludes lines from coverage without an Unreachable: reason" >&2
      bad=1
    fi
  done < <(grep -rn "coverage:ignore-\(start\|line\)" "$root/kodsync/lib" | cut -d: -f1,2)
  return "$bad"
}

echo "==> coverage exclusions carry a reason"
check_ignore_reasons

echo "==> dart: tests with coverage"
(
  cd "$root/kodsync"
  # JSON left by an earlier run (a deleted test, an older lib) would merge into the
  # report and inflate the line count, so each run writes to a directory of its own.
  raw="$(mktemp -d "$out/dart-raw.XXXXXX")"
  dart test --coverage="$raw"
  dart run coverage:format_coverage --lcov --in="$raw" \
    --out="$out/dart.lcov" --report-on=lib --packages=.dart_tool/package_config.json \
    --check-ignore
  # lib/src/testing/ ships the fake server apps use as a test double. It stays in the library,
  # but its lines are the double itself, not behaviour under test, so drop its records here.
  awk 'BEGIN { skip = 0 }
    /^SF:/ { skip = ($0 ~ /\/lib\/src\/testing\//) }
    !skip { print }
    /^end_of_record/ { skip = 0 }' "$out/dart.lcov" > "$out/dart.lcov.tmp"
  mv "$out/dart.lcov.tmp" "$out/dart.lcov"
  # CI runners have no trash command; the raw samples are this script's own output and
  # are left for the next cleanup when it is absent.
  if command -v trash >/dev/null; then trash "$raw"; else echo "trash not found; left $raw"; fi
)

echo "==> rust: tests with coverage, SQLite and Postgres merged"
# sign_testing.rs is a test helper that signs fixtures; its lines are not server behaviour.
# Postgres-only code (db.rs, the events relay, maintenance locks) counts only when the same
# suite runs on Postgres under the same instrumentation, so both legs feed one report.
(
  cd "$root/server"
  cargo llvm-cov clean --workspace
  cargo llvm-cov --locked --no-report
  KODSYNC_TEST_POSTGRES_REQUIRED=1 "$root/server/tool/test-postgres.sh" \
    cargo llvm-cov --locked --no-report
  cargo llvm-cov report --lcov --output-path "$out/rust.lcov" \
    --ignore-filename-regex 'sign_testing\.rs|/tests/'
)

dart_pct="$(lcov_percent "$out/dart.lcov")"
rust_pct="$(lcov_percent "$out/rust.lcov")"
dart_floor="$(floor_for dart)"
rust_floor="$(floor_for rust)"

echo "dart line coverage: $dart_pct% (floor $dart_floor%)"
echo "rust line coverage: $rust_pct% (floor $rust_floor%)"

status=0
if below "$dart_pct" "$dart_floor"; then
  echo "FAIL: dart coverage $dart_pct% is below the floor $dart_floor%" >&2
  status=1
fi
if below "$rust_pct" "$rust_floor"; then
  echo "FAIL: rust coverage $rust_pct% is below the floor $rust_floor%" >&2
  status=1
fi
exit "$status"
