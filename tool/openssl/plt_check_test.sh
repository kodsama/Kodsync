#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks tool/openssl/plt_check.sh on two builds of one small library: linked like
# build.sh links Linux, it passes; linked without -Bsymbolic, it fails.
#
#   tool/openssl/plt_check_test.sh
set -euo pipefail

check="$(cd "$(dirname "$0")" && pwd)/plt_check.sh"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

cat > "$scratch/lib.c" <<'C'
int inner(int x) { return x + 1; }
int outer(int x) { return inner(x) * 2; }
C
cc -shared -fPIC -O0 "$scratch/lib.c" -o "$scratch/lazy.so"
cc -shared -fPIC -O0 -Wl,-Bsymbolic -Wl,-z,now "$scratch/lib.c" -o "$scratch/bound.so"

if bash "$check" "$scratch/lazy.so" 2>/dev/null; then
  echo "fail: a library that calls inner through the PLT passed" >&2
  exit 1
fi
bash "$check" "$scratch/bound.so"
echo "ok: only the library bound at link time passes"
