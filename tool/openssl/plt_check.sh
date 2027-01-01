#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Fails when an ELF shared library calls a function it defines itself through a PLT
# slot. Lazy binding resolves such a slot on the first call, and the resolver may
# overwrite r10, which OpenSSL's x86-64 Keccak assembly uses to pass its state: the
# AVX-512 path then crashes on first use. -Bsymbolic binds those calls at link time.
# A JUMP_SLOT with a symbol value points at this library's own code.
#
#   tool/openssl/plt_check.sh <library> [readelf]
set -euo pipefail

lib="${1:?library}"
readelf="${2:-readelf}"
self=$("$readelf" --relocs --wide "$lib" | awk '/JUMP_SLOT/ && $4 !~ /^0+$/ { print $5 }')
if [[ -n "$self" ]]; then
  echo "$lib calls its own functions through the PLT:" >&2
  head -n 5 <<< "$self" >&2
  exit 1
fi
