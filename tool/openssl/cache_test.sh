#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks the cache rules of tool/openssl/build.sh. A symbolic link where the cache or its
# tarball belongs is refused before any download, and the default cache is a private
# directory under HOME. curl is replaced by a stub that fails, so no test reaches the network.
#
#   tool/openssl/cache_test.sh
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/build.sh"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

mkdir "$scratch/bin"
printf '#!/usr/bin/env bash\necho "curl stub: no network in tests" >&2\nexit 22\n' > "$scratch/bin/curl"
chmod +x "$scratch/bin/curl"
export PATH="$scratch/bin:$PATH"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# mode_of <path>: the permission bits, in GNU or BSD stat's form.
mode_of() {
  stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

# refused <name> <env assignments...>: build.sh must stop before the download, with the link named.
refused() {
  local name="$1"
  shift
  local log="$scratch/log"
  if env "$@" bash "$script" linux-x64 "$scratch/out" >"$log" 2>&1; then
    fail "$name: build.sh ran although a link was in the way"
  fi
  grep -q "symbolic link" "$log" || fail "$name: no refusal naming the link: $(cat "$log")"
  echo "ok: $name"
}

mkdir "$scratch/real"
ln -s "$scratch/real" "$scratch/linked-cache"
refused "a symlinked cache directory is refused" "OPENSSL_CACHE=$scratch/linked-cache"

mkdir "$scratch/cache"
ln -s /dev/null "$scratch/cache/openssl-4.1.1.tar.gz"
refused "a symlinked tarball is refused" "OPENSSL_CACHE=$scratch/cache"

home="$scratch/home"
mkdir "$home"
if env -u OPENSSL_CACHE -u XDG_CACHE_HOME HOME="$home" bash "$script" linux-x64 "$scratch/out" \
  >"$scratch/log" 2>&1; then
  fail "the stubbed download succeeded"
fi
default="$home/.cache/kodsync/openssl"
[[ -d "$default" ]] || fail "no cache directory under HOME: $(cat "$scratch/log")"
[[ "$(mode_of "$default")" == 700 ]] || fail "cache directory mode $(mode_of "$default"), not 700"
leftovers=("$default"/openssl-4.1.1.*)
[[ ! -e "${leftovers[0]}" ]] || fail "a partial download was left behind: ${leftovers[0]}"
echo "ok: the default cache is a private directory under HOME"
