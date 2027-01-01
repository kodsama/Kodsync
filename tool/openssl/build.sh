#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the OpenSSL that kodsync bundles into apps, for one target, from the
# pinned release tarball. libssl and libcrypto are linked into one shared
# library, libkodsync_openssl, so no bundled file depends on another by install
# name or soname: app packagers rename and relocate them (Flutter turns Apple
# dylibs into frameworks), which would break that link.
#
#   tool/openssl/build.sh <target> <out-dir>
#
# Targets: macos-arm64 macos-x64 ios-arm64 iossim-arm64 iossim-x64
#          android-arm64 android-arm android-x64 linux-x64 linux-arm64 windows-x64
# Android needs ANDROID_NDK_ROOT; windows-x64 cross-builds with mingw-w64
# (x86_64-w64-mingw32-gcc). The tarball is cached in $OPENSSL_CACHE, or else in
# ${XDG_CACHE_HOME:-$HOME/.cache}/kodsync/openssl.
#
# CC, CFLAGS and LDFLAGS are honored: OpenSSL's Configure reads them, and the link
# below uses CC on Linux and Windows and LDFLAGS on every target. Apple and Android
# targets link with the SDK's and the NDK's own clang, which CC cannot replace.
set -euo pipefail

version="4.1.1"
sha256="cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62"
android_api=24
ios_min=13.0
macos_min=11.0

target="${1:?target}"
out="$(mkdir -p "${2:?out dir}" && cd "$2" && pwd)"
# A shared temp directory would let another local user plant the tarball or a link to one.
cache="${OPENSSL_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kodsync/openssl}"
work="$(mktemp -d)"
part=""
trap 'rm -rf "$work"; if [[ -n "$part" ]]; then rm -f "$part"; fi' EXIT

# A link where the cache or its tarball should be would send the download or the read elsewhere.
refuse_link() {
  if [[ -L "$1" ]]; then
    echo "$1 is a symbolic link; remove it or set OPENSSL_CACHE to a directory of your own" >&2
    exit 1
  fi
}
refuse_link "$cache"
# The cache is the directory that needs 0700; its parents keep the umask.
# shellcheck disable=SC2174
mkdir -p -m 700 "$cache"
tarball="$cache/openssl-$version.tar.gz"
refuse_link "$tarball"
if [[ ! -f "$tarball" ]]; then
  part="$(mktemp "$cache/openssl-$version.XXXXXX")"
  curl --fail --silent --show-error --location --output "$part" \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
  mv "$part" "$tarball"
  part=""
fi
actual="$(shasum -a 256 "$tarball" 2>/dev/null || sha256sum "$tarball")"
if [[ "${actual%% *}" != "$sha256" ]]; then
  echo "openssl-$version.tar.gz does not match its pinned SHA-256" >&2
  exit 1
fi
tar --extract --gzip --file "$tarball" --directory "$work"
src="$work/openssl-$version"

# Split like a make variable, so `LDFLAGS="-a -b"` passes two flags.
read -r -a ldflags <<< "${LDFLAGS:-}"

# Static libraries only: they are linked into the one shared library below.
common=(no-shared no-docs no-tests no-apps -fPIC)
jobs="$(getconf _NPROCESSORS_ONLN)"
ndk_bin() { echo "$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64/bin"; }

case "$target" in
  macos-arm64) conf=darwin64-arm64-cc; flags=("-mmacosx-version-min=$macos_min") ;;
  macos-x64) conf=darwin64-x86_64-cc; flags=("-mmacosx-version-min=$macos_min") ;;
  ios-arm64) conf=ios64-xcrun; flags=("-mios-version-min=$ios_min") ;;
  iossim-arm64) conf=iossimulator-arm64-xcrun; flags=("-mios-simulator-version-min=$ios_min") ;;
  iossim-x64) conf=iossimulator-x86_64-xcrun; flags=("-mios-simulator-version-min=$ios_min") ;;
  android-arm64) conf=android-arm64; flags=("-D__ANDROID_API__=$android_api") ;;
  android-arm) conf=android-arm; flags=("-D__ANDROID_API__=$android_api") ;;
  android-x64) conf=android-x86_64; flags=("-D__ANDROID_API__=$android_api") ;;
  linux-x64) conf=linux-x86_64; flags=() ;;
  linux-arm64) conf=linux-aarch64; flags=() ;;
  windows-x64) conf=mingw64; flags=(--cross-compile-prefix=x86_64-w64-mingw32-) ;;
  *) echo "unknown target: $target" >&2; exit 2 ;;
esac

if [[ "$target" == android-* ]]; then
  : "${ANDROID_NDK_ROOT:?ANDROID_NDK_ROOT must name the NDK}"
  PATH="$(ndk_bin):$PATH"
  export PATH
fi

(cd "$src" && ./Configure "$conf" "${common[@]}" "${flags[@]}" >/dev/null && make --jobs "$jobs" build_libs >/dev/null)

case "$target" in
  macos-*|ios*-*)
    case "$target" in
      macos-*) sdk=macosx ;;
      ios-*) sdk=iphoneos ;;
      *) sdk=iphonesimulator ;;
    esac
    case "$target" in *-x64) arch=x86_64 ;; *) arch=arm64 ;; esac
    lib="$out/libkodsync_openssl.dylib"
    # Dart and Flutter rewrite the install name to wherever they bundle the file;
    # the padding leaves room for a path of any length.
    xcrun --sdk "$sdk" clang -dynamiclib -arch "$arch" "${flags[@]}" \
      -install_name @rpath/libkodsync_openssl.dylib -Wl,-headerpad_max_install_names \
      -Wl,-all_load "$src/libssl.a" "$src/libcrypto.a" ${ldflags[@]+"${ldflags[@]}"} -o "$lib"
    ;;
  android-*)
    case "$target" in
      android-arm64) triple=aarch64-linux-android ;;
      android-arm) triple=armv7a-linux-androideabi ;;
      android-x64) triple=x86_64-linux-android ;;
    esac
    lib="$out/libkodsync_openssl.so"
    "$(ndk_bin)/clang" --target="$triple$android_api" -shared \
      -Wl,-soname,libkodsync_openssl.so -Wl,-z,max-page-size=16384 -Wl,-Bsymbolic -Wl,-z,now \
      -Wl,--whole-archive "$src/libssl.a" "$src/libcrypto.a" -Wl,--no-whole-archive \
      ${ldflags[@]+"${ldflags[@]}"} -o "$lib"
    ;;
  linux-*)
    lib="$out/libkodsync_openssl.so"
    "${CC:-cc}" -shared -Wl,-soname,libkodsync_openssl.so -Wl,-Bsymbolic -Wl,-z,now \
      -Wl,--whole-archive "$src/libssl.a" "$src/libcrypto.a" -Wl,--no-whole-archive \
      -lpthread -ldl ${ldflags[@]+"${ldflags[@]}"} -o "$lib"
    ;;
  windows-*)
    lib="$out/libkodsync_openssl.dll"
    "${CC:-x86_64-w64-mingw32-gcc}" -shared -static-libgcc \
      -Wl,--whole-archive "$src/libssl.a" "$src/libcrypto.a" -Wl,--no-whole-archive \
      -Wl,--export-all-symbols -lws2_32 -lgdi32 -lcrypt32 -luser32 -ladvapi32 -lbcrypt \
      ${ldflags[@]+"${ldflags[@]}"} -o "$lib"
    ;;
esac
# -Bsymbolic above also keeps a libcrypto the process already loaded from taking
# these calls over; plt_check.sh says why a PLT call to itself crashes.
case "$target" in
  android-*) "$(dirname "$0")/plt_check.sh" "$lib" "$(ndk_bin)/llvm-readelf" ;;
  linux-*) "$(dirname "$0")/plt_check.sh" "$lib" ;;
esac
echo "$lib"
