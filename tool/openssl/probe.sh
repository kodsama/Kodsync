#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds a throwaway Dart app that depends on the package, runs it, and checks
# that it loaded the OpenSSL the build hook bundled, with no other OpenSSL
# configured. Given a dist directory (as tool/openssl/build.sh fills it), the
# hook takes the file from there; with no argument it downloads the pinned one.
#
#   tool/openssl/probe.sh [dist-dir]
set -euo pipefail

# Git Bash on Windows: `pwd -W` gives D:/... where `pwd` gives /d/..., which Dart cannot read.
root="$(cd "$(dirname "$0")/../.." && { pwd -W 2>/dev/null || pwd; })"
app="$(mktemp -d)"
trap 'rm -rf "$app"' EXIT
mkdir -p "$app/bin"
# Forward slashes keep the YAML and Dart paths valid on Windows too.
package="${root//\\//}/kodsync"
{
  echo 'name: probe'
  echo 'publish_to: none'
  echo 'environment:'
  echo '  sdk: ^3.13.0'
  echo 'dependencies:'
  echo '  kodsync:'
  echo "    path: $package"
  if [[ $# -gt 0 ]]; then
    echo 'hooks:'
    echo '  user_defines:'
    echo '    kodsync:'
    echo "      openssl: ${1//\\//}"
  fi
} > "$app/pubspec.yaml"
cat > "$app/bin/probe.dart" <<'EOF'
import 'dart:io';

import 'package:kodsync/src/tls/bundled.dart';
import 'package:kodsync/src/tls/openssl.dart';

void main() {
  final bundled = bundledOpenSslPaths();
  if (bundled == null) {
    stderr.writeln('no bundled OpenSSL');
    exit(1);
  }
  final version = OpenSsl.instance.versionNumber();
  stdout.writeln('${bundled.$1} ${version.toRadixString(16)}');
  if (version < 0x40000000) exit(1);
}
EOF
# The package's lockfile pins the hook's dependencies, so this app loads the versions the
# package is tested with, not whatever pub resolves to on the day the check runs. Not
# enforced: the app adds the package itself as a path dependency, which that lockfile lacks.
cp "$root/kodsync/pubspec.lock" "$app/pubspec.lock"
cd "$app"
dart pub get >/dev/null
env -u KODSYNC_OPENSSL_DIR dart run bin/probe.dart
