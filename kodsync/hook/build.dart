// Bundles OpenSSL into every app that depends on kodsync, so the app ships no
// OpenSSL of its own. The file is the prebuilt one pinned in
// openssl_assets.dart, checked against its SHA-256 before use.
//
// A local build replaces it through a user-define in the app's pubspec:
//
//   hooks:
//     user_defines:
//       kodsync:
//         openssl: path/to/dist   # one directory per target, as build.sh makes them
//
// `openssl: false` bundles nothing, for an app that ships its own OpenSSL.
//
// An app that passes `openSslLibssl` and `openSslLibcrypto` itself still can:
// explicit paths win over the bundled library.

import 'dart:io';
import 'dart:math';

import 'package:code_assets/code_assets.dart';
import 'package:crypto/crypto.dart';
import 'package:hooks/hooks.dart';

import 'openssl_assets.dart';

void main(List<String> args) async {
  await build(args, (input, output) async {
    if (!input.config.buildCodeAssets) return;
    final code = input.config.code;
    final target = openSslTarget(code);
    if (target == null) return;
    final name = openSslFileName(code.targetOS);
    // `false` leaves OpenSSL to the app, for one that ships its own build, a
    // FIPS-validated one for example.
    if (input.userDefines['openssl'] == false) return;
    final local = _directory(input.userDefines.path('openssl'));
    final Uri file;
    if (local != null) {
      file = local.resolve('$target/$name');
      if (!File.fromUri(file).existsSync()) {
        throw StateError(
          'kodsync: the openssl user-define has no $target/$name',
        );
      }
      output.dependencies.add(file);
    } else {
      final pinned = kOpenSslAssets[target];
      if (pinned == null) return;
      file = await fetchPinned(
        input.outputDirectoryShared.resolve('$kOpenSslRelease/$target/'),
        '$target-$name',
        name,
        pinned,
      );
    }
    output.assets.code.add(
      CodeAsset(
        package: input.packageName,
        name: 'openssl',
        linkMode: DynamicLoadingBundled(),
        file: file,
      ),
    );
  });
}

/// The target as `tool/openssl/build.sh` names it, or null when kodsync has
/// no build for it.
String? openSslTarget(CodeConfig code) {
  final arch = switch (code.targetArchitecture) {
    Architecture.arm64 => 'arm64',
    Architecture.x64 => 'x64',
    Architecture.arm => 'arm',
    _ => null,
  };
  final os = switch (code.targetOS) {
    OS.macOS => 'macos',
    OS.iOS => code.iOS.targetSdk == IOSSdk.iPhoneSimulator ? 'iossim' : 'ios',
    OS.android => 'android',
    OS.linux => 'linux',
    OS.windows => 'windows',
    _ => null,
  };
  if (arch == null || os == null) return null;
  return kOpenSslTargets.contains('$os-$arch') ? '$os-$arch' : null;
}

/// The file a target ships: libssl and libcrypto linked into one library.
String openSslFileName(OS os) => switch (os) {
  OS.windows => 'libkodsync_openssl.dll',
  OS.macOS || OS.iOS => 'libkodsync_openssl.dylib',
  _ => 'libkodsync_openssl.so',
};

/// The targets `tool/openssl/build.sh` builds.
const kOpenSslTargets = {
  'macos-arm64',
  'macos-x64',
  'ios-arm64',
  'iossim-arm64',
  'iossim-x64',
  'android-arm64',
  'android-arm',
  'android-x64',
  'linux-x64',
  'linux-arm64',
  'windows-x64',
};

/// [uri] as a directory: one written without its trailing slash would
/// resolve against its parent.
Uri? _directory(Uri? uri) => uri == null || uri.path.endsWith('/')
    ? uri
    : uri.replace(path: '${uri.path}/');

/// Downloads [asset] from the release once into [dir] as [name], and refuses
/// a file whose SHA-256 is not [pinned]. A dropped connection is tried again.
/// Public for the hook test, which reaches it without the hooks harness.
Future<Uri> fetchPinned(
  Uri dir,
  String asset,
  String name,
  String pinned,
) async {
  final file = File.fromUri(dir.resolve(name));
  // A link here would make the check read, and the download replace, a file
  // outside the cache.
  if (_isLink(dir.toFilePath()) || _isLink(file.path)) {
    throw StateError(
      'kodsync: ${file.path} or its directory is a symbolic link; remove it',
    );
  }
  if (file.existsSync() && _sha256(file) == pinned) return file.uri;
  await Directory.fromUri(dir).create(recursive: true);
  final url = Uri.https(
    'github.com',
    '/kodsama/Kodsync/releases/download/$kOpenSslRelease/$asset',
  );
  // Each run writes its own partial file, so two builds of one target that
  // run at once cannot interleave their bytes. The name is random, so no
  // other local user can place a link where it will be written.
  final part = File('${file.path}.${Random.secure().nextInt(1 << 32)}.part');
  Object? failure;
  for (var attempt = 1; attempt <= 3; attempt++) {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 30);
    try {
      final response = await (await client.getUrl(url))
          .close()
          .timeout(const Duration(minutes: 5));
      if (response.statusCode != HttpStatus.ok) {
        await response.drain<void>();
        throw HttpException('GET $url: ${response.statusCode}', uri: url);
      }
      await response.pipe(part.openWrite()).timeout(const Duration(minutes: 5));
      final got = _sha256(part);
      if (got != pinned) {
        // A wrong file is not a network fault: never retried, never kept.
        await part.delete();
        throw StateError(
          'kodsync: $asset has SHA-256 $got, not the pinned $pinned',
        );
      }
      await part.rename(file.path);
      return file.uri;
    } on StateError {
      rethrow;
    } catch (e) {
      failure = e;
      if (part.existsSync()) await part.delete();
      await Future<void>.delayed(Duration(seconds: attempt * 2));
    } finally {
      client.close(force: true);
    }
  }
  throw StateError('kodsync: could not download $url: $failure');
}

String _sha256(File file) => sha256.convert(file.readAsBytesSync()).toString();

/// Whether [path] is a symbolic link. A trailing separator is dropped first,
/// since the link is then followed.
bool _isLink(String path) =>
    FileSystemEntity.isLinkSync(path.replaceFirst(RegExp(r'[\\/]$'), ''));
