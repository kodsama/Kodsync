@TestOn('vm')
library;

import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:crypto/crypto.dart';
import 'package:hooks/hooks.dart';
import 'package:test/test.dart';

import '../hook/build.dart' as hook;

/// A user-define pointing at [dist], as an app's pubspec would.
PackageUserDefines _defines(Directory dist) => PackageUserDefines(
  workspacePubspec: PackageUserDefinesSource(
    defines: {'openssl': dist.path},
    basePath: Directory.current.uri,
  ),
);

void main() {
  late Directory dist;

  setUp(() async {
    dist = await Directory.systemTemp.createTemp('kodsync-dist');
    for (final target in hook.kOpenSslTargets) {
      final os = target.startsWith('windows')
          ? OS.windows
          : target.startsWith('macos') || target.startsWith('ios')
          ? OS.macOS
          : OS.linux;
      await File('${dist.path}/$target/${hook.openSslFileName(os)}')
          .create(recursive: true);
    }
  });
  tearDown(() => dist.delete(recursive: true));

  final cases = <(OS, Architecture, IOSSdk?, String)>[
    (OS.macOS, Architecture.arm64, null, 'macos-arm64'),
    (OS.macOS, Architecture.x64, null, 'macos-x64'),
    (OS.iOS, Architecture.arm64, IOSSdk.iPhoneOS, 'ios-arm64'),
    (OS.iOS, Architecture.arm64, IOSSdk.iPhoneSimulator, 'iossim-arm64'),
    (OS.iOS, Architecture.x64, IOSSdk.iPhoneSimulator, 'iossim-x64'),
    (OS.android, Architecture.arm64, null, 'android-arm64'),
    (OS.android, Architecture.arm, null, 'android-arm'),
    (OS.android, Architecture.x64, null, 'android-x64'),
    (OS.linux, Architecture.x64, null, 'linux-x64'),
    (OS.linux, Architecture.arm64, null, 'linux-arm64'),
    (OS.windows, Architecture.x64, null, 'windows-x64'),
  ];
  for (final (os, arch, sdk, target) in cases) {
    test('$target bundles its own build as package:kodsync/openssl', () async {
      await testCodeBuildHook(
        mainMethod: hook.main,
        targetOS: os,
        targetArchitecture: arch,
        targetIOSSdk: sdk ?? IOSSdk.iPhoneOS,
        userDefines: _defines(dist),
        check: (input, output) {
          final asset = output.assets.code.single;
          expect(asset.id, 'package:kodsync/openssl');
          expect(asset.linkMode, isA<DynamicLoadingBundled>());
          expect(
            asset.file!.toFilePath(),
            endsWith(
              '$target${Platform.pathSeparator}'
              '${hook.openSslFileName(os)}',
            ),
          );
        },
      );
    });
  }

  test('a target kodsync has no build for bundles nothing', () async {
    await testCodeBuildHook(
      mainMethod: hook.main,
      targetOS: OS.linux,
      targetArchitecture: Architecture.riscv64,
      userDefines: _defines(dist),
      check: (input, output) => expect(output.assets.code, isEmpty),
    );
  });

  test('a user-define without the target file fails the build', () async {
    await File('${dist.path}/linux-x64/${hook.openSslFileName(OS.linux)}')
        .delete();
    await expectLater(
      testCodeBuildHook(
        mainMethod: hook.main,
        targetOS: OS.linux,
        targetArchitecture: Architecture.x64,
        userDefines: _defines(dist),
        check: (input, output) {},
      ),
      throwsA(isA<StateError>()),
    );
  });
  test('openssl: false bundles nothing', () async {
    await testCodeBuildHook(
      mainMethod: hook.main,
      targetOS: OS.linux,
      targetArchitecture: Architecture.x64,
      userDefines: PackageUserDefines(
        workspacePubspec: PackageUserDefinesSource(
          defines: {'openssl': false},
          basePath: Directory.current.uri,
        ),
      ),
      check: (input, output) => expect(output.assets.code, isEmpty),
    );
  });

  group('the pinned download', () {
    final bytes = [1, 2, 3];
    final pinned = sha256.convert(bytes).toString();
    final skipLinks = Platform.isWindows
        ? 'creating links needs privilege'
        : null;

    test('uses a pinned file already in place', () async {
      final cache = Directory('${dist.path}/cache')..createSync();
      final file = File('${cache.path}/libkodsync_openssl.so')
        ..writeAsBytesSync(bytes);
      final got = await hook.fetchPinned(
        cache.uri,
        'asset',
        'libkodsync_openssl.so',
        pinned,
      );
      expect(got.toFilePath(), file.path);
    });

    test(
      'a link where the file belongs fails, even onto a pinned file',
      () async {
        final real = File('${dist.path}/real.so')..writeAsBytesSync(bytes);
        final cache = Directory('${dist.path}/cache')..createSync();
        Link('${cache.path}/libkodsync_openssl.so').createSync(real.path);
        await expectLater(
          hook.fetchPinned(cache.uri, 'asset', 'libkodsync_openssl.so', pinned),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              contains('symbolic link'),
            ),
          ),
        );
      },
      skip: skipLinks,
    );

    test(
      'a link where the cache directory belongs fails, even onto a pinned file',
      () async {
        final real = Directory('${dist.path}/real')..createSync();
        File('${real.path}/libkodsync_openssl.so').writeAsBytesSync(bytes);
        Link('${dist.path}/cache').createSync(real.path);
        await expectLater(
          hook.fetchPinned(
            Uri.directory('${dist.path}/cache'),
            'asset',
            'libkodsync_openssl.so',
            pinned,
          ),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              contains('symbolic link'),
            ),
          ),
        );
      },
      skip: skipLinks,
    );
  });
}
