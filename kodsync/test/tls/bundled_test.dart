import 'dart:ffi';
import 'dart:io';

import 'package:kodsync/src/tls/bundled.dart';
import 'package:test/test.dart';

import 'support/tls_support.dart';

void main() {
  test(
    'a libcrypto already in the process is not taken for the bundled one',
    () {
      // With no asset bundled, the runtime resolves the probe symbol in the
      // process, where the suite's own OpenSSL is now loaded.
      loadOpenSsl();
      expect(bundledOpenSslPaths(), isNull);
    },
    skip: openSslSkip,
  );

  test('only kodsync\'s own library file counts as the bundled OpenSSL', () {
    expect(isBundledOpenSsl(null), isFalse);
    expect(isBundledOpenSsl('/usr/lib/libcrypto.so.3'), isFalse);
    expect(
      isBundledOpenSsl('/app/Frameworks/kodsync_openssl.framework/x'),
      isTrue,
    );
  });

  test('the library file that holds an address is found', () {
    final malloc = DynamicLibrary.process().lookup<Void>('malloc');
    expect(libraryPathOf(malloc), isNotEmpty);
    expect(libraryPathOf(nullptr), isNull);
    expect(libraryPathOf(null), isNull);
  }, skip: Platform.isWindows ? 'dladdr is not on Windows' : false);
}
