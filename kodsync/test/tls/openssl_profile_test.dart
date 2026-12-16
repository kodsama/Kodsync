import 'dart:io';

import 'package:kodsync/src/tls/openssl.dart';
import 'package:test/test.dart';

import 'support/tls_support.dart';

/// libssl stand-ins: each defines the four functions the profile probe calls.
/// The real libcrypto stays loaded, so only libssl's answers change.
const _noContext = '''
void *TLS_client_method(void) { return (void *)1; }
void *SSL_CTX_new(void *method) { return 0; }
void SSL_CTX_free(void *ctx) {}
long SSL_CTX_ctrl(void *ctx, int cmd, long larg, void *parg) { return 0; }
''';

const _noProfile = '''
static char ctx[1];
void *TLS_client_method(void) { return (void *)1; }
void *SSL_CTX_new(void *method) { return ctx; }
void SSL_CTX_free(void *ctx) {}
long SSL_CTX_ctrl(void *ctx, int cmd, long larg, void *parg) { return 0; }
''';

/// Compiles [source] into a shared library named [name] under [dir].
String _buildLibssl(Directory dir, String name, String source) {
  final c = File('${dir.path}/$name.c')..writeAsStringSync(source);
  final lib = '${dir.path}/$name.${Platform.isMacOS ? 'dylib' : 'so'}';
  final built = Process.runSync('cc', ['-shared', '-fPIC', '-o', lib, c.path]);
  if (built.exitCode != 0) {
    throw StateError('cc failed for $name: ${built.stderr}');
  }
  return lib;
}

void main() {
  group('the profile probe against a libssl that cannot run the profile', () {
    late Directory dir;
    late String crypto;

    setUpAll(() {
      dir = Directory.systemTemp.createTempSync('kodsync-libssl-stub-');
      final root = openSslDir()!;
      crypto =
          '$root/${Platform.isMacOS ? 'libcrypto.4.dylib' : 'libcrypto.so.4'}';
    });

    tearDownAll(() => dir.deleteSync(recursive: true));

    test('a libssl that makes no SSL_CTX is refused', () {
      final ssl = _buildLibssl(dir, 'no-context', _noContext);
      expect(
        () => OpenSsl.load(libsslPath: ssl, libcryptoPath: crypto),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            startsWith('libssl: SSL_CTX_new:'),
          ),
        ),
      );
    });

    test('a libssl that does not know MLKEM1024 and mldsa87 is refused', () {
      final ssl = _buildLibssl(dir, 'no-profile', _noProfile);
      expect(
        () => OpenSsl.load(libsslPath: ssl, libcryptoPath: crypto),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            startsWith('libssl does not know MLKEM1024 and mldsa87'),
          ),
        ),
      );
    });
  }, skip: openSslSkip);
}
