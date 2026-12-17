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
}
