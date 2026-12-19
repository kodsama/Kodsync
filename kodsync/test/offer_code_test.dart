import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

final _secret = Uint8List(32);

Matcher _refused(String code) =>
    throwsA(isA<InvalidCodeException>().having((e) => e.code, 'code', code));

void main() {
  test('a server offer reads its app and server, and nothing secret', () {
    final code = OfferCode.parse(
      buildQrText(
        app: 'notes',
        secret: _secret,
        server: Uri.parse('https://other.example.com'),
        defaultServer: Uri.parse('https://sync.example.com'),
      ),
      expectedApp: 'notes',
    );
    expect(code.app, 'notes');
    expect(code.server, Uri.parse('https://other.example.com'));
    expect(code.direct, isFalse);
  });

  test('a peer offer reads as one', () {
    final code = OfferCode.parse(
      buildQrText(
        app: 'notes',
        secret: _secret,
        endpoints: const ['192.0.2.7:4100'],
        fingerprint: Uint8List(48),
      ),
      expectedApp: 'notes',
    );
    expect(code.direct, isTrue);
    expect(code.server, isNull);
  });

  test('each unusable code names its reason', () {
    expect(
      () => OfferCode.parse('https://example.com', expectedApp: 'notes'),
      _refused('not_a_code'),
    );
    final other = buildQrText(app: 'photos', secret: _secret);
    expect(
      () => OfferCode.parse(other, expectedApp: 'notes'),
      _refused('other_app'),
    );
    expect(
      () => OfferCode.parse(
        other.replaceFirst('v=3', 'v=2'),
        expectedApp: 'photos',
      ),
      _refused('unsupported_version'),
    );
    expect(
      () => OfferCode.parse(
        other.replaceFirst(RegExp('s=[^&]*'), 's=short'),
        expectedApp: 'photos',
      ),
      _refused('invalid_code'),
    );
  });
}
