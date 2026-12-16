import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:test/test.dart';

import 'tls/support/peer_support.dart';
import 'tls/support/tls_support.dart';

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('an offer session', () {
    late TlsIdentity joiner;
    late Uint8List fingerprint;
    setUp(() {
      joiner = deviceIdentity(31);
      fingerprint = keyFingerprint(joiner.publicKey);
    });

    test(
      'opens when the member pins the QR fingerprint and proves the secret',
      () async {
        final r = await offerPair(
          joiner: joiner,
          fingerprint: fingerprint,
          secret: seedOf(9),
          joinerSecret: seedOf(9),
        );
        expect(r.joiner, isNotNull);
        expect(r.member, isNotNull);
        await r.member!.send(Uint8List.fromList([7]));
        expect(await r.joiner!.receive(), [7]);
      },
      skip: openSslSkip,
    );

    test(
      'is refused by the joiner when the member proves another secret',
      () async {
        final r = await offerPair(
          joiner: joiner,
          fingerprint: fingerprint,
          secret: seedOf(4),
          joinerSecret: seedOf(9),
        );
        expect(r.joiner, isNull);
        // TLS 1.3 lets the member finish before the joiner's refusal arrives,
        // so the member's session fails at its first read.
        await expectLater(
          r.member!.receive(timeout: const Duration(seconds: 5)),
          throwsA(isA<PeerException>()),
        );
      },
      skip: openSslSkip,
    );

    test('is refused when the QR fingerprint is another key', () async {
      final r = await offerPair(
        joiner: joiner,
        fingerprint: keyFingerprint(deviceIdentity(32).publicKey),
        secret: seedOf(9),
        joinerSecret: seedOf(9),
      );
      expect(r.member, isNull);
      expect(r.joiner, isNull);
    }, skip: openSslSkip);
  });
}
