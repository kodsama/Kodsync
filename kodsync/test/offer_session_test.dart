import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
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

    test('a failed proof write closes the member side and reports the '
        'failure', () async {
      // The proof is the member's last write of the dial, so a first run counts
      // the writes and a second one fails the final of them.
      Future<(int, _FlakyChannel, Future<Object?>)> dial(int failAt) async {
        final (member, served) = await tcpPair();
        final flaky = _FlakyChannel(member, failAt);
        final accepted = acceptOfferTls(
          served,
          identity: joiner,
          secret: seedOf(9),
        ).then<Object?>((tls) => tls).catchError((Object e) => e);
        final dialed = dialOfferTls(
          flaky,
          fingerprint: fingerprint,
          secret: seedOf(9),
        ).then<Object?>((tls) => tls).catchError((Object e) => e);
        final result = await Future.wait([dialed, accepted]);
        final dialWrites = flaky.writes;
        if (result[0] is TlsSession) await (result[0]! as TlsSession).close();
        if (result[1] is TlsSession) await (result[1]! as TlsSession).close();
        return (dialWrites, flaky, Future.value(result[0]));
      }

      final (dialWrites, _, ok) = await dial(-1);
      expect(await ok, isA<TlsSession>());
      final (_, flaky, failed) = await dial(dialWrites - 1);
      expect(await failed, isA<PeerException>());
      expect(flaky.closed, isTrue);
    }, skip: openSslSkip);
  });
}

class _WriteFailure implements Exception {}

/// A channel that fails its [failAt]th write, to break one step of a dial.
class _FlakyChannel implements PeerChannel {
  _FlakyChannel(this._inner, this.failAt);

  final PeerChannel _inner;
  final int failAt;
  int writes = 0;
  bool closed = false;

  @override
  Future<void> write(Uint8List bytes) {
    if (writes++ == failAt) throw _WriteFailure();
    return _inner.write(bytes);
  }

  @override
  Future<Uint8List> read(int count, Duration timeout) =>
      _inner.read(count, timeout);

  @override
  Future<void> close() {
    closed = true;
    return _inner.close();
  }
}
