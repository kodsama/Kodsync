import 'dart:collection';
import 'dart:typed_data';

import 'package:kodsync/src/codec.dart' show constantTimeEquals, u32;
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/tls/openssl.dart' show TlsIntegrityFailure;
import 'package:test/test.dart';

import 'tls/support/peer_support.dart';
import 'tls/support/tls_support.dart';

/// A channel that can rewrite what it sends once the handshake is done.
class _Tap implements PeerChannel {
  _Tap(this.inner);

  final PeerChannel inner;
  Uint8List Function(Uint8List)? mutate;

  @override
  Future<void> write(Uint8List bytes) =>
      inner.write(mutate?.call(bytes) ?? bytes);

  @override
  Future<Uint8List> read(int count, Duration timeout) =>
      inner.read(count, timeout);

  @override
  Future<void> close() => inner.close();
}

/// A channel whose reads and writes wait before they answer, as a slow peer's do.
class _Trickle implements PeerChannel {
  _Trickle({
    this.delay = const Duration(seconds: 1),
    this.writeDelay = Duration.zero,
  });

  final Duration delay;
  final Duration writeDelay;

  @override
  Future<void> write(Uint8List bytes) => Future<void>.delayed(writeDelay);

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    await Future<void>.delayed(delay);
    return Uint8List(count);
  }

  @override
  Future<void> close() async {}
}

/// A channel that hands out [bytes] a read at a time. Each read waits
/// [pace] for its byte count, and gives up at its timeout as a socket does.
class _Drip implements PeerChannel {
  _Drip(List<int> bytes, this.pace) : _bytes = Queue.of(bytes);

  final Queue<int> _bytes;
  final Duration Function(int count) pace;

  @override
  Future<void> write(Uint8List bytes) async {}

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    await Future<void>.delayed(pace(count)).timeout(
      timeout,
      onTimeout: () => throw const PeerUnreachableException('peer timed out'),
    );
    if (_bytes.length < count) throw const PeerException('stream ended');
    return Uint8List.fromList([
      for (var i = 0; i < count; i++) _bytes.removeFirst(),
    ]);
  }

  @override
  Future<void> close() async {}
}

/// One frame of a message: its u32be length, then [body].
Uint8List _frame(List<int> body) =>
    Uint8List.fromList([...u32(body.length), ...body]);

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('after the TLS handshake', () {
    late PeerSession dialer;
    late PeerSession listener;
    late _Tap tap;

    setUp(() async {
      final dialerId = deviceIdentity(61);
      final listenerId = deviceIdentity(62);
      final (a, b) = await tcpPair();
      tap = _Tap(a);
      final results = await Future.wait<PeerSession>([
        dialMemberTls(
          tap,
          memberKey: listenerId.publicKey,
          identity: dialerId,
        ).then((tls) => PeerSession(tls, peerKey: tls.peerPublicKey)),
        acceptPeerTls(
          b,
          identity: listenerId,
          admit: (key) => constantTimeEquals(key, dialerId.publicKey),
        ).then((tls) => PeerSession(tls, peerKey: tls.peerPublicKey)),
      ]);
      dialer = results[0];
      listener = results[1];
    });
    tearDown(() async {
      await dialer.close();
      await listener.close();
    });

    test('a frame sent by one side arrives whole at the other', () async {
      await dialer.send(Uint8List.fromList([1, 2, 3]));
      expect(await listener.receive(), [1, 2, 3]);
      await listener.send(Uint8List.fromList([4]));
      expect(await dialer.receive(), [4]);
    });

    test('a tampered record is refused, not read as a frame', () async {
      tap.mutate = (bytes) {
        final out = Uint8List.fromList(bytes);
        out[out.length - 1] ^= 0x01;
        return out;
      };
      await dialer.send(Uint8List.fromList('hi'.codeUnits));
      await expectLater(listener.receive(), throwsA(isA<KodsyncException>()));
    });

    test('a replayed record is refused after the first is accepted', () async {
      tap.mutate = (bytes) => Uint8List.fromList([...bytes, ...bytes]);
      await dialer.send(Uint8List.fromList('one'.codeUnits));
      expect(String.fromCharCodes(await listener.receive()), 'one');
      await expectLater(listener.receive(), throwsA(isA<KodsyncException>()));
    });
  }, skip: openSslSkip);

  group('a message read in chunks', () {
    test(
      'that trickles one chunk at a time is cut off at its timeout',
      () async {
        final bytes = [
          for (var i = 0; i < 20; i++) ..._frame([0, 7]),
        ];
        final session = PeerSession(
          _Drip(bytes, (_) => const Duration(milliseconds: 100)),
          peerKey: Uint8List(0),
        );
        final watch = Stopwatch()..start();
        await expectLater(
          session.receive(timeout: const Duration(milliseconds: 500)),
          throwsA(
            isA<PeerUnreachableException>().having(
              (e) => e.message,
              'message',
              'peer timed out',
            ),
          ),
        );
        expect(watch.elapsed, lessThan(const Duration(seconds: 3)));
      },
    );

    test('that arrives at the minimum rate is not cut off', () async {
      final body = [1, ...List.filled(8192, 7)];
      final session = PeerSession(
        _Drip(
          _frame(body),
          (count) =>
              count > 4 ? const Duration(milliseconds: 300) : Duration.zero,
        ),
        peerKey: Uint8List(0),
      );
      final out = await session.receive(
        timeout: const Duration(milliseconds: 100),
      );
      expect(out, hasLength(8192));
    });
  });

  group('connection budget', () {
    test('a peer that trickles bytes is cut off at the budget', () async {
      final trickle = _Trickle();
      final bounded = DeadlineChannel(
        trickle,
        const Duration(milliseconds: 200),
      );
      final watch = Stopwatch()..start();
      await expectLater(
        bounded.read(1000, const Duration(seconds: 20)),
        throwsA(isA<PeerException>()),
      );
      expect(watch.elapsed, lessThan(const Duration(seconds: 5)));
    });

    test('a budget reset gives the connection more time', () async {
      final trickle = _Trickle(delay: const Duration(milliseconds: 5));
      final bounded = DeadlineChannel(
        trickle,
        const Duration(milliseconds: 50),
      );
      bounded.reset(const Duration(seconds: 5));
      expect(await bounded.read(4, const Duration(seconds: 1)), hasLength(4));
    });

    test(
      'a write to a peer that never reads is cut off at the budget',
      () async {
        final stuck = _Trickle(writeDelay: const Duration(seconds: 1));
        final bounded = DeadlineChannel(
          stuck,
          const Duration(milliseconds: 100),
        );
        await expectLater(
          bounded.write(Uint8List(1)),
          throwsA(isA<PeerException>()),
        );
      },
    );
  });

  group('a kit holder', () {
    test('is admitted only with the pool kit key, and the member answers with '
        'its own key', () async {
      final kit = deviceIdentity(71);
      final member = deviceIdentity(72);
      final (a, b) = await tcpPair();
      final results = await Future.wait<Object>([
        dialKitTls(
          a,
          identity: kit,
        ).then<Object>((tls) => tls.peerPublicKey, onError: (Object e) => e),
        acceptPeerTls(
          b,
          identity: member,
          admit: (key) => constantTimeEquals(key, kit.publicKey),
        ).then<Object>((tls) => tls.peerPublicKey, onError: (Object e) => e),
      ]);
      expect(results[0], member.publicKey);
      expect(results[1], kit.publicKey);
    }, skip: openSslSkip);

    test('with another key is refused at the handshake', () async {
      final kit = deviceIdentity(73);
      final stranger = deviceIdentity(74);
      final member = deviceIdentity(75);
      final (a, b) = await tcpPair();
      final results = await Future.wait<Object>([
        dialKitTls(
          a,
          identity: stranger,
        ).then<Object>((_) => 'connected', onError: (Object e) => e),
        acceptPeerTls(
          b,
          identity: member,
          admit: (key) => constantTimeEquals(key, kit.publicKey),
        ).then<Object>((_) => 'connected', onError: (Object e) => e),
      ]);
      // The member refuses the handshake. The joiner's client side finishes
      // before that refusal arrives, so its session fails at the first read.
      expect(results[1], isA<TlsIntegrityFailure>());
    }, skip: openSslSkip);
  });

  test('a peer that stays silent times out and the session closes', () async {
    final (_, b) = await tcpPair();
    await expectLater(
      acceptPeerTls(
        b,
        identity: deviceIdentity(81),
        admit: (_) => true,
        timeout: const Duration(milliseconds: 300),
      ),
      throwsA(isA<PeerException>()),
    );
  }, skip: openSslSkip);
}
