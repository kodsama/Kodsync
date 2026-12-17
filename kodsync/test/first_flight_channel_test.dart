import 'dart:async';
import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:test/test.dart';

/// A channel that records what it is asked to write and the read timeouts.
class _Recording implements PeerChannel {
  final List<Uint8List> written = [];
  final List<Duration> readTimeouts = [];

  @override
  Future<void> write(Uint8List bytes) async => written.add(bytes);

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    readTimeouts.add(timeout);
    return Uint8List(count);
  }

  @override
  Future<void> close() async {}
}

/// A channel whose reads never arrive; each read ends at its timeout.
class _Silent implements PeerChannel {
  @override
  Future<void> write(Uint8List bytes) async {}

  @override
  Future<Uint8List> read(int count, Duration timeout) =>
      Completer<Uint8List>().future.timeout(
        timeout,
        onTimeout: () => throw const PeerException('peer timed out'),
      );

  @override
  Future<void> close() async {}
}

void main() {
  group('FirstFlightChannel', () {
    test('writes pass through unchanged', () async {
      final inner = _Recording();
      final channel = FirstFlightChannel(inner, const Duration(seconds: 1));
      await channel.write(Uint8List.fromList([1, 2, 3]));
      expect(inner.written.single, [1, 2, 3]);
    });

    test('the first read waits the shorter first-flight time', () async {
      final inner = _Recording();
      final channel = FirstFlightChannel(inner, const Duration(seconds: 1));
      await channel.read(4, const Duration(seconds: 60));
      await channel.read(4, const Duration(seconds: 60));
      expect(inner.readTimeouts, [
        const Duration(seconds: 1),
        const Duration(seconds: 60),
      ]);
    });

    test(
      'a first read the caller bounds tighter keeps the caller timeout',
      () async {
        final inner = _Recording();
        final channel = FirstFlightChannel(inner, const Duration(seconds: 60));
        await channel.read(4, const Duration(seconds: 2));
        expect(inner.readTimeouts.single, const Duration(seconds: 2));
      },
    );
  });

  group('a punched acceptor', () {
    // The cut is the read timeout the socket receives: an acceptor's first read
    // gets kPunchAttemptTimeout, so a punch that reached a listener which is not
    // the peer is given up at that deadline, not at kPeerTimeout.
    test("an acceptor's first read is cut at the punch attempt time", () async {
      final inner = _Recording();
      final channel = FirstFlightChannel(inner, kPunchAttemptTimeout);
      await channel.read(4, kPeerTimeout);
      await channel.read(4, kPeerTimeout);
      expect(inner.readTimeouts, [kPunchAttemptTimeout, kPeerTimeout]);
    });

    test('a silent acceptor is given up at the punch attempt time', () async {
      final channel = FirstFlightChannel(_Silent(), kPunchAttemptTimeout);
      await expectLater(
        channel.read(4, kPeerTimeout),
        throwsA(isA<PeerException>()),
      );
    });
  });

  group('boundInbound', () {
    test(
      'cuts a silent socket at its first flight, not the read timeout',
      () async {
        final channel = boundInbound(_Silent(), const Duration(seconds: 10));
        final started = DateTime.now();
        await expectLater(
          channel.read(5, const Duration(seconds: 20)),
          throwsA(isA<PeerException>()),
        );
        expect(
          DateTime.now().difference(started),
          lessThan(const Duration(seconds: 3)),
        );
      },
    );
  });
}
