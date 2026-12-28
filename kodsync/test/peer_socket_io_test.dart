import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:test/test.dart';

import 'tls/support/tls_support.dart';

void main() {
  test(
    'a loopback endpoint is refused only when loopback is not allowed',
    () async {
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      final accepted = listener.connections.first;
      await expectLater(
        dialPeer('127.0.0.1', listener.port, allowLoopback: false),
        throwsA(isA<PeerException>()),
      );
      await expectLater(
        dialPeer('localhost', listener.port, allowLoopback: false),
        throwsA(isA<PeerException>()),
      );
      final channel = await dialPeer(
        '127.0.0.1',
        listener.port,
        allowLoopback: true,
      );
      addTearDown(channel.close);
      (await accepted).close();
    },
  );

  test('a loopback endpoint is refused unless the caller allows it', () async {
    final listener = await listenPeer('127.0.0.1', 0);
    addTearDown(listener.close);
    await expectLater(
      dialPeer('127.0.0.1', listener.port),
      throwsA(isA<PeerException>()),
    );
  });

  test(
    'a name that does not resolve within the dial timeout is unreachable',
    () async {
      // A resolver that never answers must not hold the dial past its timeout.
      final never = Completer<List<InternetAddress>>();
      await expectLater(
        dialPeer(
          'slow.test',
          9,
          timeout: const Duration(milliseconds: 200),
          lookup: (_) => never.future,
          allowLoopback: true,
        ),
        throwsA(isA<PeerUnreachableException>()),
      ).timeout(const Duration(seconds: 5));
    },
  );

  test('reads come out in order across chunks of any size', () async {
    final channel = StreamPeerChannel(
      input: Stream.fromIterable(<List<int>>[
        [1, 2],
        [],
        [3, 4, 5],
        [6],
      ]),
      send: (_) async {},
      closeOutput: () async {},
    );
    const wait = Duration(seconds: 5);
    expect(await channel.read(1, wait), [1]);
    expect(await channel.read(4, wait), [2, 3, 4, 5]);
    expect(await channel.read(1, wait), [6]);
    await expectLater(channel.read(1, wait), throwsA(isA<PeerException>()));
  });

  test('a read that trickles in past its timeout in all is cut off', () async {
    // Each chunk comes within the timeout, so only the read's total can end it.
    final channel = StreamPeerChannel(
      input: Stream.periodic(
        const Duration(milliseconds: 200),
        (i) => [i],
      ).take(10),
      send: (_) async {},
      closeOutput: () async {},
    );
    final watch = Stopwatch()..start();
    await expectLater(
      channel.read(4, const Duration(milliseconds: 500)),
      throwsA(isA<PeerUnreachableException>()),
    );
    expect(watch.elapsed, lessThan(const Duration(seconds: 1)));
  });

  test(
    'a close returns although the peer never reads what is queued',
    () async {
      final (sender, idle) = await tcpPair();
      addTearDown(idle.close);
      // Far more than the socket buffers hold, so the write stays pending.
      unawaited(
        sender
            .write(Uint8List(32 * 1024 * 1024))
            .then<void>((_) {}, onError: (Object _) {}),
      );
      await sender.close().timeout(const Duration(seconds: 10));
    },
  );

  test(
    'an IPv4-mapped IPv6 address is dialed as the IPv4 address it names',
    () async {
      final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(listener.close);
      final accepted = listener.first.timeout(const Duration(seconds: 5));
      final channel = await dialPeer(
        '::ffff:127.0.0.1',
        listener.port,
        allowLoopback: true,
      );
      addTearDown(channel.close);
      expect((await accepted).remoteAddress.address, '127.0.0.1');
    },
  );

  test('a write after close is a PeerUnreachableException', () async {
    final (sender, idle) = await tcpPair();
    addTearDown(idle.close);
    await sender.close();
    await expectLater(
      sender.write(Uint8List(1)),
      throwsA(isA<PeerUnreachableException>()),
    );
  });

  test('with no IPv6 bind, the listener serves every IPv4 interface', () async {
    final binds = <Object>[];
    final listener = await listenPeer(
      null,
      0,
      bind: (address, port) async {
        binds.add(address);
        if (address == InternetAddress.anyIPv6) {
          throw const SocketException('IPv6 is off');
        }
        return ServerSocket.bind(address, port);
      },
    );
    addTearDown(listener.close);
    expect(binds, [InternetAddress.anyIPv6, InternetAddress.anyIPv4]);
    final channel = await dialPeer(
      '127.0.0.1',
      listener.port,
      allowLoopback: true,
    );
    addTearDown(channel.close);
  });

  for (final error in [
    const SocketException('connection reset'),
    OSError('broken pipe'),
  ]) {
    test('a read whose socket fails with $error is a PeerException', () async {
      final channel = StreamPeerChannel(
        input: Stream.error(error),
        send: (_) async {},
        closeOutput: () async {},
      );
      await expectLater(
        channel.read(1, const Duration(seconds: 5)),
        throwsA(isA<PeerException>()),
      );
    });

    test('a write whose socket fails with $error is a PeerException', () async {
      final channel = StreamPeerChannel(
        input: Stream.empty(),
        send: (_) async => throw error,
        closeOutput: () async {},
      );
      await expectLater(
        channel.write(Uint8List(1)),
        throwsA(isA<PeerException>()),
      );
    });
  }
}
