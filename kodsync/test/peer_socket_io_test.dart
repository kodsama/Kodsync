import 'dart:async';
import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:test/test.dart';

import 'tls/support/tls_support.dart';

void main() {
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
}
