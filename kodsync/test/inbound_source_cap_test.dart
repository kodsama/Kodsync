import 'dart:async';
import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

late PeerServer _serve;
final List<Socket> _dialed = [];

Future<Socket> _dial() async {
  final socket = await Socket.connect(
    '127.0.0.1',
    int.parse(_serve.endpoint.split(':').last),
  );
  _dialed.add(socket);
  return socket;
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  setUp(() async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final dir = Directory.systemTemp.createTempSync('kodsync-source-cap-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final a = await TestDevice.create(
      env,
      'A',
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
    );
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    _serve = await a.sync.servePeers(adapter: a.adapter, host: '127.0.0.1');
    addTearDown(() async {
      for (final s in _dialed) {
        s.destroy();
      }
      _dialed.clear();
      await _serve.close();
    });
  });

  test(
    'an offer listener holds two handshakes from one source, not a third',
    () async {
      // The same source rule as the server's, on the listener of a new device's
      // offer: a QR holder that stalls its handshake holds one slot per source.
      final newcomer = folderDevice(
        'newcomer',
        6,
        peerHosts: const ['127.0.0.1'],
      );
      addTearDown(newcomer.close);
      await newcomer.open();
      final offer = await newcomer.openOffer(
        adapter: MemoryAdapter(),
        viaServer: false,
      );
      final port = int.parse(
        parseQrText(
          offer.qrText,
          expectedApp: 'notes',
        ).endpoints.single.split(':').last,
      );
      final held = <Socket>[];
      addTearDown(() {
        for (final s in held) {
          s.destroy();
        }
      });
      for (var i = 0; i < 3; i++) {
        held.add(await Socket.connect('127.0.0.1', port));
      }
      await expectLater(
        held[2].drain<void>().timeout(const Duration(milliseconds: 400)),
        completes,
        reason: 'the third connection from one address was closed at once',
      );
      for (final open in held.take(2)) {
        await expectLater(
          open.drain<void>().timeout(const Duration(milliseconds: 200)),
          throwsA(isA<TimeoutException>()),
          reason: 'the first two stay open until the handshake ends',
        );
      }
    },
  );

  test('one source address holds two silent dialers, not a third', () async {
    // Every loopback dialer shares one source address, as a LAN host would.
    // A silent dialer is closed when its first-flight window ends, so the
    // refused third is checked against a window well inside that one.
    final first = await _dial();
    final second = await _dial();
    final third = await _dial();
    await expectLater(
      third.drain<void>().timeout(const Duration(milliseconds: 400)),
      completes,
      reason: 'the third connection from one address was closed at once',
    );
    for (final held in [first, second]) {
      await expectLater(
        held.drain<void>().timeout(const Duration(milliseconds: 200)),
        throwsA(isA<TimeoutException>()),
        reason: 'the first two stay open until their window ends',
      );
    }
  });

  test('an offer handshake that trickles bytes is cut at the inbound bound', () async {
    // A QR holder that keeps one slot by sending a byte at a time is cut at the
    // inbound handshake bound, which is well under the joiner's window.
    final newcomer = folderDevice(
      'newcomer',
      7,
      peerHosts: const ['127.0.0.1'],
    );
    addTearDown(newcomer.close);
    await newcomer.open();
    final offer = await newcomer.openOffer(
      adapter: MemoryAdapter(),
      viaServer: false,
    );
    final port = int.parse(
      parseQrText(
        offer.qrText,
        expectedApp: 'notes',
      ).endpoints.single.split(':').last,
    );
    final socket = await Socket.connect('127.0.0.1', port);
    addTearDown(socket.destroy);
    // The listener may reset the socket when it cuts it: that is the cut.
    unawaited(socket.done.then<void>((_) {}, onError: (Object _) {}));
    // A handshake record header that promises a 16 KiB body, so the listener
    // keeps reading while each byte that follows arrives late.
    socket.add([0x16, 0x03, 0x03, 0x40, 0x00]);
    final trickle = Timer.periodic(const Duration(milliseconds: 500), (_) {
      try {
        socket.add([0]);
      } on Object {
        // The listener has closed the socket; the drain below reports it.
      }
    });
    addTearDown(trickle.cancel);
    await expectLater(
      socket
          .drain<void>()
          .then<void>((_) {}, onError: (Object _) {})
          .timeout(const Duration(seconds: 20)),
      completes,
      reason: 'the handshake is cut at the inbound bound, before 30 s',
    );
  }, timeout: const Timeout(Duration(seconds: 30)));
}
