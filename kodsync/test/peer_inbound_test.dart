import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show kInboundQueueMax;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';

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
    final dir = Directory.systemTemp.createTempSync('kodsync-inbound-');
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

  test('bytes that are not a TLS handshake close the connection', () async {
    final socket = await _dial();
    // A record type no TLS peer sends: the handshake fails at once.
    socket.add([0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    await socket.flush();
    await expectLater(
      socket.drain<void>().timeout(const Duration(seconds: 5)),
      completes,
      reason: 'the device closed the connection',
    );
  });

  test('an inbound connection past the queue cap is closed unread', () async {
    // Silent dialers hold the queue. The one past the cap is closed at once.
    for (var i = 0; i < kInboundQueueMax; i++) {
      await _dial();
    }
    final extra = await _dial();
    await expectLater(
      extra.drain<void>().timeout(const Duration(seconds: 5)),
      completes,
      reason: 'the connection past the cap was closed',
    );
  });
}
