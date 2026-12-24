import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show kInboundQueueMax;
import 'package:kodsync/src/peer_socket_io.dart' show inboundBucket;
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

  group('the source an unauthenticated handshake counts against', () {
    test('an IPv6 source counts by its /64, so a host with a whole prefix '
        'cannot open a socket per address', () {
      expect(
        inboundBucket('2001:db8:1:2::1'),
        inboundBucket('2001:db8:1:2:ffff:ffff:ffff:9'),
      );
      expect(
        inboundBucket('2001:db8:1:2::1'),
        isNot(inboundBucket('2001:db8:1:3::1')),
      );
    });

    test('an IPv4 source counts by its address', () {
      expect(inboundBucket('192.0.2.7'), '192.0.2.7');
      expect(inboundBucket('192.0.2.7'), isNot(inboundBucket('192.0.2.8')));
    });

    test(
      'an IPv4-mapped IPv6 source counts as the IPv4 address it carries',
      () {
        expect(inboundBucket('::ffff:192.0.2.7'), '192.0.2.7');
      },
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
