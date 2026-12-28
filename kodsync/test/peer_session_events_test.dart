import 'dart:async';
import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;
import 'package:kodsync/src/peer_session.dart' show PeerChannel;
import 'package:kodsync/src/peer_socket_io.dart' show PeerListener, dialPeer;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

FolderMode _folder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-events-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

/// The first session event on [server] that [test] accepts. It subscribes at
/// once, so an event that lands before the caller awaits it is not missed.
Future<PeerSessionEvent> _event(
  PeerServer server,
  bool Function(PeerSessionEvent) test,
) => server.sessions.firstWhere(test).timeout(const Duration(seconds: 20));

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  late FakeServer fake;
  late Env env;

  setUp(() {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
  });

  Future<TestDevice> device(String name) => TestDevice.create(
    env,
    name,
    deviceFolder: _folder(),
    peerHosts: const ['127.0.0.1'],
  );

  Future<PeerServer> serve(TestDevice d) async {
    final server = await d.sync.servePeers(
      adapter: d.adapter,
      host: '127.0.0.1',
    );
    addTearDown(server.close);
    return server;
  }

  test(
    'a removal applied by an inbound session yields a membership event',
    () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await device('B');
      await pairDevices(a, b);
      final c = await device('C');
      await pairDevices(a, c);
      final serveB = await serve(b);
      // B learns C from the owner before the owner removes it.
      await a.sync.sync(a.adapter);

      await a.sync.removeDevice(c.sync.device.id);
      final applied = _event(serveB, (e) => e.membershipChanged);
      await a.sync.sync(a.adapter);

      final event = await applied;
      expect(event.deviceId, a.sync.device.id);
      expect(event.report, isNotNull);
      expect(event.error, isNull);
    },
  );

  test('a session whose handshake fails yields an error event that names no '
      'device', () async {
    final a = await device('A');
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final serveA = await serve(a);

    final failed = _event(serveA, (e) => e.error != null);
    final socket = await Socket.connect(
      '127.0.0.1',
      int.parse(serveA.endpoint.split(':').last),
    );
    addTearDown(socket.destroy);
    // A record type no TLS peer sends: the handshake fails at once.
    socket.add([0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    await socket.flush();

    final event = await failed;
    expect(event.deviceId, isNull);
    expect(event.report, isNull);
  });

  test('a member session that ends before its exchange yields an error event '
      'that names the member', () async {
    final a = await device('A');
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final b = await device('B');
    await pairDevices(a, b);
    final serveB = await serve(b);

    final failed = _event(serveB, (e) => e.error != null);
    final channel = await dialPeer(
      '127.0.0.1',
      int.parse(serveB.endpoint.split(':').last),
      allowLoopback: true,
    );
    final session = await a.sync.openPeerSession(
      channel,
      initiator: true,
      expectPeer: b.sync.device.id,
    );
    // The member waits for the dialer's endpoint, which never comes.
    await session.close();

    final event = await failed;
    expect(event.deviceId, a.sync.device.id);
    expect(event.report, isNull);
    expect(event.error, isNotNull);
  });

  test(
    'a listener that fails reports its error and closes the server',
    () async {
      final listening = StreamController<PeerChannel>();
      final d = await TestDevice.create(
        env,
        'L',
        deviceFolder: _folder(),
        peerHosts: const ['127.0.0.1'],
        listen: (host, port) async => PeerListener.fake(
          port: 1,
          connections: listening.stream,
          close: () async {},
        ),
      );
      await d.sync.createPool(routes: const [PoolRoute.peers()]);
      final server = await d.sync.servePeers(
        adapter: d.adapter,
        host: '127.0.0.1',
      );
      final events = server.sessions.toList();
      listening.addError(const SocketException('the listener failed'));
      final reported = await events;
      expect(reported, hasLength(1));
      expect(reported.single.error, isA<SocketException>());
    },
  );

  test('close() ends the sessions stream', () async {
    final a = await device('A');
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final serveA = await serve(a);
    await serveA.close();
    await expectLater(serveA.sessions, emitsDone);
  });

  test(
    'a change poll that runs during peer sessions meets no integrity error',
    () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await device('B');
      await pairDevices(a, b);
      await serve(a);
      await serve(b);

      final errors = <Object>[];
      final polls = b.sync
          .changes(pollEvery: const Duration(milliseconds: 100))
          .listen((_) {}, onError: errors.add);
      addTearDown(polls.cancel);
      for (var round = 0; round < 3; round++) {
        b.adapter.put('notes', 'b$round', 'v$round', modifiedMs: round + 1);
        await b.sync.sync(b.adapter);
        await a.sync.sync(a.adapter);
      }
      await polls.cancel();
      expect(errors, isEmpty);
    },
  );
}
