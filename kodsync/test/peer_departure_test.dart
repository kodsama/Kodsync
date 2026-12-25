import 'dart:async';
import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

FolderMode _folder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-departure-');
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

Future<PeerSessionEvent> _forgotten(PeerServer server) =>
    _event(server, (e) => e.error is DeviceRemovedException);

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

  group('a peers-only leave', () {
    test('a lone device leaves with no member to tell', () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      await a.sync.leavePool(adapter: a.adapter);
      expect(a.sync.pool, isNull);
    });

    test('reaches the owner, which then no longer lists the leaver', () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await device('B');
      await pairDevices(a, b);
      final serveA = await serve(a);
      await serve(b);
      // The leaver learns the owner's endpoint in a session, as members do.
      await a.sync.sync(a.adapter);

      final taken = _event(serveA, (e) => e.membershipChanged);
      await b.sync.leavePool(adapter: b.adapter);
      expect(b.sync.pool, isNull);
      expect((await taken).error, isNull);

      final status = await a.sync.status();
      expect(
        status.members.singleWhere((m) => m.id == b.sync.device.id).status,
        'removed',
      );
    });

    test('with no member reachable throws and keeps the pool; a later leave '
        'with a member up delivers it', () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await device('B');
      await pairDevices(a, b);
      await serve(b);
      final firstServe = await serve(a);
      await a.sync.sync(a.adapter);
      final wipes = b.adapter.wipes;
      await firstServe.close();

      await expectLater(
        b.sync.leavePool(adapter: b.adapter),
        throwsA(isA<KodsyncException>()),
      );
      expect(b.sync.pool, isNotNull);
      expect(b.adapter.wipes, wipes);

      final serveA = await serve(a);
      final taken = _event(serveA, (e) => e.membershipChanged);
      await b.sync.leavePool(adapter: b.adapter);
      expect(b.sync.pool, isNull);
      await taken;
      final status = await a.sync.status();
      expect(
        status.members.singleWhere((m) => m.id == b.sync.device.id).status,
        'removed',
      );
    });
  });

  group('a peers-only delete', () {
    test('every member up: both members forget the pool', () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await device('B');
      await pairDevices(a, b);
      final c = await device('C');
      await pairDevices(a, c);
      final serveB = await serve(b);
      final serveC = await serve(c);

      final forgotB = _forgotten(serveB);
      final forgotC = _forgotten(serveC);
      await a.sync.deletePool();
      expect(a.sync.pool, isNull);
      await forgotB;
      await forgotC;
      expect(b.sync.pool, isNull);
      expect(c.sync.pool, isNull);
    });

    test(
      'a member down: throws and keeps the pool; a retry with it up completes, '
      'and a member already reached is not asked again',
      () async {
        final a = await device('A');
        await a.sync.createPool(routes: const [PoolRoute.peers()]);
        final b = await device('B');
        await pairDevices(a, b);
        final c = await device('C');
        await pairDevices(a, c);
        final serveB = await serve(b);

        final forgotB = _forgotten(serveB);
        await expectLater(
          a.sync.deletePool(),
          throwsA(isA<KodsyncException>()),
        );
        expect(a.sync.pool, isNotNull);
        await forgotB;
        expect(b.sync.pool, isNull);

        // A restart between the attempts keeps the record of B.
        final again = await a.restart(env);
        final serveC = await serve(c);
        final forgotC = _forgotten(serveC);
        await again.sync.deletePool();
        expect(again.sync.pool, isNull);
        await forgotC;
        expect(c.sync.pool, isNull);
      },
    );

    test('a member that missed the delete learns it at its next sync and '
        'forgets the pool', () async {
      final a = await device('A');
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await device('B');
      await pairDevices(a, b);
      final c = await device('C');
      await pairDevices(a, c);
      await serve(a);
      final serveB = await serve(b);
      final serveC = await serve(c);
      // B learns A's endpoint in this exchange, so it can dial A later.
      await a.sync.sync(a.adapter);
      await serveB.close();

      final forgotC = _forgotten(serveC);
      await expectLater(a.sync.deletePool(), throwsA(isA<KodsyncException>()));
      await forgotC;
      expect(b.sync.pool, isNotNull);

      await serve(b);
      await expectLater(
        b.sync.sync(b.adapter),
        throwsA(isA<DeviceRemovedException>()),
      );
      expect(b.sync.pool, isNull);
    });
  });
}
