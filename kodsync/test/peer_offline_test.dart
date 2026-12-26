import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/testing.dart';
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;

/// A server that refuses every connection, as an unplugged or absent server does.
Env _unreachable() => Env(
  Uri.parse('https://sync.test'),
  MockClient((_) async => throw const SocketException('no route to host')),
);

FolderMode _peerFolder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-offline-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

/// B joins A's peer pool over loopback. Neither device uses the server.

/// [d]'s app opened again over the same storage and folder, as after a
/// restart. Nothing held in memory survives.
Future<Kodsync> _restart(TestDevice d, Env env, FolderMode folder) async {
  final again = Kodsync(
    config: SyncConfig(
      appId: 'notes',
      server: env.server,
      client: 'notes/2.3.1',
      platform: 'test',
      deviceName: 'restarted',
    ),
    secrets: d.secrets,
    httpClient: env.client,
    sleep: (_) async {},
    deviceFolder: folder,
    peerHosts: () async => const ['127.0.0.1'],
  );
  await again.open();
  return again;
}

Future<int> _keptPort(TestDevice d) async =>
    int.parse(utf8.decode((await d.secrets.read('kodsync.notes.peer-port'))!));

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  late Env env;

  setUp(() {
    env = _unreachable();
  });

  group('a peer pool with no server', () {
    test('a round runs and names the rendezvous as the failed route', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _peerFolder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);

      final round = await a.sync.exchangePresences(['127.0.0.1:1']);
      expect(round.peers, isEmpty);
      expect(round.dropped.map((d) => d.reason), ['server']);

      final report = await a.sync.sync(a.adapter);
      expect(report.peers, isEmpty);
    });

    test('a device joins over the QR endpoint alone', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _peerFolder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _peerFolder(),
        peerHosts: const ['127.0.0.1'],
      );
      await pairDevices(a, b);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    });

    test('an offer that uses no server contacts none, and a member joins '
        'over its endpoints', () async {
      var calls = 0;
      final counted = Env(
        Uri.parse('https://sync.test'),
        MockClient((_) async {
          calls++;
          throw const SocketException('no route to host');
        }),
      );
      final a = await TestDevice.create(env, 'A', deviceFolder: _peerFolder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await TestDevice.create(
        counted,
        'B',
        deviceFolder: _peerFolder(),
        peerHosts: const ['127.0.0.1'],
      );

      final offer = await b.sync.openOffer(
        adapter: b.adapter,
        viaServer: false,
      );
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final (welcome, digits) = await admitOffer(
        a.sync,
        approval,
        b.sync,
        offer,
      );
      expect(calls, 0, reason: 'nothing went to the server');
      await b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);

      // The same device's default offer does try the server.
      final c = await TestDevice.create(
        counted,
        'C',
        deviceFolder: _peerFolder(),
        peerHosts: const ['127.0.0.1'],
      );
      final posted = await c.sync.openOffer(adapter: c.adapter);
      expect(calls, greaterThan(0));
      await c.sync.cancelOffer(posted);
    });

    test('an offer that uses no server and has no address to listen on is '
        'refused as unreachable', () async {
      final b = await TestDevice.create(env, 'B', deviceFolder: _peerFolder());
      await expectLater(
        b.sync.openOffer(adapter: b.adapter, viaServer: false),
        throwsA(isA<DeviceUnreachableException>()),
      );
    });
  });

  test(
    'a new device takes no more snapshot files than its folder allows',
    () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _peerFolder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      for (var i = 0; i < 3; i++) {
        a.adapter.put('notes', 'n$i', 'v$i', modifiedMs: i + 1);
        await a.sync.sync(a.adapter);
      }
      final dir = Directory.systemTemp.createTempSync('kodsync-offline-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: FolderMode(
          store: DirectoryStore(dir.path),
          archive: MemoryFeedArchive(),
          limits: const FolderLimits(filesPerSync: 1),
        ),
        peerHosts: const ['127.0.0.1'],
      );
      final qr = Completer<String>();
      final joined = b.sync.joinPool(
        adapter: b.adapter,
        showQr: qr.complete,
        confirmDigits: (_) => true,
      );
      var stop = false;
      final added = qr.future.then(
        (text) => a.sync.addDevice(
          text,
          confirmDigits: (_) => true,
          cancelled: () => stop,
        ),
      );
      await expectLater(joined, throwsA(isA<PeerException>()));
      stop = true;
      await expectLater(added, throwsA(isA<PeerException>()));
      expect(b.sync.pool, isNull);
    },
    // The member's snapshot send waits out the refused session.
    timeout: const Timeout(Duration(seconds: 90)),
  );

  group('two members with no server', () {
    late TestDevice a;
    late TestDevice b;
    late FolderMode aFolder;
    late FolderMode bFolder;

    setUp(() async {
      aFolder = _peerFolder();
      bFolder = _peerFolder();
      a = await TestDevice.create(
        env,
        'A',
        deviceFolder: aFolder,
        peerHosts: const ['127.0.0.1'],
      );
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      b = await TestDevice.create(
        env,
        'B',
        deviceFolder: bFolder,
        peerHosts: const ['127.0.0.1'],
      );
      await pairDevices(a, b);
    });

    test('sync both ways once paired', () async {
      final serveB = await b.sync.servePeers(
        adapter: b.adapter,
        host: '127.0.0.1',
      );
      addTearDown(serveB.close);
      final serveA = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      addTearDown(serveA.close);

      a.adapter.put('notes', 'n1', 'from A', modifiedMs: 1);
      final fromA = await a.sync.sync(a.adapter);
      expect(fromA.peers.single.error, isNull);
      final toB = await b.sync.sync(b.adapter);
      expect(toB.peers.single.error, isNull);
      expect(b.adapter.text('notes', 'n1'), 'from A');

      b.adapter.put('notes', 'n2', 'from B', modifiedMs: 2);
      await b.sync.sync(b.adapter);
      final toA = await a.sync.sync(a.adapter);
      expect(toA.peers.single.error, isNull);
      expect(a.adapter.text('notes', 'n2'), 'from B');
    });

    test('the member reaches the new device where it answered the QR, '
        'after a restart', () async {
      // B listens again on its offer port. A does not serve, so only the
      // endpoint it kept from pairing can reach B.
      final serveB = await b.sync.servePeers(
        adapter: b.adapter,
        host: '127.0.0.1',
      );
      addTearDown(serveB.close);
      final again = await _restart(a, env, aFolder);
      final report = await again.sync(a.adapter);
      expect(report.peers.single.deviceId, b.sync.device.id);
      expect(report.peers.single.error, isNull);
    });

    test(
      'a session teaches the reached side where the dialer serves',
      () async {
        final serveA = await a.sync.servePeers(
          adapter: a.adapter,
          host: '127.0.0.1',
        );
        addTearDown(serveA.close);
        final serveB = await b.sync.servePeers(
          adapter: b.adapter,
          host: '127.0.0.1',
        );
        expect((await a.sync.sync(a.adapter)).peers.single.error, isNull);
        await serveB.close();

        // B never dialed A. It knows A's endpoint only from A's signed hello.
        final again = await _restart(b, env, bFolder);
        final report = await again.sync(b.adapter);
        expect(report.peers.single.deviceId, a.sync.device.id);
        expect(report.peers.single.error, isNull);
      },
    );

    test('serving takes a free port when the kept one is taken', () async {
      final kept = await _keptPort(b);
      final squatter = await ServerSocket.bind('127.0.0.1', kept);
      addTearDown(squatter.close);
      final serveB = await b.sync.servePeers(
        adapter: b.adapter,
        host: '127.0.0.1',
      );
      addTearDown(serveB.close);
      final port = int.parse(serveB.endpoint.split(':').last);
      expect(port, isNot(kept));
      expect(await _keptPort(b), port);
    });

    test(
      'a member seen this round is dialed before a remembered one',
      () async {
        final seen = PresenceRound(
          observed: null,
          peers: const {
            'zzzz': ['127.0.0.1:1'],
          },
          dropped: const [],
        );
        final outcomes = await a.sync.dialPeers(
          seen,
          a.adapter,
          ownEndpoint: '',
          remembered: {
            b.sync.device.id: ['127.0.0.1:1'],
          },
          cap: 1,
        );
        expect(outcomes.single.deviceId, 'zzzz');
      },
    );

    test(
      'a device that is not an active member is not dialed from memory',
      () async {
        final outcomes = await a.sync.dialPeers(
          const PresenceRound(observed: null, peers: {}, dropped: []),
          a.adapter,
          ownEndpoint: '',
          remembered: const {
            'gone': ['127.0.0.1:1'],
          },
        );
        expect(outcomes, isEmpty);
      },
    );
  });
}
