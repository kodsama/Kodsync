import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/crypto.dart'
    show SignKey, kKemPubBytes, kSignPubBytes;
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_writer.dart' show segmentSeqOf;
import 'package:kodsync/src/server_store.dart' show RemovalClaim;
import 'package:kodsync/src/folder_store.dart'
    show MemoryFolderStore, checkFolderPath;
import 'package:kodsync/testing.dart'
    show FakeServer, MemoryAdapter, MemorySecretStore;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';
import 'support/webdav_fake.dart';

/// A shared folder whose provider can go offline, as a network share does.
class _Share extends MemoryFolderStore {
  bool down = false;

  /// What every listing throws, as a hostile server answers.
  Object? refusal;

  /// Directories the share refuses to list, as a store refuses a link.
  final Set<String> links = {};

  void _reach() {
    if (down) throw const SocketException('the share is offline');
  }

  @override
  Future<List<String>> list(String dir) async {
    _reach();
    if (refusal case final e?) throw e;
    if (links.contains(dir)) {
      throw KodsyncException('a link in the folder is refused: $dir');
    }
    checkFolderPath(dir);
    return super.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) async {
    _reach();
    return super.read(path);
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    _reach();
    return super.writeOnce(path, bytes);
  }

  @override
  Future<void> delete(String path) async {
    _reach();
    return super.delete(path);
  }
}

/// A device replica whose feed writes fail while [crash] is set, as a disk
/// that fills up would.
class _FailingReplica extends MemoryFolderStore {
  bool crash = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (crash && path.contains('feeds/')) throw StateError('replica full');
    return super.writeOnce(path, bytes);
  }
}

void main() {
  group('a pool with more than one route', () {
    test('a route added later gets every file, and a device that reaches '
        'only it joins and syncs', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      g.ownerAdapter.put('notes', 'n1', 'before', modifiedMs: 1);
      await g.syncAll();

      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      expect(
        await second.list('feeds/${g.owner.device.id}'),
        isNotEmpty,
        reason: 'the new route caught up from the owner\'s replica',
      );

      final late = folderDevice('late', 30, folder: second);
      await late.open();
      final ad = MemoryAdapter();
      final offer = await late.openOffer(adapter: ad);
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      final digits = await revealOffer(g.owner, approval, late, offer);
      await g.owner.admitDevice(approval);
      final welcome = (await late.waitForWelcome(offer))!;
      await late.acceptWelcome(welcome, digits: digits, adapter: ad);
      await late.sync(ad);
      expect(ad.text('notes', 'n1'), 'before');
      expect(late.pool!.routes, hasLength(2));
    });

    test('a route change whose record fails to write keeps the owner on its '
        'routes', () async {
      final first = _Share();
      final second = _Share();
      final replica = _FailingReplica();
      final owner = folderDevice(
        'owner',
        1,
        deviceFolder: FolderMode(store: replica, archive: MemoryFeedArchive()),
      );
      await owner.open();
      await owner.createPool(
        routes: [PoolRoute.folder(folderDescriptor(first))],
      );
      replica.crash = true;
      await expectLater(
        owner.addRoute(PoolRoute.folder(folderDescriptor(second))),
        throwsA(isA<StateError>()),
      );
      replica.crash = false;
      expect(owner.pool!.routes, hasLength(1));

      // The next sync reaches only the route the pool kept: the one that
      // failed was not written to.
      final ad = MemoryAdapter()..put('notes', 'n', 'x', modifiedMs: 1);
      await owner.sync(ad);
      expect(await second.list('feeds/${owner.device.id}'), isEmpty);
      expect(await first.list('feeds/${owner.device.id}'), isNotEmpty);
    });

    test('a member learns a route another added at its next sync', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      expect(g.devices[1].pool!.routes, hasLength(1));
      await g.devices[1].sync(g.adapters[1]);
      expect(g.devices[1].pool!.routes, hasLength(2));
    });

    test('with one route down the devices sync through the other, and the '
        'route catches up when it is back', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      await g.syncAll();

      first.down = true;
      g.ownerAdapter.put('notes', 'n1', 'while down', modifiedMs: 2);
      final report = await g.owner.sync(g.ownerAdapter);
      expect(report.routes.map((r) => r.error == null), [
        false,
        true,
      ], reason: 'the first route is reported down, the second reached');
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'n1'), 'while down');

      first.down = false;
      await g.owner.sync(g.ownerAdapter);
      final owner = g.owner.device.id;
      expect(
        (await first.list('feeds/$owner')).toSet(),
        (await second.list('feeds/$owner')).toSet(),
        reason: 'the route that was down holds what it missed',
      );
    });

    test('junk a route plants at a segment another route holds does not stop '
        'a member reading the honest copy', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      await g.syncAll();

      final owner = g.owner.device.id;
      g.ownerAdapter.put('notes', 'n2', 'v2', modifiedMs: 2);
      await g.owner.sync(g.ownerAdapter);
      final latest = (await second.list('feeds/$owner'))
          .map((n) => segmentSeqOf(n)!)
          .reduce(max);
      first.files['feeds/$owner/$latest.seg'] = Uint8List.fromList(
        List.filled(64, 7),
      );

      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'n2'), 'v2');
    });

    for (final (name, refusal) in [
      ('a refusal', const SyncApiException(403, 'not_permitted', 'no')),
      ('an unproven removal claim', const RemovalClaim(null)),
    ]) {
      test('$name from one route is that route\'s alone, and the devices '
          'sync through the other', () async {
        final first = _Share();
        final second = _Share();
        final g = await folderGroup(2, folder: first);
        await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
        await g.syncAll();

        first.refusal = refusal;
        g.ownerAdapter.put('notes', 'n1', 'past it', modifiedMs: 2);
        final report = await g.owner.sync(g.ownerAdapter);
        expect(report.routes.map((r) => r.error), [refusal, null]);
        await g.devices[1].sync(g.adapters[1]);
        expect(g.adapters[1].text('notes', 'n1'), 'past it');
        expect(g.owner.pool, isNotNull);
      });
    }

    test('a refusal from the only route reachable is thrown', () async {
      final first = _Share();
      final g = await folderGroup(1, folder: first);
      first.refusal = const SyncApiException(403, 'not_permitted', 'no');
      await expectLater(
        g.owner.sync(g.ownerAdapter),
        throwsA(isA<SyncApiException>()),
      );
    });

    test('a pool lists at most kMaxPoolRoutes routes', () async {
      final first = _Share();
      final g = await folderGroup(2, folder: first);
      final owner = [for (var i = 1; i < kMaxPoolRoutes; i++) _Share()];
      for (final share in owner) {
        await g.owner.addRoute(PoolRoute.folder(folderDescriptor(share)));
      }
      expect(g.owner.pool!.routes, hasLength(kMaxPoolRoutes));
      await expectLater(
        g.owner.addRoute(PoolRoute.folder(folderDescriptor(_Share()))),
        throwsStateError,
      );

      // A member that listed its own routes before it read the owner's
      // keeps at most the cap once it reads them.
      for (var i = 0; i < 3; i++) {
        await g.devices[1].addRoute(
          PoolRoute.folder(folderDescriptor(_Share())),
        );
      }
      await g.devices[1].sync(g.adapters[1]);
      expect(g.devices[1].pool!.routes, hasLength(kMaxPoolRoutes));

      final fresh = folderDevice('fresh', 41, folder: first);
      await fresh.open();
      await expectLater(
        fresh.createPool(
          routes: [
            for (var i = 0; i <= kMaxPoolRoutes; i++)
              PoolRoute.folder(folderDescriptor(_Share())),
          ],
        ),
        throwsArgumentError,
      );
    });

    test('a server that refuses the connection is reported down, and the '
        'sync goes on through the other route', () async {
      final first = _Share();
      final g = await folderGroup(2, folder: first);
      final fake = await WebDavFake.start();
      var stopped = false;
      addTearDown(() async {
        if (!stopped) await fake.close();
      });
      final dav = fake.store();
      addTearDown(dav.close);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(dav)));
      await g.syncAll();

      stopped = true;
      await fake.close();
      g.ownerAdapter.put('notes', 'n1', 'refused', modifiedMs: 2);
      final report = await g.owner.sync(g.ownerAdapter);
      expect(report.routes.map((r) => r.error == null), [true, false]);
      expect(report.routes.last.error, isA<RouteUnavailableException>());
      expect(report.pushed, 1, reason: 'the reachable route took the change');
    });

    test('a leave with one route down holds on the other, and a member '
        'carries the removal to the route when it is back', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      await g.syncAll();
      final leaver = g.devices[1].device.id;

      first.down = true;
      await g.devices[1].leavePool(adapter: g.adapters[1]);
      expect(g.devices[1].pool, isNull);

      await g.owner.sync(g.ownerAdapter);
      expect(
        (await g.owner.status()).members
            .singleWhere((m) => m.id == leaver)
            .status,
        'removed',
      );
      first.down = false;
      await g.owner.sync(g.ownerAdapter);
      expect(
        (await first.list('feeds/$leaver')).toSet(),
        (await second.list('feeds/$leaver')).toSet(),
        reason: 'the removal reached the route that was down',
      );
    });

    test('a delete with one route down throws and writes nothing', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      await g.syncAll();
      final owner = g.owner.device.id;
      final before = await second.list('feeds/$owner');

      first.down = true;
      await expectLater(g.owner.deletePool(), throwsA(isA<SocketException>()));
      expect(g.owner.pool, isNotNull);
      expect(await second.list('feeds/$owner'), before);

      first.down = false;
      await g.owner.deletePool();
      expect(g.owner.pool, isNull);
      expect(await first.list('feeds/$owner'), hasLength(1));
      expect(await second.list('feeds/$owner'), hasLength(1));
    });

    test('with every route down a sync still commits locally and reports '
        'each route', () async {
      final share = _Share();
      final g = await folderGroup(2, folder: share);
      share.down = true;
      g.ownerAdapter.put('notes', 'n1', 'offline', modifiedMs: 3);
      final report = await g.owner.sync(g.ownerAdapter);
      expect(report.pushed, 1);
      expect(report.routes.single.error, isA<SocketException>());

      share.down = false;
      await g.owner.sync(g.ownerAdapter);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'n1'), 'offline');
    });

    test('a removed route is dropped by every member, and the last one '
        'stays', () async {
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      await g.devices[1].sync(g.adapters[1]);
      await g.devices[1].removeRoute(PoolRoute.folder(folderDescriptor(first)));
      await g.owner.sync(g.ownerAdapter);
      expect(g.owner.pool!.routes, [
        PoolRoute.folder(folderDescriptor(second)),
      ]);
      await expectLater(
        g.owner.removeRoute(PoolRoute.folder(folderDescriptor(second))),
        throwsA(isA<KodsyncException>()),
      );
    });

    test(
      'a folder entry that is not one name does not stop a server route',
      () async {
        final fake = FakeServer();
        final share = _Share();
        final g = await folderGroup(1, folder: share);
        share.files['feeds/a:b/0.seg'] = Uint8List.fromList([1]);
        final bridge = folderDevice(
          'bridge',
          1,
          secrets: g.secrets[0],
          folder: share,
          httpClient: fake.client,
        );
        await bridge.open();
        await bridge.addRoute(const PoolRoute.server());
        expect(fake.pools, hasLength(1), reason: 'the server took the pool');
      },
    );

    test('a member feed the folder refuses to list does not stop a server '
        'route', () async {
      final fake = FakeServer();
      final share = _Share();
      final g = await folderGroup(2, folder: share);
      share.links.add('feeds/${g.devices[1].device.id}');
      final bridge = folderDevice(
        'bridge',
        1,
        secrets: g.secrets[0],
        folder: share,
        httpClient: fake.client,
      );
      await bridge.open();
      await bridge.addRoute(const PoolRoute.server());
      expect(fake.pools, hasLength(1), reason: 'the server took the pool');
    });

    test('a pool mixes routes: a device on the folder alone and one on the '
        'server alone sync through the device that reaches both', () async {
      final fake = FakeServer();
      final share = _Share();
      final g = await folderGroup(1, folder: share);
      // The owner restarts with the server's client, as an app on a network
      // that reaches both would.
      final bridge = folderDevice(
        'bridge',
        1,
        secrets: g.secrets[0],
        folder: share,
        httpClient: fake.client,
      );
      await bridge.open();
      await bridge.addRoute(const PoolRoute.server());
      expect(fake.pools, hasLength(1), reason: 'the server took the pool');

      // A device that cannot open the folder joins through the server alone.
      final serverOnly = Kodsync(
        config: SyncConfig(
          appId: folderTestApp,
          server: Uri.parse('https://sync.test'),
          client: 'notes/1',
          platform: 'test',
          deviceName: 'phone',
        ),
        secrets: MemorySecretStore(),
        random: Random(40),
        sleep: (_) async {},
        httpClient: fake.client,
        deviceFolder: replicaOf(),
        directJoin: false,
      );
      await serverOnly.open();
      final phone = MemoryAdapter();
      final offer = await serverOnly.openOffer(adapter: phone);
      final approval = await bridge.approveOffer(
        await bridge.readOffer(offer.qrText),
      );
      final digits = await revealOffer(bridge, approval, serverOnly, offer);
      await bridge.admitDevice(approval);
      final welcome = (await serverOnly.waitForWelcome(offer))!;
      await serverOnly.acceptWelcome(welcome, digits: digits, adapter: phone);
      expect(serverOnly.pool!.routes, hasLength(2));

      phone.put('notes', 'p1', 'from the phone', modifiedMs: 1);
      final report = await serverOnly.sync(phone);
      // The phone cannot open the shared folder, so that route is reported
      // with its error and the server route carries the sync.
      expect(
        report.routes.where((r) => r.error == null).single.route,
        isA<ServerPoolRoute>(),
      );
      expect(
        report.routes.where((r) => r.error != null).single.route,
        isA<FolderPoolRoute>(),
      );

      // The bridge reads the server and writes the folder.
      final bridgeAdapter = MemoryAdapter();
      await bridge.sync(bridgeAdapter);
      expect(bridgeAdapter.text('notes', 'p1'), 'from the phone');
      expect(
        await share.list('feeds/${serverOnly.device.id}'),
        isNotEmpty,
        reason: "the phone's feed reached the folder through the bridge",
      );
    });

    test('junk a route plants in the feeds does not stop a member registering '
        'the pool on a server', () async {
      final fake = FakeServer();
      final first = _Share();
      final second = _Share();
      final g = await folderGroup(2, folder: first);
      await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));
      await g.syncAll();

      final owner = g.owner.device.id;
      final signer = SignKey.fromSeed(Uint8List.fromList(List.filled(32, 5)));
      // A segment whose chain entry does not parse, and bytes no segment reads.
      first.files['feeds/$owner/0.seg'] = await buildSegment(
        app: folderTestApp,
        poolId: g.poolId,
        deviceId: owner,
        seq: 0,
        prev: Uint8List(64),
        entries: [FeedEntry(FeedKind.chain, Uint8List(3))],
        signer: signer,
        random: Random(1),
      );
      first.files['feeds/$owner/5.seg'] = Uint8List.fromList(
        List.filled(20, 7),
      );

      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        folder: first,
        httpClient: fake.client,
      );
      await member.open();
      await member.addRoute(const PoolRoute.server());
      final server = fake.pools[normalizePoolId(g.poolId)]!;
      expect(server.devices[member.device.id]!.status, 'active');
    });

    test('a member that did not create the pool registers it on a server, '
        'and a stranger holding the genesis entry cannot', () async {
      final fake = FakeServer();
      final share = _Share();
      final g = await folderGroup(2, folder: share);
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        folder: share,
        httpClient: fake.client,
      );
      await member.open();
      await member.addRoute(const PoolRoute.server());
      final server = fake.pools[normalizePoolId(g.poolId)]!;
      expect(server.devices[member.device.id]!.status, 'active');
      expect(server.devices[g.owner.device.id]!.status, 'invited');

      // A stranger who read the genesis entry off a route is not admitted.
      final ownerId = g.owner.device.id;
      final seg = Segment.parse((await share.read('feeds/$ownerId/0.seg'))!);
      final genesis = seg.entries.firstWhere(
        (e) =>
            e.kind == FeedKind.chain &&
            ChainEntry.parse(e.bytes).kind == ChainKind.genesis,
      );
      final stranger = FakeServer();
      await expectLater(
        SyncApi(
          Uri.parse('https://sync.test'),
          client: stranger.client,
        ).createFeedPool(
          poolId: normalizePoolId(g.poolId)!,
          app: folderTestApp,
          protocol: kProtocolVersion,
          device: DeviceIn(
            id: 'strangerAAAAAAAAAAAAAA',
            signPub: Uint8List(kSignPubBytes),
            boxPub: Uint8List(kKemPubBytes),
            platform: 'test',
            client: 'x/1',
            library: kLibraryVersion,
            protocolMin: kProtocolVersion,
            protocolMax: kProtocolVersion,
          ),
          chain: genesis.bytes,
          challenge: 'unanswered',
          signature: Uint8List(0),
        ),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'device_not_member',
          ),
        ),
      );
      expect(stranger.pools, isEmpty);
    });

    test('a registration by the creator whose signature does not verify is '
        'refused and leaves no pool', () async {
      final fake = FakeServer();
      final share = _Share();
      final g = await folderGroup(2, folder: share);
      final seg = Segment.parse(
        (await share.read('feeds/${g.owner.device.id}/0.seg'))!,
      );
      final genesis = seg.entries.firstWhere(
        (e) =>
            e.kind == FeedKind.chain &&
            ChainEntry.parse(e.bytes).kind == ChainKind.genesis,
      );
      final body = ChainBody.parse(
        ChainKind.genesis,
        ChainEntry.parse(genesis.bytes).payload,
      );
      final api = SyncApi(Uri.parse('https://sync.test'), client: fake.client);
      final challenge = await api.challenge();
      await expectLater(
        api.createFeedPool(
          poolId: normalizePoolId(g.poolId)!,
          app: folderTestApp,
          protocol: kProtocolVersion,
          device: DeviceIn(
            id: body.deviceId!,
            signPub: body.signPub!,
            boxPub: body.boxPub!,
            platform: 'test',
            client: 'x/1',
            library: kLibraryVersion,
            protocolMin: kProtocolVersion,
            protocolMax: kProtocolVersion,
          ),
          chain: genesis.bytes,
          challenge: challenge.challenge,
          signature: Uint8List(1),
        ),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'signature_invalid',
          ),
        ),
      );
      expect(fake.pools, isEmpty);
    });

    test(
      'a route the app cannot open is refused before it is listed',
      () async {
        final g = await folderGroup(1);
        await expectLater(
          g.owner.addRoute(const PoolRoute.folder({'folder': 'nowhere'})),
          throwsA(anything),
        );
        expect(g.owner.pool!.routes, hasLength(1));
      },
    );
  });

  test('a route record naming a loopback origin other than the configured one '
      'is never dialed by a device with production\'s loopback rule', () async {
    final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(listener.close);
    var armed = false;
    var dialed = false;
    listener.listen((socket) {
      if (armed) dialed = true;
      socket.destroy();
    });
    // The owner registers the route on a fake server, which answers whatever
    // host it is given, so the route record is written with no dial to the
    // listener. Only the joiner's sync is measured.
    final server = FakeServer();
    final g = await folderGroup(
      2,
      productionJoiners: true,
      ownerHttpClient: server.client,
    );
    await g.owner.addRoute(
      PoolRoute.server(Uri.parse('https://127.0.0.1:${listener.port}')),
    );
    // The first sync adopts the route; the sync after it opens the route.
    await g.devices[1].sync(g.adapters[1]);
    armed = true;
    try {
      await g.devices[1].sync(g.adapters[1]);
    } on Object {
      // The refused route may fail the sync; what matters is that nothing dialed.
    }
    expect(dialed, isFalse);
  });
}
