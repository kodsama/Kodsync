import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';
import 'support/admit.dart';
import 'support/folder_group.dart';

const _app = 'notes';

Kodsync _device(
  String name,
  int seed, {
  List<FolderStore> folders = const [],
  Future<void> Function(Duration)? sleep,
}) => Kodsync(
  config: SyncConfig(
    appId: _app,
    server: Uri.parse('https://sync.test'),
    client: 'notes/1',
    platform: 'test',
    deviceName: name,
  ),
  secrets: MemorySecretStore(),
  state: MemorySyncStateStore(),
  random: Random(seed),
  sleep: sleep ?? (_) async {},
  // One archive for every folder, as an app gives it.
  openFolder: openTestFolder(MemoryFeedArchive()),
  joinFolders: [for (final f in folders) folderDescriptor(f)],
);

Future<Kodsync> _createPool(Kodsync device, FolderStore store) async {
  await device.open();
  await device.createPool(
    mode: PoolMode.folder,
    folder: folderDescriptor(store),
  );
  return device;
}

/// The member answers the joiner's offer through a folder both reach.
Future<IncomingWelcome> _offer(
  Kodsync member,
  Kodsync joiner,
  MemoryAdapter adapter,
) async {
  final offer = await joiner.openOffer(adapter: adapter);
  final approval = await member.approveOffer(
    await member.readOffer(offer.qrText),
  );
  final (incoming, _) = await admitOffer(member, approval, joiner, offer);
  return incoming!;
}

/// Hides the feed segments from its reader until [open] runs, as a folder the
/// provider has not yet synced would look to a device.
class _SyncLagFolder implements FolderStore {
  _SyncLagFolder(this._inner);

  final FolderStore _inner;
  bool _hidden = true;

  void open() => _hidden = false;

  @override
  Future<List<String>> list(String dir) async {
    if (_hidden && dir.startsWith('feeds')) return [];
    return _inner.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) async {
    if (_hidden && path.startsWith('feeds/')) return null;
    return _inner.read(path);
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) =>
      _inner.writeOnce(path, bytes);

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
}

/// The record versions in [store] that carry the tombstone flag. The flag is
/// the second header byte, which is not sealed.
Future<List<RecordVersion>> _tombstones(FolderStore store) async {
  const tombstoneFlag = 2;
  final out = <RecordVersion>[];
  for (final dev in await store.list('feeds')) {
    for (final name in await store.list('feeds/$dev')) {
      final raw = await store.read('feeds/$dev/$name');
      if (raw == null) continue;
      for (final e in Segment.parse(raw).entries) {
        if (e.kind != FeedKind.record) continue;
        final version = RecordVersion.parse(e.bytes);
        if (version.envelope[1] & tombstoneFlag != 0) out.add(version);
      }
    }
  }
  return out;
}

void main() {
  group('leaving a folder pool', () {
    test('tombstones the member record before the removal', () async {
      final fx = MemoryFolderStore();
      final fy = MemoryFolderStore();
      final x = await _createPool(_device('A', 1), fx);
      final b = _device('B', 2, folders: [fx, fy]);
      await b.open();
      final adX = MemoryAdapter();
      final inX = await _offer(x, b, adX);
      final adB = MemoryAdapter();
      await b.acceptWelcome(inX, digits: inX.digits, adapter: adX);
      expect(await _tombstones(fx), isEmpty);

      await b.leavePool(adapter: adB);

      final tombstones = await _tombstones(fx);
      expect(tombstones, hasLength(1));
      expect(tombstones.single.parents, isNotEmpty);
      expect(b.pool, isNull);
    });
  });

  group('joining a folder pool from a hosted pool', () {
    test('leaves the hosted pool before the folder welcome is kept', () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final host = await TestDevice.create(env, 'H');
      await host.sync.createPool();
      final fy = MemoryFolderStore();
      final b = await TestDevice.create(
        env,
        'B',
        openFolder: openTestFolder(MemoryFeedArchive()),
        joinFolders: [folderDescriptor(fy)],
      );
      await b.joinThrough(host);
      final hostedPool = b.sync.pool!.poolId;
      final bId = b.sync.device.id;

      final y = await _createPool(_device('C', 3), fy);
      final adY = MemoryAdapter();
      final inY = await _offer(y, b.sync, adY);
      await b.sync.acceptWelcome(inY, digits: inY.digits, adapter: adY);

      expect(b.sync.pool?.poolId, y.pool?.poolId);
      expect(server.pools[hostedPool]!.devices[bId]!.status, 'removed');
      expect(
        server.pools[hostedPool]!.devices[host.sync.device.id]!.status,
        'active',
      );
    });
  });

  group('joining a folder pool', () {
    test('leaves the folder pool the device was in first', () async {
      final fx = MemoryFolderStore();
      final fy = MemoryFolderStore();
      final x = await _createPool(_device('A', 1), fx);
      final b = _device('B', 2, folders: [fx, fy]);
      await b.open();
      final adX = MemoryAdapter();
      final inX = await _offer(x, b, adX);
      await b.acceptWelcome(inX, digits: inX.digits, adapter: adX);

      final y = await _createPool(_device('C', 3), fy);
      final adY = MemoryAdapter();
      final inY = await _offer(y, b, adY);
      final before = fx.files.length;
      await b.acceptWelcome(inY, digits: inY.digits, adapter: adY);

      expect(b.pool?.poolId, y.pool?.poolId);
      // The leave is one segment in the old pool's folder: the tombstone, the
      // remove entry and the cut together.
      expect(fx.files.length, before + 1);
    });

    test(
      'reads the welcome again while the admission is not yet visible',
      () async {
        final raw = MemoryFolderStore();
        final a = await _createPool(_device('A', 1), raw);
        final lag = _SyncLagFolder(raw);
        final b = _device(
          'B',
          2,
          folders: [lag],
          sleep: (_) async => lag.open(),
        );
        await b.open();
        final adB = MemoryAdapter();
        final inc = await _offer(a, b, adB);

        await b.acceptWelcome(inc, digits: inc.digits, adapter: adB);
        expect(b.pool?.poolId, a.pool?.poolId);
      },
    );

    test(
      'refuses a welcome whose chain entry the folder does not hold',
      () async {
        final raw = MemoryFolderStore();
        final a = await _createPool(_device('A', 1), raw);
        final b = _device('B', 2, folders: [raw]);
        await b.open();
        final adB = MemoryAdapter();
        final inc = await _offer(a, b, adB);
        final w = inc.welcome;
        final forged = IncomingWelcome(
          welcome: Welcome(
            app: w.app,
            server: w.server,
            poolId: w.poolId,
            protocol: w.protocol,
            keyword: w.keyword,
            currentEpoch: w.currentEpoch,
            epochs: w.epochs,
            deviceId: w.deviceId,
            invitedById: w.invitedById,
            invitedByName: w.invitedByName,
            invitedAtMs: w.invitedAtMs,
            chainSeq: w.chainSeq,
            chainHash: Uint8List(64),
            folder: w.folder,
          ),
          server: inc.server,
          replacesPoolKeyword: inc.replacesPoolKeyword,
          compatibility: inc.compatibility,
          digits: inc.digits,
          folder: inc.folder,
        );

        await expectLater(
          b.acceptWelcome(forged, digits: inc.digits, adapter: adB),
          throwsA(isA<IntegrityException>()),
        );
        expect(b.pool, isNull);
      },
    );

    test(
      'refuses a welcome whose epoch 1 wrap carries another naming key',
      () async {
        final raw = MemoryFolderStore();
        final a = await _createPool(_device('A', 1), raw);
        final b = _device('B', 2, folders: [raw]);
        await b.open();
        final adB = MemoryAdapter();
        final inc = await _offer(a, b, adB);
        final w = inc.welcome;
        final first = w.epochs[1]!;
        final forged = IncomingWelcome(
          welcome: Welcome(
            app: w.app,
            server: w.server,
            poolId: w.poolId,
            protocol: w.protocol,
            keyword: w.keyword,
            currentEpoch: w.currentEpoch,
            epochs: {
              ...w.epochs,
              1: EpochKey(
                epoch: 1,
                key: first.key,
                auth: first.auth,
                naming: Uint8List(first.naming.length),
              ),
            },
            deviceId: w.deviceId,
            invitedById: w.invitedById,
            invitedByName: w.invitedByName,
            invitedAtMs: w.invitedAtMs,
            chainSeq: w.chainSeq,
            chainHash: w.chainHash,
            folder: w.folder,
          ),
          server: inc.server,
          replacesPoolKeyword: inc.replacesPoolKeyword,
          compatibility: inc.compatibility,
          digits: inc.digits,
          folder: inc.folder,
        );

        await expectLater(
          b.acceptWelcome(forged, digits: inc.digits, adapter: adB),
          throwsA(isA<IntegrityException>()),
        );
        expect(b.pool, isNull);
      },
    );
  });
}
