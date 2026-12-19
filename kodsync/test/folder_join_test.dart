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
  deviceFolder: replicaOf(),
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

/// Shows its reader the feed files as they were at [freeze], plus its own
/// writes, as a provider that has not yet synced another device's writes.
class _FrozenFeeds implements FolderStore {
  _FrozenFeeds(this._inner);

  final MemoryFolderStore _inner;
  Set<String>? _seen;
  final Set<String> _own = {};

  void freeze() => _seen = _inner.files.keys.toSet();
  void thaw() => _seen = null;

  bool _shown(String path) {
    final seen = _seen;
    return seen == null ||
        !path.startsWith('feeds/') ||
        seen.contains(path) ||
        _own.contains(path);
  }

  @override
  Future<List<String>> list(String dir) async {
    final names = await _inner.list(dir);
    return [
      for (final n in names)
        if (_inner.files.keys.any(
          (p) => (p == '$dir/$n' || p.startsWith('$dir/$n/')) && _shown(p),
        ))
          n,
    ];
  }

  @override
  Future<Uint8List?> read(String path) async =>
      _shown(path) ? _inner.read(path) : null;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final ok = await _inner.writeOnce(path, bytes);
    if (ok) _own.add(path);
    return ok;
  }

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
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
        deviceFolder: replicaOf(),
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
    test('two members that admit at once each bring their device in, and the '
        'add that is not the head is found in the fork', () async {
      final store = MemoryFolderStore();
      final owner = await _createPool(_device('A', 1), store);
      // Two ordinary members, each behind a folder view that can stop showing
      // the other's writes. Adds by the owner do not commute.
      Future<(Kodsync, _FrozenFeeds)> member(String name, int seed) async {
        final lag = _FrozenFeeds(store);
        final m = _device(name, seed, folders: [lag]);
        await m.open();
        final ad = MemoryAdapter();
        final inM = await _offer(owner, m, ad);
        await m.acceptWelcome(inM, digits: inM.digits, adapter: ad);
        return (m, lag);
      }

      final (m1, lag1) = await member('M', 2);
      final (m2, lag2) = await member('N', 3);
      await m1.sync(MemoryAdapter());
      await m2.sync(MemoryAdapter());

      final j1 = _device('J', 4, folders: [store]);
      final j2 = _device('K', 5, folders: [store]);
      await j1.open();
      await j2.open();
      final ad1 = MemoryAdapter();
      final ad2 = MemoryAdapter();
      final o1 = await j1.openOffer(adapter: ad1);
      final o2 = await j2.openOffer(adapter: ad2);
      final a1 = await m1.approveOffer(await m1.readOffer(o1.qrText));
      final a2 = await m2.approveOffer(await m2.readOffer(o2.qrText));
      await revealOffer(m1, a1, j1, o1);
      await revealOffer(m2, a2, j2, o2);

      // Neither member sees the other's admission before it writes its own.
      lag1.freeze();
      lag2.freeze();
      await m1.admitDevice(a1);
      await m2.admitDevice(a2);
      lag1.thaw();
      lag2.thaw();

      final w1 = (await j1.waitForWelcome(o1))!;
      final w2 = (await j2.waitForWelcome(o2))!;
      expect(w1.welcome.chainSeq, w2.welcome.chainSeq);
      await j1.acceptWelcome(w1, digits: w1.digits, adapter: ad1);
      await j2.acceptWelcome(w2, digits: w2.digits, adapter: ad2);
      expect(j1.pool?.poolId, owner.pool?.poolId);
      expect(j2.pool?.poolId, owner.pool?.poolId);
    });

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
