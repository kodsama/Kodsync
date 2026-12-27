import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter, MemorySecretStore;
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/client.dart' show kFullCheckEvery;
import 'package:kodsync/src/feed.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';
import 'support/admit.dart';

const _app = 'notes';

Kodsync _device(
  String name,
  int seed, {
  SecretStore? secrets,
  FeedArchive? archive,
  FolderStore? join,
  FolderStore? store,
  DateTime Function()? clock,
}) => Kodsync(
  // [store] stands in for the folder the pool names, as a provider that
  // serves other bytes would.
  deviceFolder: replicaOf(archive),
  openFolder: store == null
      ? openTestFolder(archive ?? MemoryFeedArchive())
      : (_) =>
            FolderMode(store: store, archive: archive ?? MemoryFeedArchive()),
  joinFolders: [if (join != null) folderDescriptor(join)],
  config: SyncConfig(
    appId: _app,
    server: Uri.parse('https://sync.test'),
    client: 'notes/1',
    platform: 'test',
    deviceName: name,
  ),
  secrets: secrets ?? MemorySecretStore(),
  random: Random(seed),
  sleep: (_) async {},
  clock: clock,
);

/// Fails writes to the sync bases while armed, as a crash would cut them off.
class _CrashingBases implements SecretStore {
  final _inner = MemorySecretStore();
  bool armed = false;

  @override
  Future<Uint8List?> read(String key) => _inner.read(key);

  @override
  Future<void> write(String key, Uint8List value) async {
    if (armed && key.endsWith('.folder-bases')) {
      throw StateError('crashed before the bases were written');
    }
    await _inner.write(key, value);
  }

  @override
  Future<void> delete(String key) => _inner.delete(key);
}

Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));

class _Pair {
  _Pair(this.a, this.b, this.adA, this.adB, this.folder);

  final Kodsync a;
  final Kodsync b;
  final MemoryAdapter adA;
  final MemoryAdapter adB;
  final MemoryFolderStore folder;
}

/// The device that wrote the genesis entry: the pool's creator.
Future<String> _creatorOf(MemoryFolderStore folder) async {
  for (final dev in await folder.list('feeds')) {
    final first = await folder.read('feeds/$dev/0.seg');
    if (first == null) continue;
    for (final e in Segment.parse(first).entries) {
      if (e.kind == FeedKind.chain &&
          ChainEntry.parse(e.bytes).kind == ChainKind.genesis) {
        return dev;
      }
    }
  }
  throw StateError('no genesis segment in the folder');
}

/// Removes the newest segment of [device] from the folder, as a folder that
/// lost or rolled back its writes would show. Returns the path removed.
Future<String> _dropNewest(MemoryFolderStore folder, String device) async {
  final seqs = [
    for (final n in await folder.list('feeds/$device'))
      int.parse(n.split('.').first),
  ];
  final path = 'feeds/$device/${seqs.reduce(max)}.seg';
  folder.files.remove(path);
  return path;
}

/// A folder whose feed writes misbehave: with [failFeeds] set they fail, as a
/// dropped connection does; with [replaceFeeds] set they are acknowledged but
/// stored as other bytes, as a provider that ignores write-once does.
class _FaultyFolder implements FolderStore {
  _FaultyFolder(this.inner);

  final MemoryFolderStore inner;
  bool failFeeds = false;
  bool replaceFeeds = false;
  bool refuseRecoverList = false;
  bool refuseRecoverRead = false;

  @override
  Future<List<String>> list(String dir) async {
    if (refuseRecoverList && dir == 'recover') {
      throw const KodsyncException('simulated refusal of the recover listing');
    }
    return inner.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) async {
    if (refuseRecoverRead && path.startsWith('recover/')) {
      throw const KodsyncException('simulated refusal of a recover read');
    }
    return inner.read(path);
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (failFeeds && path.startsWith('feeds/')) {
      throw const KodsyncException('simulated network error on PUT');
    }
    if (replaceFeeds && path.startsWith('feeds/')) {
      await inner.writeOnce(path, Uint8List(bytes.length));
      return true;
    }
    return inner.writeOnce(path, bytes);
  }

  @override
  Future<void> delete(String path) => inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => inner.modifiedMs(path);
}

/// A store that takes the write of [hidden], shows it once to the writer's own
/// check, then shows nothing at that path, as a provider that drops a write
/// would.
class _HidingFolder implements FolderStore {
  _HidingFolder(this._inner, this._hidden);

  final MemoryFolderStore _inner;
  final String _hidden;
  bool _accepted = false;
  bool _readOnce = false;

  @override
  Future<List<String>> list(String dir) async {
    final names = await _inner.list(dir);
    if (!_readOnce || !_hidden.startsWith('$dir/')) return names;
    final gone = _hidden.substring(dir.length + 1);
    return names.where((n) => n != gone).toList();
  }

  @override
  Future<Uint8List?> read(String path) async {
    if (!_accepted || path != _hidden) return _inner.read(path);
    // The first read after the write, the writer's own check, sees it.
    if (!_readOnce) {
      _readOnce = true;
      return _inner.read(path);
    }
    return null;
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (path == _hidden) _accepted = true;
    return _inner.writeOnce(path, bytes);
  }

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
}

/// A [MemoryAdapter] that runs [beforeApply] at the start of each
/// [applyRemote], as a crash or a person typing mid-sync would.
class _HookedAdapter extends MemoryAdapter {
  _HookedAdapter({super.resolver});

  Future<void> Function()? beforeApply;

  @override
  Future<void> applyRemote(List<IncomingChange> changes) async {
    final hook = beforeApply;
    beforeApply = null;
    await hook?.call();
    await super.applyRemote(changes);
  }
}

/// Device A creates a folder pool; device B joins it through the same folder.
Future<_Pair> _paired({
  ConflictChoice Function(OutgoingChange, IncomingChange)? resolverA,
  ConflictChoice Function(OutgoingChange, IncomingChange)? resolverB,
  SecretStore? secretsA,
  FeedArchive? archiveA,
  FolderStore? joinerStore,
  MemoryFolderStore? folder,
  _HookedAdapter? adapterA,
  _HookedAdapter? adapterB,
  DateTime Function()? clock,
}) async {
  folder ??= MemoryFolderStore();
  final a = _device(
    'AAAAAAAAAAAAAAAAAAAAAA',
    1,
    secrets: secretsA,
    archive: archiveA,
    clock: clock,
  );
  await a.open();
  await a.createPool(routes: [PoolRoute.folder(folderDescriptor(folder))]);
  final b = _device(
    'BAAAAAAAAAAAAAAAAAAAAA',
    2,
    join: joinerStore ?? folder,
    clock: clock,
  );
  await b.open();
  final adA = adapterA ?? MemoryAdapter(resolver: resolverA);
  final adB = adapterB ?? MemoryAdapter(resolver: resolverB);
  final offer = await b.openOffer(adapter: adB);
  final approval = await a.approveOffer(await a.readOffer(offer.qrText));
  final (incoming, _) = await admitOffer(a, approval, b, offer);
  await b.acceptWelcome(incoming!, digits: incoming.digits, adapter: adB);
  return _Pair(a, b, adA, adB, folder);
}

void main() {
  test(
    'a row too big to sync does not hold back the valid edits after it',
    () async {
      final g = await folderGroup(2);
      final noise = Random(7);
      final big = base64Encode(
        List<int>.generate(300 * 1024, (_) => noise.nextInt(256)),
      );
      for (var i = 0; i < 210; i++) {
        g.ownerAdapter.put('notes', 'big$i', big, modifiedMs: 1);
      }
      g.ownerAdapter.put('notes', 'small', 'fits', modifiedMs: 2);
      final report = await g.owner.sync(g.ownerAdapter);
      expect(report.oversized, hasLength(210));
      expect(report.pushed, 1);

      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'small'), 'fits');
    },
  );

  test('a row too big to sync is reported and stays dirty, and the rest of '
      'the batch syncs', () async {
    final g = await folderGroup(2);
    final noise = Random(7);
    final big = base64Encode(
      List<int>.generate(400 * 1024, (_) => noise.nextInt(256)),
    );
    g.ownerAdapter
      ..put('notes', 'big', big, modifiedMs: 1)
      ..put('notes', 'small', 'fits', modifiedMs: 2);
    final report = await g.owner.sync(g.ownerAdapter);
    expect(report.oversized, [(collection: 'notes', id: 'big')]);
    expect(report.pushed, 1);
    final again = await g.owner.sync(g.ownerAdapter);
    expect(again.oversized, hasLength(1), reason: 'still dirty');

    await g.devices[1].sync(g.adapters[1]);
    expect(g.adapters[1].text('notes', 'small'), 'fits');
    expect(g.adapters[1].text('notes', 'big'), isNull);
  });

  group('syncing a folder pool', () {
    test(
      'a crash after the segment append does not conflict with its own version',
      () async {
        ConflictChoice refuse(OutgoingChange _, IncomingChange _) =>
            throw StateError('no conflict was expected');
        final secrets = _CrashingBases();
        final s = await _paired(
          resolverA: refuse,
          resolverB: refuse,
          secretsA: secrets,
        );
        s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
        await s.a.sync(s.adA);
        await s.b.sync(s.adB);

        s.adA.put('notes', 'n1', 'v2', modifiedMs: 2);
        secrets.armed = true;
        await expectLater(s.a.sync(s.adA), throwsStateError);
        secrets.armed = false;

        final retry = await s.a.sync(s.adA);
        expect(retry.conflicts, 0);
        await s.b.sync(s.adB);
        expect(s.adB.text('notes', 'n1'), 'v2');
      },
    );

    test('a sync that fails in applyRemote settles the record on the next '
        'sync, without the local edit overwriting the remote one', () async {
      final adA = _HookedAdapter(resolver: (l, r) => const KeepRemote());
      final s = await _paired(adapterA: adA);
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);

      s.adB.put('notes', 'n1', 'v3', modifiedMs: 3);
      await s.b.sync(s.adB);
      s.adA.put('notes', 'n1', 'v2', modifiedMs: 2);
      adA.beforeApply = () async => throw StateError('crashed in applyRemote');
      await expectLater(s.a.sync(s.adA), throwsA(anything));

      final retry = await s.a.sync(s.adA);
      expect(retry.conflicts, 1);
      expect(s.adA.text('notes', 'n1'), 'v3');
      await s.b.sync(s.adB);
      expect(s.adB.text('notes', 'n1'), 'v3');
    });

    test(
      'a pending local edit reaches resolve named as this device\'s write',
      () async {
        final writers = <String?>[];
        final s = await _paired(
          resolverA: (l, r) {
            writers.add(l.writerDeviceId);
            return const KeepLocal();
          },
        );
        s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
        await s.a.sync(s.adA);
        await s.b.sync(s.adB);

        s.adB.put('notes', 'n1', 'v3', modifiedMs: 3);
        await s.b.sync(s.adB);
        s.adA.put('notes', 'n1', 'v2', modifiedMs: 2);
        await s.a.sync(s.adA);
        expect(writers, [s.a.device.id]);
      },
    );

    test('an edit made after the check and before applyRemote survives, and '
        'is merged on the next sync', () async {
      final adB = _HookedAdapter(resolver: (l, r) => const KeepLocal());
      final s = await _paired(adapterB: adB);
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);

      s.adA.put('notes', 'n1', 'v2', modifiedMs: 2);
      await s.a.sync(s.adA);
      adB.beforeApply = () async =>
          adB.put('notes', 'n1', 'typed', modifiedMs: 3);
      final pulled = await s.b.sync(s.adB);
      expect(pulled.pulled, 0);
      expect(s.adB.text('notes', 'n1'), 'typed');

      final next = await s.b.sync(s.adB);
      expect(next.conflicts, 1);
      await s.a.sync(s.adA);
      expect(s.adA.text('notes', 'n1'), 'typed');
    });

    test('an edit typed while resolve settles a conflict is kept, though '
        'resolve chose the remote value', () async {
      late _HookedAdapter adB;
      adB = _HookedAdapter(
        resolver: (local, remote) {
          // The person types again while the conflict is being settled.
          adB.put('notes', 'n1', 'typed later', modifiedMs: 9);
          return const KeepRemote();
        },
      );
      final s = await _paired(adapterB: adB);
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);
      s.adA.put('notes', 'n1', 'from A', modifiedMs: 2);
      s.adB.put('notes', 'n1', 'from B', modifiedMs: 3);
      await s.a.sync(s.adA);

      final settled = await s.b.sync(s.adB);
      expect(settled.conflicts, 1);
      expect(s.adB.text('notes', 'n1'), 'typed later');
      expect(await s.adB.hasPendingChange('notes', 'n1'), isTrue);
    });

    test('a record written on one device reaches the other', () async {
      final s = await _paired();
      s.adA.put('notes', 'n1', 'hello', modifiedMs: 1);
      final sent = await s.a.sync(s.adA);
      expect(sent.pushed, 1);

      final got = await s.b.sync(s.adB);
      expect(got.pulled, 1);
      expect(s.adB.text('notes', 'n1'), 'hello');

      final again = await s.b.sync(s.adB);
      expect(again.pulled, 0);
    });

    test('a concurrent edit folds to the same value on both devices', () async {
      ConflictChoice merge(OutgoingChange _, IncomingChange _) =>
          Merged(_bytes('merged'));
      final s = await _paired(resolverA: merge, resolverB: merge);
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);

      s.adA.put('notes', 'n1', 'from A', modifiedMs: 2);
      s.adB.put('notes', 'n1', 'from B', modifiedMs: 3);
      await s.b.sync(s.adB);
      final a = await s.a.sync(s.adA);
      expect(a.conflicts, 1);
      expect(s.adA.text('notes', 'n1'), 'merged');

      await s.b.sync(s.adB);
      expect(s.adB.text('notes', 'n1'), 'merged');
    });

    test('keeping the remote value drops the local edit', () async {
      ConflictChoice keepRemote(OutgoingChange _, IncomingChange _) =>
          const KeepRemote();
      final s = await _paired(resolverA: keepRemote);
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);

      s.adA.put('notes', 'n1', 'from A', modifiedMs: 2);
      s.adB.put('notes', 'n1', 'from B', modifiedMs: 3);
      await s.b.sync(s.adB);
      final a = await s.a.sync(s.adA);
      expect(a.conflicts, 1);
      expect(s.adA.text('notes', 'n1'), 'from B');
    });

    test(
      'an edit on the value a device holds does not ask for a conflict',
      () async {
        ConflictChoice refuse(OutgoingChange _, IncomingChange _) =>
            throw StateError('no conflict was expected');
        final s = await _paired(resolverA: refuse, resolverB: refuse);
        s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
        await s.a.sync(s.adA);
        await s.b.sync(s.adB);

        s.adA.put('notes', 'n1', 'v2', modifiedMs: 2);
        final sent = await s.a.sync(s.adA);
        expect(sent.conflicts, 0);
        await s.b.sync(s.adB);
        expect(s.adB.text('notes', 'n1'), 'v2');
      },
    );
  });

  group('rollback after a restart', () {
    test('an overwritten segment is reported, its writer puts it back, and '
        'the feeds keep syncing', () async {
      final clock = TestClock();
      final s = await _paired(clock: clock.call);
      final bDev = s.b.device.id;
      s.adB.put('notes', 'n1', 'first', modifiedMs: 1000);
      await s.b.sync(s.adB);
      await s.a.sync(s.adA);
      expect(s.adA.text('notes', 'n1'), 'first');
      final original = s.folder.files['feeds/$bDev/1.seg'];

      // What a removed device or the provider can do: replace one segment.
      // Between full checks a sync takes the archived copy and does not see
      // it, so both devices run a full check after a day.
      s.folder.files['feeds/$bDev/1.seg'] = Uint8List.fromList(
        List.filled(64, 7),
      );
      clock.ms += kFullCheckEvery.inMilliseconds;
      final report = await s.a.sync(s.adA);
      expect(report.changedSegments, {
        bDev: [1],
      });

      s.adB.put('notes', 'n2', 'second', modifiedMs: 2000);
      await s.b.sync(s.adB);
      expect(s.folder.files['feeds/$bDev/1.seg'], original);
      await s.a.sync(s.adA);
      expect(s.adA.text('notes', 'n2'), 'second');
    });

    test('a restarted device rewrites its own newest segment that a folder '
        'dropped', () async {
      final root = Directory.systemTemp.createTempSync('kodsync-rollback-');
      addTearDown(() => root.deleteSync(recursive: true));
      final archivePath = '${root.path}/archive';
      final secrets = MemorySecretStore();
      final folder = MemoryFolderStore();
      final archive = DirectoryFeedArchive(archivePath);
      final a = _device(
        'AAAAAAAAAAAAAAAAAAAAAA',
        1,
        secrets: secrets,
        archive: archive,
      );
      await a.open();
      await a.createPool(routes: [PoolRoute.folder(folderDescriptor(folder))]);
      final ad = MemoryAdapter();
      ad.put('notes', 'n1', 'v1', modifiedMs: 1);
      await a.sync(ad);
      ad.put('notes', 'n1', 'v2', modifiedMs: 2);
      await a.sync(ad);

      Kodsync restart() => _device(
        'AAAAAAAAAAAAAAAAAAAAAA',
        1,
        secrets: secrets,
        archive: DirectoryFeedArchive(archivePath),
      );
      final intact = restart();
      await intact.open();
      await expectLater(intact.sync(ad), completes);

      final creator = await _creatorOf(folder);
      final dropped = await _dropNewest(folder, creator);
      final repaired = restart();
      await repaired.open();
      await expectLater(repaired.sync(ad), completes);
      expect(folder.files.containsKey(dropped), isTrue);
    });

    test('a failed segment PUT does not wedge the writer feed', () async {
      final folder = MemoryFolderStore();
      final flaky = _FaultyFolder(folder);
      final s = await _paired(folder: folder, joinerStore: flaky);
      flaky.failFeeds = true;
      s.adB.put('notes', 'n1', 'first', modifiedMs: 1000);
      await expectLater(s.b.sync(s.adB), throwsA(isA<KodsyncException>()));

      flaky.failFeeds = false;
      s.adB.put('notes', 'n2', 'second', modifiedMs: 2000);
      await s.b.sync(s.adB);
      await s.a.sync(s.adA);
      expect(s.adA.text('notes', 'n2'), 'second');
    });

    test(
      'a folder that refuses its recovery listing still syncs the feeds',
      () async {
        final folder = MemoryFolderStore();
        final flaky = _FaultyFolder(folder);
        final s = await _paired(folder: folder, joinerStore: flaky);
        s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
        await s.a.sync(s.adA);
        flaky.refuseRecoverList = true;
        await s.b.sync(s.adB);
        expect(s.adB.text('notes', 'n1'), 'v1');
      },
    );

    test('a recover entry the folder refuses to read is skipped', () async {
      final folder = MemoryFolderStore();
      final flaky = _FaultyFolder(folder);
      final s = await _paired(folder: folder, joinerStore: flaky);
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      folder.files['recover/abc.start'] = Uint8List(4);
      flaky.refuseRecoverRead = true;
      await s.b.sync(s.adB);
      expect(s.adB.text('notes', 'n1'), 'v1');
    });

    test('a feed write the folder stores differently is refused', () async {
      final folder = MemoryFolderStore();
      final flaky = _FaultyFolder(folder);
      final s = await _paired(folder: folder, joinerStore: flaky);
      flaky.replaceFeeds = true;
      s.adB.put('notes', 'n1', 'first', modifiedMs: 1000);
      await expectLater(s.b.sync(s.adB), throwsA(isA<IntegrityException>()));
    });

    test('a restarted device refuses only the feed a folder rolled back, and '
        'the sync goes on', () async {
      final root = Directory.systemTemp.createTempSync('kodsync-rollback-');
      addTearDown(() => root.deleteSync(recursive: true));
      final archivePath = '${root.path}/archive';
      final secrets = MemorySecretStore();
      final s = await _paired(
        secretsA: secrets,
        archiveA: DirectoryFeedArchive(archivePath),
      );
      s.adA.put('notes', 'n1', 'hello', modifiedMs: 1);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);
      await s.a.sync(s.adA);

      Kodsync restart() => _device(
        'AAAAAAAAAAAAAAAAAAAAAA',
        1,
        secrets: secrets,
        archive: DirectoryFeedArchive(archivePath),
      );
      final intact = restart();
      await intact.open();
      await expectLater(intact.sync(s.adA), completes);

      final creator = await _creatorOf(s.folder);
      final peer = (await s.folder.list('feeds'))
          .singleWhere((d) => d != creator);
      await _dropNewest(s.folder, peer);
      final rolledBack = restart();
      await rolledBack.open();
      await expectLater(rolledBack.sync(s.adA), completes);
    });
  });

  group('own feed behind its archive', () {
    test('a provider that accepts this device\'s rewritten newest segment but '
        'does not show it is reported on its route', () async {
      final root = Directory.systemTemp.createTempSync('kodsync-own-');
      addTearDown(() => root.deleteSync(recursive: true));
      final archivePath = '${root.path}/archive';
      final secrets = MemorySecretStore();
      final s = await _paired(
        secretsA: secrets,
        archiveA: DirectoryFeedArchive(archivePath),
      );
      s.adA.put('notes', 'n1', 'v1', modifiedMs: 1);
      await s.a.sync(s.adA);
      s.adA.put('notes', 'n1', 'v2', modifiedMs: 2);
      await s.a.sync(s.adA);
      await s.b.sync(s.adB);

      final creator = await _creatorOf(s.folder);
      final newest = [
        for (final n in await s.folder.list('feeds/$creator'))
          int.parse(n.split('.').first),
      ].reduce(max);
      final path = 'feeds/$creator/$newest.seg';
      s.folder.files.remove(path);
      final hiding = _HidingFolder(s.folder, path);

      final rolledBack = _device(
        'AAAAAAAAAAAAAAAAAAAAAA',
        1,
        secrets: secrets,
        archive: DirectoryFeedArchive(archivePath),
        store: hiding,
      );
      await rolledBack.open();
      final report = await rolledBack.sync(s.adA);
      expect(
        report.routes.single.error,
        isA<RouteUnavailableException>().having(
          (e) => e.message,
          'message',
          contains('does not show'),
        ),
      );
    });
  });

  group('refusals in the sync report', () {
    test(
      'a folder segment overwritten after archiving is reported, not thrown',
      () async {
        final clock = TestClock();
        final g = await folderGroup(2, clock: clock.call);
        g.adapters[1].put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();
        final memberId = g.devices[1].device.id;
        final path = g.folder.files.keys.singleWhere(
          (k) => k.startsWith('feeds/$memberId/') && k.endsWith('/0.seg'),
        );
        final torn = Uint8List.fromList(g.folder.files[path]!);
        torn[torn.length - 1] ^= 0x01;
        g.folder.files[path] = torn;

        clock.ms += kFullCheckEvery.inMilliseconds;
        final report = await g.owner.sync(g.ownerAdapter);

        expect(report.changedSegments[memberId], [0]);
        // The torn copy is refused on its own; the archived copy still stands.
        expect(
          report.refusals.where((r) => r.deviceId == memberId && r.seq == 0),
          isNotEmpty,
        );
        expect(
          report.refusals.map((r) => r.kind),
          contains(FolderRefusalKind.changedSegment),
        );
        expect(g.ownerAdapter.text('notes', 'n1'), 'v1');
      },
    );
  });

  group('deleting a record', () {
    test('a record deleted on one device is deleted on the other', () async {
      final g = await folderGroup(2);
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      expect(g.adapters[1].text('notes', 'n1'), 'v1');

      g.ownerAdapter.remove('notes', 'n1', modifiedMs: 2);
      await g.syncAll();
      expect(g.adapters[1].text('notes', 'n1'), isNull);
    });
  });
}
