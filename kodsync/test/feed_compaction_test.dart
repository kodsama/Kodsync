import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:kodsync/src/config.dart';
import 'package:kodsync/src/feed_writer.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/pool_store.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';

const _app = 'notes';
const _pool = 'K7M2XD4RTPV9QW3H';
final _seenHead = ChainHead(0, ChainHead.zeroHash);

class _Folder implements FolderStore {
  final Map<String, Uint8List> files = {};

  /// Every path a compaction deleted, in order.
  final List<String> deleted = [];

  @override
  Future<List<String>> list(String dir) async => [
    for (final p in files.keys)
      if (p.startsWith('$dir/')) p.substring(dir.length + 1),
  ]..sort();

  @override
  Future<Uint8List?> read(String path) async => files[path];

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (files.containsKey(path)) return false;
    files[path] = bytes;
    return true;
  }

  @override
  Future<void> delete(String path) async {
    deleted.add(path);
    files.remove(path);
  }

  @override
  Future<int?> modifiedMs(String path) async => null;
}

Uint8List _seed(int b, int n) => Uint8List.fromList(List.filled(n, b));

Uint8List _recordId(int i) =>
    Uint8List.fromList([i & 0xff, (i >> 8) & 0xff, ...List.filled(14, 0)]);

FeedEntry _record(int id, {List<Uint8List> parents = const []}) => FeedEntry(
  FeedKind.record,
  RecordVersion(
    recordId: b64u(_recordId(id)),
    parents: parents,
    envelope: _seed(id, 8),
  ).encode(),
);

Future<Uint8List> _versionId(int id, {List<Uint8List> parents = const []}) =>
    RecordVersion(
      recordId: b64u(_recordId(id)),
      parents: parents,
      envelope: _seed(id, 8),
    ).id();

class _Pool {
  late SignKey owner;
  late SignKey bob;
  late List<Uint8List> chain;
  late FeedWriter ownerWriter;
  late FeedWriter bobWriter;
  final folder = _Folder();
  final ownerArchive = MemoryFeedArchive();
  final bobArchive = MemoryFeedArchive();

  static Future<_Pool> make() async {
    final p = _Pool();
    p.owner = SignKey.fromSeed(_seed(1, 32));
    p.bob = SignKey.fromSeed(_seed(2, 32));
    final ownerBox = KemKey.fromSeed(_seed(11, 64));
    final bobBox = KemKey.fromSeed(_seed(12, 64));
    final kit = SignKey.fromSeed(_seed(3, 32));
    final kitBox = KemKey.fromSeed(_seed(13, 64));
    final genesis = await buildChainEntry(
      app: _app,
      poolId: _pool,
      seq: 0,
      prev: ChainHead.zeroHash,
      kind: ChainKind.genesis,
      actor: 'AAAAAAAAAAAAAAAAAAAAAA',
      payload: ChainPayload.genesis(
        kitPackage: Uint8List(366),
        kitWrapCommit: Uint8List(64),
        deviceId: 'AAAAAAAAAAAAAAAAAAAAAA',
        signPub: p.owner.publicKey,
        boxPub: ownerBox.publicKey,
        kitSignPub: kit.publicKey,
        kitId: Uint8List(32),
        kitBoxPub: kitBox.publicKey,
      ),
      signer: p.owner,
      random: Random(1),
    );
    final add = await buildChainEntry(
      app: _app,
      poolId: _pool,
      seq: 1,
      prev: await sha512(genesis),
      kind: ChainKind.add,
      actor: 'AAAAAAAAAAAAAAAAAAAAAA',
      payload: ChainPayload.add(
        deviceId: 'BAAAAAAAAAAAAAAAAAAAAA',
        signPub: p.bob.publicKey,
        boxPub: bobBox.publicKey,
      ),
      signer: p.owner,
      random: Random(2),
    );
    p.chain = [genesis, add];
    p.ownerWriter = FeedWriter(
      app: _app,
      poolId: _pool,
      deviceId: 'AAAAAAAAAAAAAAAAAAAAAA',
      archive: p.ownerArchive,
      folder: p.folder,
      signer: p.owner,
      random: Random(3),
      marker: PublishMarker(MemorySecretStore(), 'publish'),
    );
    p.bobWriter = FeedWriter(
      app: _app,
      poolId: _pool,
      deviceId: 'BAAAAAAAAAAAAAAAAAAAAA',
      archive: p.bobArchive,
      folder: p.folder,
      signer: p.bob,
      random: Random(4),
      marker: PublishMarker(MemorySecretStore(), 'publish'),
    );
    await p.ownerWriter.append([
      for (final raw in p.chain) FeedEntry(FeedKind.chain, raw),
    ]);
    await p.bobWriter.append([]);
    return p;
  }

  Future<FeedView> view(MemoryFeedArchive archive) => readFeeds(
    signatures: SignatureCache(),
    app: _app,
    poolId: _pool,
    segments: folderSegments(),
    archive: archive,
  );

  List<Uint8List> folderSegments() => folder.files.values.toList();
}

void main() {
  group('compaction by generation', () {
    test('a member that has verified nothing keeps every segment', () async {
      final p = await _Pool.make();
      final v1 = await _versionId(1);
      await p.ownerWriter.append([_record(1)]);
      await p.ownerWriter.append([
        _record(1, parents: [v1]),
      ]);
      await p.bobWriter.publishSeen(_seenHead, {});

      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 0)),
        isTrue,
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 1)),
        isTrue,
      );
      // Blocked before the snapshot is written, so no segment is added either.
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 3)),
        isFalse,
      );
      expect(p.folder.deleted, isEmpty);
    });

    test('once every member has verified a segment it is deleted, and the '
        'live state still reads from the snapshot', () async {
      final p = await _Pool.make();
      final v1 = await _versionId(1);
      await p.ownerWriter.append([_record(1)]);
      await p.ownerWriter.append([
        _record(1, parents: [v1]),
      ]);
      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 1});

      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 0)),
        isFalse,
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 1)),
        isFalse,
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 2)),
        isTrue,
      );

      final fresh = await p.view(MemoryFeedArchive());
      final heads = fresh.heads[b64u(_recordId(1))]!;
      expect(heads.map((n) => b64u(n.id)), [
        b64u(await _versionId(1, parents: [v1])),
      ]);
      expect(fresh.chain.isActive('BAAAAAAAAAAAAAAAAAAAAA'), isTrue);
    });

    test('a member vector claiming segments past the folder\'s newest is '
        'ignored, so nothing is deleted', () async {
      final p = await _Pool.make();
      await p.ownerWriter.append([_record(1)]);
      await p.ownerWriter.append([_record(2)]);
      await p.ownerWriter.append([_record(3)]);
      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 99});

      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      for (var seq = 0; seq <= 2; seq++) {
        expect(
          p.folder.files.containsKey(
            segmentPath('AAAAAAAAAAAAAAAAAAAAAA', seq),
          ),
          isTrue,
        );
      }
    });

    test('an admitted member that never wrote does not block compaction, and '
        'reads the snapshot when it arrives', () async {
      final p = await _Pool.make();
      final v1 = await _versionId(1);
      await p.ownerWriter.append([_record(1)]);
      await p.ownerWriter.append([
        _record(1, parents: [v1]),
      ]);

      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 1});

      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {
          'AAAAAAAAAAAAAAAAAAAAAA',
          'BAAAAAAAAAAAAAAAAAAAAA',
          'CAAAAAAAAAAAAAAAAAAAAA',
        },
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 0)),
        isFalse,
      );
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 1)),
        isFalse,
      );

      final fresh = await p.view(MemoryFeedArchive());
      expect(fresh.heads[b64u(_recordId(1))]!.map((n) => b64u(n.id)), [
        b64u(await _versionId(1, parents: [v1])),
      ]);
    });

    test(
      'a member that is behind keeps the segments it has not verified',
      () async {
        final p = await _Pool.make();
        await p.ownerWriter.append([_record(1)]);
        await p.ownerWriter.append([_record(2)]);
        await p.ownerWriter.append([_record(3)]);
        await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 0});

        await p.ownerWriter.compact(
          view: await p.view(p.ownerArchive),
          activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
        );
        expect(
          p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 0)),
          isFalse,
        );
        expect(
          p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 1)),
          isTrue,
        );
        expect(
          p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 2)),
          isTrue,
        );
      },
    );

    test('a later compaction deletes only what the last one left, not from '
        'seq 0 again', () async {
      final p = await _Pool.make();
      const a = 'AAAAAAAAAAAAAAAAAAAAAA';
      const b = 'BAAAAAAAAAAAAAAAAAAAAA';
      await p.ownerWriter.append([_record(1)]);
      await p.bobWriter.publishSeen(_seenHead, {a: 1});
      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {a, b},
      );
      expect(p.folder.deleted, [segmentPath(a, 0), segmentPath(a, 1)]);

      p.folder.deleted.clear();
      await p.ownerWriter.append([_record(2)]);
      await p.bobWriter.publishSeen(_seenHead, {a: 3});
      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {a, b},
      );
      expect(p.folder.deleted, [segmentPath(a, 2), segmentPath(a, 3)]);
    });

    test('a feed this read did not verify is never compacted', () async {
      final p = await _Pool.make();
      await p.ownerWriter.append([_record(1)]);
      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 1});
      final bobOnly = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [(await p.bobArchive.segment('BAAAAAAAAAAAAAAAAAAAAA', 1))!],
        archive: MemoryFeedArchive(),
      );
      expect(bobOnly.seen.containsKey('AAAAAAAAAAAAAAAAAAAAAA'), isFalse);

      await p.ownerWriter.compact(
        view: bobOnly,
        activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      expect(p.folder.deleted, isEmpty);
      expect(await p.ownerArchive.highestSeq('AAAAAAAAAAAAAAAAAAAAAA'), 1);
    });

    test('an admitted member with no segment is reported silent until it '
        'writes', () async {
      final p = await _Pool.make();
      const bob = 'BAAAAAAAAAAAAAAAAAAAAA';
      await p.folder.delete(segmentPath(bob, 0));
      await p.ownerWriter.append([_record(1)]);
      expect((await p.view(p.ownerArchive)).silentMembers, [bob]);

      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 0});
      expect((await p.view(p.ownerArchive)).silentMembers, isEmpty);
    });

    test('generations count up, and repair does not write back deleted '
        'segments', () async {
      final p = await _Pool.make();
      await p.ownerWriter.append([_record(1)]);
      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 0});
      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      await p.ownerWriter.append([_record(2)]);
      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 3});
      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      final snapshot = (await p.ownerArchive.highestSeq(
        'AAAAAAAAAAAAAAAAAAAAAA',
      ))!;
      final entries = Segment.parse(
        (await p.ownerArchive.segment('AAAAAAAAAAAAAAAAAAAAAA', snapshot))!,
      ).entries;
      final generation = entries.singleWhere(
        (e) => e.kind == FeedKind.generation,
      );
      expect(parseGeneration(generation.bytes), 2);

      final restarted = FeedWriter(
        app: _app,
        poolId: _pool,
        deviceId: 'AAAAAAAAAAAAAAAAAAAAAA',
        archive: p.ownerArchive,
        folder: p.folder,
        signer: p.owner,
        random: Random(9),
        marker: PublishMarker(MemorySecretStore(), 'publish'),
      );
      await restarted.repair();
      expect(
        p.folder.files.containsKey(segmentPath('AAAAAAAAAAAAAAAAAAAAAA', 0)),
        isFalse,
      );
      expect(
        p.folder.files.containsKey(
          segmentPath('AAAAAAAAAAAAAAAAAAAAAA', snapshot),
        ),
        isTrue,
      );
    });

    test('a version another feed supersedes survives compaction, so the record '
        'keeps a head when that feed stops counting', () async {
      final p = await _Pool.make();
      const a = 'AAAAAAAAAAAAAAAAAAAAAA';
      const b = 'BAAAAAAAAAAAAAAAAAAAAA';
      final v1 = await _versionId(1);
      await p.ownerWriter.append([_record(1)]);
      await p.bobWriter.append([
        _record(1, parents: [v1]),
      ]);
      await p.bobWriter.publishSeen(_seenHead, {a: 1});

      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {a, b},
      );
      expect(p.folder.deleted, contains(segmentPath(a, 1)));

      final withoutBob = [
        for (final e in p.folder.files.entries)
          if (!e.key.startsWith('feeds/$b/')) e.value,
      ];
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: withoutBob,
        archive: MemoryFeedArchive(),
      );
      expect(view.heads[b64u(_recordId(1))]!.map((n) => b64u(n.id)), [
        b64u(await _versionId(1)),
      ]);
    });

    test('a snapshot that would not fit in one segment is refused', () async {
      final p = await _Pool.make();
      for (var start = 0; start < 1200; start += 600) {
        await p.ownerWriter.append([
          for (var i = start; i < start + 600; i++) _record(i + 1),
        ]);
      }
      await p.bobWriter.publishSeen(_seenHead, {'AAAAAAAAAAAAAAAAAAAAAA': 0});
      await expectLater(
        p.ownerWriter.compact(
          view: await p.view(p.ownerArchive),
          activeMembers: {'AAAAAAAAAAAAAAAAAAAAAA', 'BAAAAAAAAAAAAAAAAAAAAA'},
        ),
        throwsA(isA<KodsyncException>()),
      );
    });
  });

  group('copies of a compacted feed', () {
    const owner = 'AAAAAAAAAAAAAAAAAAAAAA';

    // The owner's feed after one compaction: seqs 0 and 1 were compacted away,
    // seq 2 stays above the floor, and seq 3 is the snapshot.
    Future<_Pool> compactedPool() async {
      final p = await _Pool.make();
      final v1 = await _versionId(1);
      await p.ownerWriter.append([_record(1)]);
      await p.ownerWriter.append([
        _record(1, parents: [v1]),
      ]);
      await p.bobWriter.publishSeen(_seenHead, {owner: 1});
      await p.ownerWriter.compact(
        view: await p.view(p.ownerArchive),
        activeMembers: {owner, 'BAAAAAAAAAAAAAAAAAAAAA'},
      );
      return p;
    }

    Future<Uint8List> archived(_Pool p, int seq) async =>
        (await p.ownerArchive.segment(owner, seq))!;

    test(
      'fillFrom copies nothing below the newest snapshot into the replica',
      () async {
        final p = await compactedPool();
        final replica = MemoryFolderStore();
        final route = MemoryFolderStore()..files.addAll(p.folder.files);
        final store = PoolStore(replica, [
          OpenRoute(const PoolRoute.peers(), route),
        ]);

        await store.fillFrom(p.ownerArchive, {owner: 3});
        expect(replica.files.keys, [segmentPath(owner, 3)]);
      },
    );

    test(
      'catchUp pushes nothing below the newest snapshot to a new route, even '
      'when the replica still holds the compacted segments',
      () async {
        final p = await compactedPool();
        final replica = MemoryFolderStore();
        for (var seq = 0; seq <= 3; seq++) {
          replica.files[segmentPath(owner, seq)] = await archived(p, seq);
        }
        final fresh = MemoryFolderStore();
        final store = PoolStore(replica, [
          OpenRoute(const PoolRoute.peers(), fresh),
        ]);

        await store.catchUp(p.ownerArchive);
        expect(fresh.files.keys, [segmentPath(owner, 3)]);
      },
    );
  });
}
