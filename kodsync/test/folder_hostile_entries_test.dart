import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_writer.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter, MemorySecretStore;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// A folder that lists names a provider may list, and refuses what the real
/// stores refuse: a link, a name that is not one entry, and a file over its cap.
class _HostileFolder extends MemoryFolderStore {
  final Map<String, List<String>> extraNames = {};
  final Set<String> links = {};
  final Set<String> overLimit = {};

  @override
  Future<List<String>> list(String dir) async {
    if (links.contains(dir)) {
      throw KodsyncException('a link in the folder is refused: $dir');
    }
    final names = {...await super.list(dir), ...?extraNames[dir]};
    return names.toList()..sort();
  }

  @override
  Future<Uint8List?> read(String path) async {
    checkFolderPath(path);
    if (overLimit.contains(path)) {
      throw FolderLimitException('file $path is over the cap');
    }
    return super.read(path);
  }
}

/// The members write first, then the owner reads what they wrote.
/// Writes a genesis of a stranger's own into [store], as anyone with write
/// access to the folder can.
Future<void> _plantGenesis(MemoryFolderStore store, String poolId) async {
  const rogueId = 'RogueAAAAAAAAAAAAAAAAA';
  final rogue = SignKey.fromSeed(Uint8List(32)..[0] = 9);
  final genesis = await buildChainEntry(
    app: folderTestApp,
    poolId: poolId,
    seq: 0,
    prev: ChainHead.zeroHash,
    kind: ChainKind.genesis,
    actor: rogueId,
    payload: ChainPayload.genesis(
      kitPackage: Uint8List(366),
      kitWrapCommit: Uint8List(64),
      deviceId: rogueId,
      signPub: rogue.publicKey,
      boxPub: KemKey.fromSeed(Uint8List(64)..[0] = 9).publicKey,
      kitSignPub: rogue.publicKey,
      kitId: Uint8List(32),
      kitBoxPub: KemKey.fromSeed(Uint8List(64)..[0] = 8).publicKey,
    ),
    signer: rogue,
    random: Random(1),
  );
  // Written as a device would, then copied in: anyone with write access to
  // the folder can do as much.
  final staging = MemoryFolderStore();
  await FeedWriter(
    app: folderTestApp,
    poolId: poolId,
    deviceId: rogueId,
    archive: MemoryFeedArchive(),
    folder: staging,
    signer: rogue,
    random: Random(2),
    marker: PublishMarker(MemorySecretStore(), 'publish'),
  ).append([FeedEntry(FeedKind.chain, genesis)]);
  store.files.addAll(staging.files);
}

Future<void> _round(FolderGroup g) async {
  for (var i = g.devices.length - 1; i >= 0; i--) {
    await g.devices[i].sync(g.adapters[i]);
  }
}

void main() {
  late Directory root;

  setUp(() => root = Directory.systemTemp.createTempSync('kodsync-hostile-'));
  tearDown(() => root.deleteSync(recursive: true));

  test(
    'a recovery name that is not one entry does not stop the sync',
    () async {
      final store = _HostileFolder()..extraNames['recover'] = ['../a.start'];
      final g = await folderGroup(2, folder: store);
      g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
      await _round(g);
      expect(g.ownerAdapter.text('notes', 'm1'), 'v1');
    },
  );

  test(
    'a feed directory that is not a device id refuses only that feed',
    () async {
      final store = _HostileFolder();
      final g = await folderGroup(
        2,
        folder: store,
        ownerArchive: DirectoryFeedArchive('${root.path}/owner-archive'),
      );
      store.files['feeds/x y/0.seg'] = Uint8List.fromList([1, 2, 3]);
      g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
      await _round(g);
      expect(g.ownerAdapter.text('notes', 'm1'), 'v1');
    },
  );

  test('a feed directory that is a link refuses only that feed', () async {
    final store = _HostileFolder();
    final g = await folderGroup(3, folder: store);
    g.adapters[2].put('notes', 'k1', 'v2', modifiedMs: 1);
    await g.devices[2].sync(g.adapters[2]);
    store.links.add('feeds/${g.devices[1].device.id}');
    await g.devices[0].sync(g.ownerAdapter);
    expect(g.ownerAdapter.text('notes', 'k1'), 'v2');
  });

  test('a feed over the read cap found by the tombstone check refuses only '
      'that feed', () async {
    final store = _HostileFolder();
    final g = await folderGroup(2, folder: store);
    final member = g.devices[1].device.id;
    g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
    await g.devices[1].sync(g.adapters[1]);
    store.overLimit.add('feeds/$member/${highestSeqOf(store, member)}.seg');
    final report = await g.devices[0].sync(g.ownerAdapter);
    expect(
      report.refusals.any(
        (r) => r.kind == FolderRefusalKind.overLimit && r.deviceId == member,
      ),
      isTrue,
    );
  });

  test('a removed device whose newest segment is deleted is refused, not '
      'thrown', () async {
    final store = _HostileFolder();
    final g = await folderGroup(2, folder: store);
    final gone = g.devices[1].device.id;
    g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
    await _round(g);
    await g.devices[0].removeDevice(gone);
    store.files.remove('feeds/$gone/${highestSeqOf(store, gone)}.seg');
    g.ownerAdapter.put('notes', 'o1', 'v0', modifiedMs: 5);
    await g.devices[0].sync(g.ownerAdapter);
    expect(await g.ownerAdapter.pendingChanges(limit: 10), isEmpty);
  });

  test(
    'a removal cut names the removed device\'s segment it ends at',
    () async {
      final store = _HostileFolder();
      final g = await folderGroup(2, folder: store);
      final gone = g.devices[1].device.id;
      g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
      await _round(g);
      final last = highestSeqOf(store, gone);
      await g.devices[0].removeDevice(gone);
      final owner = g.devices[0].device.id;
      final cuts = [
        for (final e in store.files.entries)
          if (e.key.startsWith('feeds/$owner/'))
            for (final entry in Segment.parse(e.value).entries)
              if (entry.kind == FeedKind.cut) RemovalCut.parse(entry.bytes),
      ];
      expect(cuts, hasLength(1));
      expect(cuts.single.seq, last);
      expect(
        cuts.single.hash,
        await sha512(store.files['feeds/$gone/$last.seg']!),
      );
    },
  );

  test('foreign bytes at the next segment path are replaced, and the feed '
      'goes on', () async {
    final store = _HostileFolder();
    final g = await folderGroup(2, folder: store);
    final dev = g.devices[1];
    final ad = g.adapters[1];
    final id = dev.device.id;
    ad.put('notes', 'n1', 'first', modifiedMs: 1);
    await _round(g);

    final next = highestSeqOf(store, id) + 1;
    store.files['feeds/$id/$next.seg'] = Uint8List.fromList([1, 2, 3]);
    ad.put('notes', 'n2', 'second', modifiedMs: 2);
    await dev.sync(ad);
    await g.owner.sync(g.ownerAdapter);
    expect(g.ownerAdapter.text('notes', 'n2'), 'second');
  });

  test(
    'a second genesis planted in the folder does not empty the chain',
    () async {
      final store = _HostileFolder();
      final g = await folderGroup(2, folder: store);
      await _round(g);
      final poolId = normalizePoolId(g.poolId)!;
      await _plantGenesis(store, poolId);

      g.adapters[1].put('notes', 'm1', 'after the plant', modifiedMs: 1);
      await _round(g);
      expect(g.ownerAdapter.text('notes', 'm1'), 'after the plant');
      expect((await g.owner.status()).members, hasLength(2));
    },
  );

  test('a device joins past a second genesis planted in the folder', () async {
    final store = _HostileFolder();
    final g = await folderGroup(1, folder: store);
    await _plantGenesis(store, normalizePoolId(g.poolId)!);
    final joiner = folderDevice(
      'member1',
      2,
      secrets: MemorySecretStore(),
      folder: store,
      peerHosts: const [],
    );
    await joiner.open();
    final adapter = MemoryAdapter();
    final offer = await joiner.openOffer(adapter: adapter);
    final approval = await g.owner.approveOffer(
      await g.owner.readOffer(offer.qrText),
    );
    final (incoming, _) = await admitOffer(g.owner, approval, joiner, offer);
    await joiner.acceptWelcome(
      incoming!,
      digits: incoming.digits,
      adapter: adapter,
    );
    expect((await joiner.status()).members, hasLength(2));
    // A join that stalls waits out the invite window instead.
  }, timeout: const Timeout(Duration(minutes: 2)));
}
