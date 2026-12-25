import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

void main() {
  group('deleting a folder pool', () {
    test(
      'the owner deletes and another device drops its keys, not its data',
      () async {
        final g = await folderGroup(2);
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();
        await g.owner.deletePool();
        expect(g.owner.pool, isNull);
        final wipes0 = g.adapters[1].wipes;

        // The tombstone is the only file the folder keeps.
        expect(
          g.folder.files.keys.where((p) => p.startsWith('feeds/')),
          hasLength(1),
        );

        await expectLater(
          g.devices[1].sync(g.adapters[1]),
          throwsA(isA<DeviceRemovedException>()),
        );
        expect(g.devices[1].pool, isNull);
        expect(g.adapters[1].rows, isNotEmpty);
        expect(g.adapters[1].wipes, wipes0);
      },
    );

    test('a member that did not create the pool deletes it for everyone', () async {
      final g = await folderGroup(2);
      // The creator reads the admission first: a device whose chain stops short
      // of the entry that admitted the deleter cannot place its delete.
      await g.syncAll();
      await g.devices[1].deletePool();
      expect(g.devices[1].pool, isNull);
      await expectLater(
        g.owner.sync(g.ownerAdapter),
        throwsA(isA<DeviceRemovedException>()),
      );
      expect(g.owner.pool, isNull);
    });

    test(
      'a removed device cannot delete, and the refused call writes nothing',
      () async {
        final g = await folderGroup(3);
        await g.owner.removeDevice(g.devices[2].device.id);
        final before = Map.of(g.folder.files);
        await expectLater(
          g.devices[2].deletePool(),
          throwsA(isA<KodsyncException>()),
        );
        expect(g.devices[2].pool, isNotNull);
        expect(g.folder.files, before);
      },
    );

    test(
      'a folder left with the tombstone and some files reads as deleted',
      () async {
        final g = await folderGroup(2);
        await g.syncAll();
        final memberFeed = g.folder.files.keys
            .where((p) => p.startsWith('feeds/${g.devices[1].device.id}/'))
            .toList();
        final kept = {for (final p in memberFeed) p: g.folder.files[p]!};
        await g.owner.deletePool();
        final wipes0 = g.adapters[1].wipes;

        // Someone puts a member's segment back beside the tombstone.
        g.folder.files.addAll(kept);
        await expectLater(
          g.devices[1].sync(g.adapters[1]),
          throwsA(isA<DeviceRemovedException>()),
        );
        expect(g.devices[1].pool, isNull);
        expect(g.adapters[1].wipes, wipes0);
      },
    );

    test('a fully emptied folder is filled again from a member\'s own replica, '
        'and no local data is lost', () async {
      final g = await folderGroup(2);
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      g.folder.files.clear();
      final wipes0 = g.adapters[1].wipes;

      final report = await g.devices[1].sync(g.adapters[1]);
      expect(report.refusals, isEmpty);
      expect(report.routes.single.error, isNull);
      expect(g.devices[1].pool, isNotNull);
      expect(g.adapters[1].wipes, wipes0);
      expect(g.adapters[1].rows, isNotEmpty);
      // Every feed the member verified is back, the owner's included.
      for (final device in [g.owner.device.id, g.devices[1].device.id]) {
        expect(await g.folder.list('feeds/$device'), isNotEmpty);
      }
      g.ownerAdapter.put('notes', 'n2', 'v2', modifiedMs: 2);
      await g.owner.sync(g.ownerAdapter);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'n2'), 'v2');
    });
    test('a delete signed by a member wipes nothing', () async {
      final g = await folderGroup(2);
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      final member = g.devices[1].device.id;
      final key = SignKey.fromSeed(List.filled(32, 7));
      final forged = await buildChainEntry(
        app: folderTestApp,
        poolId: g.poolId,
        seq: 99,
        prev: ChainHead.zeroHash,
        kind: ChainKind.delete,
        actor: member,
        payload: ChainPayload.delete(),
        signer: key,
        random: Random(3),
      );
      g.folder.files['feeds/$member/50.seg'] = await buildSegment(
        app: folderTestApp,
        poolId: g.poolId,
        deviceId: member,
        seq: 50,
        prev: ChainHead.zeroHash,
        entries: [FeedEntry(FeedKind.chain, forged)],
        signer: key,
        random: Random(4),
      );
      final wipes0 = g.adapters[1].wipes;

      await g.devices[1].sync(g.adapters[1]);
      expect(g.devices[1].pool, isNotNull);
      expect(g.adapters[1].wipes, wipes0);
      expect(g.adapters[1].rows, isNotEmpty);
    });

    test(
      'a folder sync advances the stored chain to the folder head',
      () async {
        final g = await folderGroup(3);
        await g.syncAll();
        final ownerSeq = await storedHeadSeq(g.secrets[0]);
        expect(ownerSeq, greaterThan(-1));
        expect(await storedHeadSeq(g.secrets[1]), ownerSeq);
        expect(await storedHeadSeq(g.secrets[2]), ownerSeq);
      },
    );
    test(
      'a joiner that never read the folder verifies a later delete',
      () async {
        final g = await folderGroup(2);
        await g.owner.deletePool();
        final wipes0 = g.adapters[1].wipes;

        await expectLater(
          g.devices[1].sync(g.adapters[1]),
          throwsA(isA<DeviceRemovedException>()),
        );
        expect(g.devices[1].pool, isNull);
        expect(g.adapters[1].wipes, wipes0);
      },
    );

    test('a folder read that does not extend the stored chain keeps it and reports it', () async {
      final g = await folderGroup(2);
      await g.syncAll();
      final pool = await storedPoolJson(g.secrets[1]);
      final chain = pool['chain']! as Map<String, Object?>;
      final hashes = chain['hashes']! as List<Object?>;
      final forged = b64u(Uint8List.fromList(List.filled(64, 0xab)));
      hashes[hashes.length - 1] = forged;
      await writeStoredPoolJson(g.secrets[1], pool);
      // A device loads its pool from the store only when it opens.
      final reopened = folderDevice('member1', 2, secrets: g.secrets[1]);
      await reopened.open();

      final report = await reopened.sync(g.adapters[1]);
      expect(report.refusals.map((r) => r.kind), [
        FolderRefusalKind.staleChain,
      ]);
      final kept = await storedPoolJson(g.secrets[1]);
      final keptHashes =
          (kept['chain']! as Map<String, Object?>)['hashes']! as List<Object?>;
      expect(keptHashes.last, forged);
    });

    test('a chain entry that is not parseable is skipped by the tombstone '
        'check', () async {
      final g = await folderGroup(2);
      await g.syncAll();
      final member = g.devices[1].device.id;
      final key = SignKey.fromSeed(List.filled(32, 7));
      g.folder.files['feeds/$member/50.seg'] = await buildSegment(
        app: folderTestApp,
        poolId: g.poolId,
        deviceId: member,
        seq: 50,
        prev: ChainHead.zeroHash,
        entries: [
          FeedEntry(FeedKind.chain, Uint8List.fromList([1, 2, 3])),
        ],
        signer: key,
        random: Random(4),
      );
      final wipes0 = g.adapters[1].wipes;

      await g.devices[1].sync(g.adapters[1]);
      expect(g.devices[1].pool, isNotNull);
      expect(g.adapters[1].wipes, wipes0);
    });
  });
}
