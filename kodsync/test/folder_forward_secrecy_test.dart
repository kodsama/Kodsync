import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:kodsync/src/feed_writer.dart' show segmentSeqOf;
import 'package:kodsync/src/pool_keys.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';

/// A folder that runs [beforeWrite] once, just before the first write under
/// [prefix]: another device's entry lands at the head the writer read.
class _RacingFolder extends MemoryFolderStore {
  Future<void> Function()? beforeWrite;
  String prefix = '';

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final hook = beforeWrite;
    if (hook != null && path.startsWith(prefix)) {
      beforeWrite = null;
      await hook();
    }
    return super.writeOnce(path, bytes);
  }
}

void main() {
  group('rekeying a device in a folder pool', () {
    test('a rekey that loses the chain race keeps the old key', () async {
      final folder = _RacingFolder();
      final g = await folderGroup(2, folder: folder);
      final member = g.devices[1];
      final memberId = member.device.id;
      await g.syncAll();
      folder.prefix = 'feeds/$memberId/';
      folder.beforeWrite = () => g.owner.rotateDeviceKeys();
      await expectLater(
        member.rotateDeviceKeys(),
        throwsA(isA<KodsyncException>()),
      );

      // The member still signs with the key the chain records. The owner's
      // rotation holds the member's writes until it lands, so both read twice.
      g.adapters[1].put('notes', 'late', 'after race', modifiedMs: 9);
      for (var round = 0; round < 2; round++) {
        await g.owner.sync(g.ownerAdapter);
        await member.sync(g.adapters[1]);
      }
      await g.owner.sync(g.ownerAdapter);
      expect(g.ownerAdapter.text('notes', 'late'), 'after race');
    });

    test('the superseded key closes at the segment after its rekey', () async {
      final g = await folderGroup(2);
      final owner = g.owner;
      final id = owner.device.id;
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      final before = highestSeqOf(g.folder, id);

      await owner.rotateDeviceKeys();

      final view = await readFeeds(
        signatures: SignatureCache(),
        app: folderTestApp,
        poolId: normalizePoolId(owner.pool!.poolId)!,
        segments: [
          for (final p in g.folder.files.keys)
            if (p.startsWith('feeds/')) g.folder.files[p]!,
        ],
        archive: MemoryFeedArchive(),
      );
      // The rekey sits in the segment after the last one before it, so the new
      // key starts one segment later.
      final member = view.chain.members[id]!;
      expect(member.signFromSeq, before + 2);
      expect(member.formerSignEras.single.untilSeq, before + 2);
    });

    test(
      'a member rekey rotates the pool without waiting for the owner',
      () async {
        final g = await folderGroup(3);
        final member = g.devices[1];
        await g.syncAll();

        await member.rotateDeviceKeys();
        await member.sync(g.adapters[1]);

        final status = await member.status();
        expect(status.rotationDue, isFalse);
        expect(status.currentEpoch, 2);
      },
    );

    test('a device writes and syncs under its new key', () async {
      final g = await folderGroup(2);
      await g.owner.rotateDeviceKeys();
      g.ownerAdapter.put('notes', 'n1', 'after rekey', modifiedMs: 1);
      await g.syncAll();
      expect(g.adapters[1].text('notes', 'n1'), 'after rekey');
    });
  });

  group('forward secrecy after a rotation', () {
    test('a device seals its own records again under the new epoch', () async {
      final g = await folderGroup(3);
      final member = g.devices[1];
      g.adapters[1].put('notes', 'b1', 'written before', modifiedMs: 1);
      await g.syncAll();
      final memberId = member.device.id;

      await g.owner.removeDevice(g.devices[2].device.id);
      await member.sync(g.adapters[1]);

      expect(lastRecordEpochs(g.folder, memberId), everyElement(2));
    });

    test(
      'the owner seals again the records a removed member authored',
      () async {
        final g = await folderGroup(3);
        final removed = g.devices[2];
        g.adapters[2].put(
          'notes',
          'c1',
          'from the removed member',
          modifiedMs: 1,
        );
        await g.syncAll();

        await g.owner.removeDevice(removed.device.id);
        await g.owner.sync(g.ownerAdapter);

        final ownerId = g.owner.device.id;
        final epochs = lastRecordEpochs(g.folder, ownerId);
        expect(epochs, isNotEmpty);
        expect(epochs, everyElement(2));
      },
    );

    test('a removed member\'s record the owner never pulled reaches the '
        'owner\'s app when the owner seals it again', () async {
      final g = await folderGroup(3);
      final removed = g.devices[2];
      g.adapters[2].put('notes', 'c1', 'unread by the owner', modifiedMs: 1);
      await removed.sync(g.adapters[2]);

      await g.owner.removeDevice(removed.device.id);
      await g.owner.sync(g.ownerAdapter);

      expect(lastRecordEpochs(g.folder, g.owner.device.id), everyElement(2));
      expect(g.ownerAdapter.text('notes', 'c1'), 'unread by the owner');
      // The next sync reads the re-sealed version as already applied.
      g.ownerAdapter.put('notes', 'c1', 'edited by the owner', modifiedMs: 5);
      await g.owner.sync(g.ownerAdapter);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'c1'), 'edited by the owner');
    });

    test('a record a removed member\'s feed carries under the owner\'s name is '
        'not re-sealed as the owner\'s', () async {
      final g = await folderGroup(3);
      final removed = g.devices[2];
      final removedId = removed.device.id;
      final ownerId = g.owner.device.id;
      await g.syncAll();

      // The removed member signs a record that names the owner as writer, into
      // its own next segment, sealed under the epoch keys it still holds.
      final poolId = normalizePoolId(g.owner.pool!.poolId)!;
      final pool = await storedPoolJson(g.secrets[2]);
      final keys = PoolKeys(
        app: folderTestApp,
        poolId: poolId,
        naming: unb64u(pool['naming']! as String),
        epochs: {
          for (final e in (pool['epochs']! as Map<String, Object?>).entries)
            int.parse(e.key): unb64u(e.value! as String),
        },
      );
      final version = await sealRecordVersion(
        keys: keys,
        collection: 'notes',
        localId: 'forged',
        body: Uint8List.fromList(utf8.encode('forged')),
        modifiedMs: 1,
        schema: 1,
        writerDeviceId: ownerId,
        parents: const [],
        writerHead: ChainHead(0, ChainHead.zeroHash),
        random: Random(11),
      );
      final seeds = jsonDecode(
        utf8.decode(
          (await g.secrets[2].read('kodsync.$folderTestApp.device'))!,
        ),
      ) as Map<String, Object?>;
      final removedKey = SignKey.fromSeed(unb64u(seeds['signSeed']! as String));
      final feedPrefix = 'feeds/$removedId/';
      final last = g.folder.files.keys
          .where((p) => p.startsWith(feedPrefix))
          .map((p) => int.parse(p.split('/').last.split('.').first))
          .reduce((a, b) => a > b ? a : b);
      final lastPath = '$feedPrefix$last.seg';
      g.folder.files['$feedPrefix${last + 1}.seg'] = await buildSegment(
        app: folderTestApp,
        poolId: poolId,
        deviceId: removedId,
        seq: last + 1,
        prev: await sha512(g.folder.files[lastPath]!),
        entries: [FeedEntry(FeedKind.record, version.encode())],
        signer: removedKey,
        random: Random(12),
      );
      await g.owner.sync(g.ownerAdapter);
      expect(g.ownerAdapter.text('notes', 'forged'), 'forged');

      final ownerSeqsBefore = highestSeqOf(g.folder, ownerId);
      await g.owner.removeDevice(removedId);
      await g.owner.sync(g.ownerAdapter);

      final recordId = await keys.recordId('notes', 'forged');
      for (final path in g.folder.files.keys) {
        if (!path.startsWith('feeds/$ownerId/')) continue;
        final seq = int.parse(path.split('/').last.split('.').first);
        if (seq <= ownerSeqsBefore) continue;
        final segment = Segment.parse(g.folder.files[path]!);
        for (final e in segment.entries) {
          if (e.kind != FeedKind.record) continue;
          expect(RecordVersion.parse(e.bytes).recordId, isNot(recordId));
        }
      }
    });

    test('a local edit to a record whose head this device cannot open syncs '
        'without naming that head as a parent', () async {
      final g = await folderGroup(2);
      g.ownerAdapter.put('notes', 'n1', 'from the owner', modifiedMs: 1);
      await g.syncAll();

      // The member's copy of epoch 1 is damaged, so the owner's head no
      // longer opens there. It restarts to load the damaged copy.
      final pool = await storedPoolJson(g.secrets[1]);
      (pool['epochs']! as Map<String, Object?>)['1'] = b64u(Uint8List(32));
      await writeStoredPoolJson(g.secrets[1], pool);
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        folder: g.folder,
      );
      await member.open();
      final adapter = g.adapters[1]
        ..put('notes', 'n1', 'edited blind', modifiedMs: 5);

      final report = await member.sync(adapter);
      expect(report.pushed, 1);
      expect(report.unreadable, greaterThan(0));
      expect(await adapter.hasPendingChange('notes', 'n1'), isFalse);

      // The owner's head is left standing, so the owner folds both versions
      // through resolve instead of seeing its own version superseded.
      final memberId = member.device.id;
      final paths = {
        for (final n in g.folder.files.keys)
          if (n.startsWith('feeds/$memberId/') &&
              segmentSeqOf(n.split('/').last) != null)
            segmentSeqOf(n.split('/').last)!: n,
      };
      final written = [
        for (final seq in paths.keys.toList()..sort((a, b) => b.compareTo(a)))
          for (final e in Segment.parse(g.folder.files[paths[seq]!]!).entries)
            if (e.kind == FeedKind.record) e,
      ];
      expect(written, isNotEmpty);
      expect(RecordVersion.parse(written.first.bytes).parents, isEmpty);
    });

    test('a removed member\'s record that does not open under its epoch key is '
        'left unsealed, and the owner\'s sync goes on', () async {
      final root = Directory.systemTemp.createTempSync('kodsync-reseal-');
      addTearDown(() => root.deleteSync(recursive: true));
      final archivePath = '${root.path}/owner-archive';
      final g = await folderGroup(
        3,
        ownerArchive: DirectoryFeedArchive(archivePath),
      );
      g.adapters[2].put(
        'notes',
        'c1',
        'from the removed member',
        modifiedMs: 1,
      );
      await g.syncAll();
      await g.owner.removeDevice(g.devices[2].device.id);

      // The owner's copy of epoch 1 is damaged, so the record does not open
      // under it and the reseal cannot re-seal it. The owner restarts to load
      // the damaged copy.
      final pool = await storedPoolJson(g.secrets[0]);
      (pool['epochs']! as Map<String, Object?>)['1'] = b64u(Uint8List(32));
      await writeStoredPoolJson(g.secrets[0], pool);
      final restarted = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        archive: DirectoryFeedArchive(archivePath),
      );
      await restarted.open();

      await expectLater(restarted.sync(g.ownerAdapter), completes);
      expect(
        lastRecordEpochs(g.folder, g.devices[2].device.id),
        everyElement(1),
      );
    });

    test('old epoch keys are dropped once every active member has passed the '
        'rotation', () async {
      final g = await folderGroup(3);
      final owner = g.owner;
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      await owner.removeDevice(g.devices[2].device.id);

      // The member has not read the rotation yet: the owner still holds epoch 1.
      await owner.sync(g.ownerAdapter);
      expect(await heldEpochs(g.secrets[0], folderTestApp), {1, 2});

      await g.devices[1].sync(g.adapters[1]);
      await owner.sync(g.ownerAdapter);
      expect(await heldEpochs(g.secrets[0], folderTestApp), {2});
    });

    test('a removed member does not pass the rotation for the owner', () async {
      final g = await folderGroup(3);
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      await g.owner.removeDevice(g.devices[2].device.id);
      await g.owner.sync(g.ownerAdapter);
      await g.owner.sync(g.ownerAdapter);
      // Member 1 never read the rotation, so the key of epoch 1 stays.
      expect(
        await heldEpochs(g.secrets[0], folderTestApp),
        containsAll([1, 2]),
      );
    });
  });

  group('compaction in a folder pool', () {
    test('a compaction whose live records do not fit one snapshot is skipped, '
        'and the owner keeps its segments', () async {
      final g = await folderGroup(2);
      final owner = g.owner;
      final ownId = owner.device.id;
      Set<String> ownSegments() => {
        for (final p in g.folder.files.keys)
          if (p.startsWith('feeds/$ownId/')) p,
      };

      // 1360 live records in 34 segments: past the 1024 entries one snapshot
      // segment may hold, so the compaction the member has verified is refused.
      for (var i = 0; i < 34; i++) {
        for (var j = 0; j < 40; j++) {
          g.ownerAdapter.put('notes', 'n${i}_$j', 'v', modifiedMs: i + 1);
        }
        await owner.sync(g.ownerAdapter);
      }
      await g.devices[1].sync(g.adapters[1]);
      final before = ownSegments();

      await expectLater(owner.sync(g.ownerAdapter), completes);
      expect(ownSegments(), containsAll(before));
    });

    test('a feed is compacted once it has grown, and the member still reads '
        'every record', () async {
      final g = await folderGroup(2);
      final owner = g.owner;
      final ownId = owner.device.id;
      for (var i = 0; i < 34; i++) {
        g.ownerAdapter.put('notes', 'n$i', 'v$i', modifiedMs: i + 1);
        await owner.sync(g.ownerAdapter);
      }
      await g.devices[1].sync(g.adapters[1]);
      await owner.sync(g.ownerAdapter);

      final kept = g.folder.files.keys
          .where((p) => p.startsWith('feeds/$ownId/'))
          .length;
      expect(kept, lessThan(highestSeqOf(g.folder, ownId) + 1));

      g.ownerAdapter.put('notes', 'late', 'after compaction', modifiedMs: 99);
      await owner.sync(g.ownerAdapter);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'late'), 'after compaction');
      expect(g.adapters[1].text('notes', 'n0'), 'v0');
    });
  });

  group('two members rotating one due pool at once', () {
    // A device leaves, which leaves the pool due. The creator is the most senior
    // member, so its rotate wins a fork at the seq both rotates name.
    Future<FolderGroup> dueAfterLeave(_RacingFolder folder) async {
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      await g.devices[2].leavePool(adapter: g.adapters[2]);
      return g;
    }

    Future<void> expectSameKey(FolderGroup g) async {
      final epoch = (await g.devices[0].status()).currentEpoch;
      expect((await g.devices[1].status()).currentEpoch, epoch);
      g.adapters[0].put('notes', 'from0', 'senior writes', modifiedMs: 20);
      await g.devices[0].sync(g.adapters[0]);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'from0'), 'senior writes');
      g.adapters[1].put('notes', 'from1', 'junior writes', modifiedMs: 21);
      await g.devices[1].sync(g.adapters[1]);
      await g.devices[0].sync(g.adapters[0]);
      expect(g.adapters[0].text('notes', 'from1'), 'junior writes');
    }

    test('the junior that rotates first adopts the senior rotate that takes '
        'the seq', () async {
      final folder = _RacingFolder();
      final g = await dueAfterLeave(folder);
      final junior = g.devices[1].device.id;
      // The senior's sync runs just before the junior's rotate lands, so the
      // senior's rotate takes the seq first and the junior's loses the fork.
      folder.prefix = 'feeds/$junior/';
      folder.beforeWrite = () => g.devices[0].sync(g.adapters[0]);
      await g.devices[1].sync(g.adapters[1]);
      await expectSameKey(g);
    });

    test('the junior whose rotate lands first and reads back alone still '
        'adopts the senior rotate that lands later', () async {
      final folder = _RacingFolder();
      final g = await dueAfterLeave(folder);
      final senior = g.devices[0].device.id;
      // The junior rotates while the senior's rotate is still unwritten, so the
      // junior's read back shows only its own rotate and it keeps its key. The
      // senior's rotate then lands at the same seq and wins the fork.
      folder.prefix = 'feeds/$senior/';
      folder.beforeWrite = () => g.devices[1].sync(g.adapters[1]);
      await g.devices[0].sync(g.adapters[0]);
      await g.devices[1].sync(g.adapters[1]);
      await expectSameKey(g);
    });
  });
}
