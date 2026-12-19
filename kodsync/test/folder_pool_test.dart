import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart'
    show MemorySecretStore, MemorySyncStateStore;
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed_archive.dart';
import 'package:kodsync/src/feed_epochs.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'support/kit_support.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';
import 'support/pool_layout.dart';

const _app = 'notes';

SyncConfig _config(String name) => SyncConfig(
  appId: _app,
  server: Uri.parse('https://sync.test'),
  client: 'notes/1',
  platform: 'test',
  deviceName: name,
);

Kodsync _device(String name, int seed, {FeedArchive? archive}) => Kodsync(
  config: _config(name),
  secrets: MemorySecretStore(),
  state: MemorySyncStateStore(),
  random: Random(seed),
  deviceFolder: replicaOf(archive),
  openFolder: openTestFolder(archive ?? MemoryFeedArchive()),
);

void main() {
  group('creating a folder pool', () {
    test(
      'writes the genesis segment and the kit wrap, and the chain verifies',
      () async {
        final folder = MemoryFolderStore();
        final archive = MemoryFeedArchive();
        final a = _device('A', 1, archive: archive);
        await a.open();
        final kit = await a.createPool(
          mode: PoolMode.folder,
          folder: folderDescriptor(folder),
        );
        final me = a.device.id;
        final poolId = normalizePoolId(kit.poolId)!;

        expect(
          folder.files.keys,
          containsAll([
            'feeds/$me/0.seg',
            wrapPath(1, null, kRecoveryRecipient),
          ]),
        );
        // The archive holds the segment before the folder was written.
        expect(
          await archive.highestSeq(
            archiveKey(normalizePoolId(kit.poolId)!, me),
          ),
          0,
        );

        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: poolId,
          segments: [
            for (final p in folder.files.keys)
              if (p.startsWith('feeds/')) folder.files[p]!,
          ],
          archive: MemoryFeedArchive(),
        );
        expect(view.refused, isEmpty);
        expect(view.rejectedSegments, 0);
        expect(view.chain.head!.seq, 0);
        expect(view.chain.owner, me);
        expect(view.chain.isActive(me), isTrue);
        expect(view.chain.epoch, 1);
      },
    );

    test('the kit words open the epoch-1 wrap and prove its key', () async {
      final folder = MemoryFolderStore();
      final a = _device('A', 2);
      await a.open();
      final kit = await a.createPool(
        mode: PoolMode.folder,
        folder: folderDescriptor(folder),
      );
      final poolId = normalizePoolId(kit.poolId)!;
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: poolId,
        segments: [
          for (final p in folder.files.keys)
            if (p.startsWith('feeds/')) folder.files[p]!,
        ],
        archive: MemoryFeedArchive(),
      );
      final material = await kitMaterial(
        kit.wordsText.split(' '),
        view.chain.kitPackage!,
      );
      final box = material.box;
      final wrapKey = material.wrapKey;
      final blob = folder.files[wrapPath(1, null, kRecoveryRecipient)]!;
      final opened = await unwrapEpochKey(
        app: _app,
        poolId: poolId,
        recipient: kRecoveryRecipient,
        box: box,
        chain: wrapKey,
        epoch: 1,
        blob: blob,
      );
      final expected = await recoveryEpochAuth(
        kitKey: material.secret,
        app: _app,
        poolId: poolId,
        firstKey: opened.key,
      );
      expect(opened.key, hasLength(kKeyBytes));
      expect(constantTimeEquals(expected, opened.auth), isTrue);
    });

    test(
      'a second folder pool is refused while this device is in one',
      () async {
        final a = _device('A', 3);
        await a.open();
        await a.createPool(
          mode: PoolMode.folder,
          folder: folderDescriptor(MemoryFolderStore()),
        );
        await expectLater(
          a.createPool(
            mode: PoolMode.folder,
            folder: folderDescriptor(MemoryFolderStore()),
          ),
          throwsA(isA<AlreadyInPoolException>()),
        );
      },
    );
  });
}
