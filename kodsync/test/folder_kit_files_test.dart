import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';

void main() {
  group('a folder pool keeps its kit package in the chain, not in files', () {
    late MemoryFolderStore folder;
    late FolderGroup g;

    setUp(() async {
      folder = MemoryFolderStore();
      g = await folderGroup(1, folder: folder);
    });

    Set<String> kitFiles() =>
        folder.files.keys.where((k) => k.startsWith('kits/')).toSet();

    test('creating a folder pool writes no kit file', () {
      expect(kitFiles(), isEmpty);
    });

    test('a folder device recovers from the words with no kit file', () async {
      final r = folderDevice('recovering', 31);
      await r.open();
      final attempt = await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      expect(attempt.deviceId, r.device.id);
      expect(kitFiles(), isEmpty);
    });

    test(
      'a confirmed kit is read from the chain, and the old words stop',
      () async {
        final owner = g.devices[0];
        final next = await owner.newRecoveryKit();
        await owner.confirmRecoveryKit();
        expect(kitFiles(), isEmpty);

        final old = folderDevice('old', 32);
        await old.open();
        await expectLater(
          old.recover(
            poolId: g.poolId,
            words: g.wordsText,
            folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
          ),
          throwsA(isA<WrongRecoveryWordsException>()),
        );

        final fresh = folderDevice('fresh', 33);
        await fresh.open();
        final attempt = await fresh.recover(
          poolId: g.poolId,
          words: next.wordsText,
          folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
        );
        expect(attempt.deviceId, fresh.device.id);
      },
    );
  });
}
