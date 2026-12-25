import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';

void main() {
  group('a delete carries the chain it extends', () {
    test(
      'a device whose stored chain lacks the admission of the deleter applies '
      'the delete from the folder',
      () async {
        final folder = MemoryFolderStore();
        // The third device is admitted after member 1 last read the folder, so
        // member 1 holds no entry of that admission.
        final g = await folderGroup(3, folder: folder);
        await g.devices[2].deletePool();

        await expectLater(
          g.devices[1].sync(g.adapters[1]),
          throwsA(isA<DeviceRemovedException>()),
        );
        expect(g.devices[1].pool, isNull);
      },
    );

    test(
      'a delete made while a recovery is open carries the recovery start',
      () async {
        final folder = MemoryFolderStore();
        final g = await folderGroup(2, folder: folder);
        await g.syncAll();
        final recovering = folderDevice('recovering', 9);
        await recovering.open();
        await recovering.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(folderDescriptor(folder)),
        );

        await g.owner.deletePool();

        expect(g.owner.pool, isNull);
        await expectLater(
          g.devices[1].sync(g.adapters[1]),
          throwsA(isA<DeviceRemovedException>()),
        );
      },
    );

    test(
      'a member that finds the pool deleted leaves the deleter\'s tombstone in '
      'place',
      () async {
        final folder = MemoryFolderStore();
        final g = await folderGroup(2, folder: folder);
        await g.syncAll();
        await g.owner.deletePool();
        Set<String> feeds() => {
          for (final p in folder.files.keys)
            if (p.startsWith('feeds/')) p,
        };
        final tombstone = feeds();
        expect(tombstone, isNotEmpty);

        await g.devices[1].deletePool();

        expect(g.devices[1].pool, isNull);
        expect(feeds(), tombstone);
      },
    );
  });
}
