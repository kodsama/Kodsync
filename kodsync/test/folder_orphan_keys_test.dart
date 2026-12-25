import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// Syncs the devices at [live] in order: the ones that left are not synced.
Future<void> _syncLive(FolderGroup g, List<int> live) async {
  for (final i in live) {
    await g.devices[i].sync(g.adapters[i]);
  }
}

void main() {
  group('the keys of a rotation that lost its fork', () {
    test('records the loser sealed before it learned of the winner are read by '
        'the winner', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      // Member 2 leaves, so the pool is due for a rotation that the owner and
      // member 1 both make.
      await g.devices[2].leavePool(adapter: g.adapters[2]);
      final junior = g.devices[1];
      g.adapters[1].put('notes', 'j1', 'junior writes', modifiedMs: 5);
      // The junior's sync runs just before the owner's rotate lands. Its rotate
      // takes the seq first, and its record is sealed under that rotate's key
      // before the owner's rotate reaches the folder.
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () => junior.sync(g.adapters[1]);
      await g.owner.sync(g.ownerAdapter);

      await _syncLive(g, [1, 0, 1, 0]);

      expect(g.ownerAdapter.text('notes', 'j1'), 'junior writes');
      final pool = await storedPoolJson(g.secrets[1]);
      expect(pool['orphans'], isEmpty);
    });

    test('a member that adopted the losing rotate and wrote records under its '
        'key is read by the winner', () async {
      final folder = RacingFolder();
      final g = await folderGroup(5, folder: folder);
      await g.syncAll();
      // Four members remain, so the rotation's losing entry gets no majority
      // of acknowledgements from the members that vote on it.
      await g.devices[4].leavePool(adapter: g.adapters[4]);
      g.adapters[2].put('notes', 'm2', 'third writes', modifiedMs: 6);
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () async {
        await g.devices[1].sync(g.adapters[1]);
        await g.devices[2].sync(g.adapters[2]);
      };
      await g.owner.sync(g.ownerAdapter);

      await _syncLive(g, [1, 2, 0, 1, 2, 0]);

      expect(g.ownerAdapter.text('notes', 'm2'), 'third writes');
    });

    test(
      'orphan keys survive a restart taken before the re-seal ran',
      () async {
        final folder = RacingFolder();
        final juniorArchive = MemoryFeedArchive();
        final g = await folderGroup(
          3,
          folder: folder,
          joinerArchives: {1: juniorArchive},
        );
        await g.syncAll();
        await g.devices[2].leavePool(adapter: g.adapters[2]);
        final junior = g.devices[1];
        g.adapters[1].put('notes', 'j1', 'junior writes', modifiedMs: 5);
        folder.prefix = 'feeds/${g.owner.device.id}/';
        folder.beforeWrite = () => junior.sync(g.adapters[1]);
        await g.owner.sync(g.ownerAdapter);

        // The junior's next sync drops its key for the losing rotate, then the app
        // stops after it marks the junior's new edit pushed, before the re-seal of
        // j1 is reached.
        g.adapters[1].put('notes', 'j2', 'edit after', modifiedMs: 6);
        g.adapters[1].onMarkPushed = () => throw StateError('the app stopped');
        await expectLater(junior.sync(g.adapters[1]), throwsStateError);
        g.adapters[1].onMarkPushed = null;

        final restarted = folderDevice(
          'member1',
          2,
          secrets: g.secrets[1],
          archive: juniorArchive,
        );
        await restarted.open();
        await restarted.sync(g.adapters[1]);
        await g.owner.sync(g.ownerAdapter);

        expect(g.ownerAdapter.text('notes', 'j1'), 'junior writes');
        expect(g.ownerAdapter.text('notes', 'j2'), 'edit after');
      },
    );
  });
}
