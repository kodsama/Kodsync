import 'dart:typed_data';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// Syncs the devices at [live] in order: the ones that left are not synced.
Future<void> _syncLive(FolderGroup g, List<int> live) async {
  for (final i in live) {
    await g.devices[i].sync(g.adapters[i]);
  }
}

/// A folder that runs the hook registered for a path prefix once, just before
/// the first write under that prefix.
class _ScriptedFolder extends MemoryFolderStore {
  final Map<String, Future<void> Function()> beforeWriteUnder = {};

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final prefix = beforeWriteUnder.keys.where(path.startsWith).firstOrNull;
    if (prefix != null) await beforeWriteUnder.remove(prefix)!();
    return super.writeOnce(path, bytes);
  }
}

void main() {
  group('the keys of a rotation that lost its fork', () {
    test(
      'a device that switches twice at one epoch keeps both orphans, and seals '
      'both of its records again',
      () async {
        final folder = _ScriptedFolder();
        final g = await folderGroup(5, folder: folder);
        await g.syncAll();
        // Member 4 leaves, so the pool is due for a rotation that three members
        // make at one seq: member 2's, then member 1's, then the owner's. Each
        // wins over the ones before it, since the owner is the most senior.
        await g.devices[4].leavePool(adapter: g.adapters[4]);
        final observer = g.devices[3];
        final observerAdapter = g.adapters[3];
        folder.beforeWriteUnder['feeds/${g.devices[1].device.id}/'] = () async {
          await g.devices[2].sync(g.adapters[2]);
          observerAdapter.put('notes', 'first', 'first rotate', modifiedMs: 6);
          await observer.sync(observerAdapter);
        };
        folder.beforeWriteUnder['feeds/${g.owner.device.id}/'] = () async {
          await g.devices[1].sync(g.adapters[1]);
          observerAdapter.put(
            'notes',
            'second',
            'second rotate',
            modifiedMs: 7,
          );
          // The app stops after the second record is pushed, so the observer
          // switches to member 1's key and holds both keys before the owner's
          // rotate lands and before anything is sealed again.
          observerAdapter.onMarkPushed = () =>
              throw StateError('the app stopped');
          await expectLater(observer.sync(observerAdapter), throwsStateError);
          observerAdapter.onMarkPushed = null;
        };
        await g.owner.sync(g.ownerAdapter);

        await _syncLive(g, [3, 0, 3, 0]);

        expect(g.ownerAdapter.text('notes', 'first'), 'first rotate');
        expect(g.ownerAdapter.text('notes', 'second'), 'second rotate');
      },
    );

    test('a removal the loser makes before any sync settled the fork seals '
        'the next epoch under the key the chain binds', () async {
      final folder = RacingFolder();
      final g = await folderGroup(4, folder: folder);
      await g.syncAll();
      await g.devices[2].leavePool(adapter: g.adapters[2]);
      final junior = g.devices[1];
      // The junior rotates first and holds the key of the rotate that loses.
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () => junior.sync(g.adapters[1]);
      await g.owner.sync(g.ownerAdapter);

      // No sync in between: the junior still holds its losing key.
      await junior.removeDevice(g.devices[3].device.id);
      g.ownerAdapter.put('notes', 'after', 'after the removal', modifiedMs: 9);
      await g.owner.sync(g.ownerAdapter);
      await junior.sync(g.adapters[1]);

      expect(g.adapters[1].text('notes', 'after'), 'after the removal');
      expect(
        (await g.owner.status()).currentEpoch,
        (await junior.status()).currentEpoch,
      );
    });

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

    test('a conflicted record whose one head the loser sealed under its key is '
        'sealed again, so the orphan key goes', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      g.adapters[1].put('notes', 'j1', 'shared', modifiedMs: 1);
      await g.syncAll();
      await g.devices[2].leavePool(adapter: g.adapters[2]);
      final junior = g.devices[1];
      // Both edit the record during the rotation. The junior's edit is sealed
      // under its losing rotate's key, the owner's under the winner's, so the
      // record has two heads and one of them opens only under the orphan.
      g.adapters[1].put('notes', 'j1', 'junior writes', modifiedMs: 5);
      g.ownerAdapter.put('notes', 'j1', 'owner writes', modifiedMs: 6);
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () => junior.sync(g.adapters[1]);
      await g.owner.sync(g.ownerAdapter);

      await _syncLive(g, [1, 0, 1, 0, 1, 0]);

      expect((await storedPoolJson(g.secrets[1]))['orphans'], isEmpty);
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

    test('a removed device\'s record under the losing key is sealed again by '
        'the senior member, for members that never held that key', () async {
      final folder = RacingFolder();
      final g = await folderGroup(5, folder: folder);
      await g.syncAll();
      // Member 4 leaves, so members 1 and 2 both rotate at one seq. Member 2's
      // lands first: it seals a record under its key, and the owner adopts it.
      // The votes split, and member 1 is more senior, so member 1's rotate wins.
      await g.devices[4].leavePool(adapter: g.adapters[4]);
      g.adapters[2].put('notes', 'x', 'before removal', modifiedMs: 6);
      folder.prefix = 'feeds/${g.devices[1].device.id}/';
      folder.beforeWrite = () async {
        await g.devices[2].sync(g.adapters[2]);
        await g.owner.sync(g.ownerAdapter);
      };
      await g.devices[1].sync(g.adapters[1]);
      // Member 2 is removed before it learns its rotate lost, so it never
      // seals its record again. Member 3 never held member 2's key.
      await g.devices[1].removeDevice(g.devices[2].device.id);

      await _syncLive(g, [0, 3, 0, 3]);

      expect(g.adapters[3].text('notes', 'x'), 'before removal');
      expect((await storedPoolJson(g.secrets[0]))['orphans'], isEmpty);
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
