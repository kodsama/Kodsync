import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'package:kodsync/testing.dart';

import 'support/memory_feed_archive.dart';
import 'support/admit.dart';

/// A folder whose rotation wraps can be made to fail, as a remover that crashed
/// after its removal and before its rotation would leave them.
class _CrashingWraps extends MemoryFolderStore {
  bool crash = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (crash && path.startsWith('wraps/')) throw StateError('crashed');
    return super.writeOnce(path, bytes);
  }
}

/// A folder that refuses a write once under [prefix], as one that already
/// holds the name does.
class _RefusingFolder extends MemoryFolderStore {
  _RefusingFolder(this.prefix);

  final String prefix;
  bool refuse = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (refuse && path.startsWith(prefix)) return false;
    return super.writeOnce(path, bytes);
  }
}

void main() {
  group('removing a device from a folder pool', () {
    test(
      'the owner rotates the epoch, and the removed device gets no wrap for it',
      () async {
        final g = await folderGroup(3);
        final owner = g.owner;
        final removed = g.devices[2];
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();

        await owner.removeDevice(removed.device.id);
        g.ownerAdapter.put('notes', 'n2', 'secret', modifiedMs: 2);
        await owner.sync(g.ownerAdapter);

        final wraps = g.folder.files.keys
            .where((k) => k.startsWith('wraps/2/'))
            .toList();
        expect(
          wraps.where((k) => k.endsWith('/${removed.device.id}.wrap')),
          isEmpty,
        );
        expect(
          wraps.where((k) => k.endsWith('/${g.devices[1].device.id}.wrap')),
          hasLength(1),
        );
        expect(wraps.where((k) => k.endsWith('/recovery.wrap')), hasLength(1));

        // The write after the removal is sealed under the new epoch.
        final ownId = owner.device.id;
        expect(lastRecordEpochs(g.folder, ownId), everyElement(2));
      },
    );

    test(
      'the removed device refuses to sync and never reads data written after '
      'its removal',
      () async {
        final g = await folderGroup(3);
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();
        await g.owner.removeDevice(g.devices[2].device.id);
        g.ownerAdapter.put('notes', 'n2', 'secret', modifiedMs: 2);
        await g.owner.sync(g.ownerAdapter);

        await expectLater(
          g.devices[2].sync(g.adapters[2]),
          throwsA(isA<KodsyncException>()),
        );
        expect(g.adapters[2].text('notes', 'n2'), isNull);

        await g.devices[1].sync(g.adapters[1]);
        expect(g.adapters[1].text('notes', 'n2'), 'secret');
      },
    );

    test(
      'a member holds its record writes between a removal and its rotation',
      () async {
        final folder = _CrashingWraps();
        final g = await folderGroup(3, folder: folder);
        final owner = g.owner;
        final member = g.devices[1];
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();

        folder.crash = true;
        await expectLater(
          owner.removeDevice(g.devices[2].device.id),
          throwsA(isA<StateError>()),
        );
        folder.crash = false;
        final before = lastRecordEpochs(folder, member.device.id);

        g.adapters[1].put('notes', 'm1', 'under the old epoch', modifiedMs: 2);
        final held = await member.sync(g.adapters[1]);
        expect(held.writesHeld, isTrue);
        expect(lastRecordEpochs(folder, member.device.id), before);

        // The owner's next sync finishes the rotation, and the held edit then
        // goes out under the new epoch.
        await owner.sync(g.ownerAdapter);
        final released = await member.sync(g.adapters[1]);
        expect(released.writesHeld, isFalse);
        expect(lastRecordEpochs(folder, member.device.id), everyElement(2));
        await owner.sync(g.ownerAdapter);
        expect(g.ownerAdapter.text('notes', 'm1'), 'under the old epoch');
      },
    );

    test('only the owner removes a device', () async {
      final g = await folderGroup(3);
      await expectLater(
        g.devices[1].removeDevice(g.devices[2].device.id),
        throwsA(isA<KodsyncException>()),
      );
      await g.syncAll();
      expect(g.devices[2].pool, isNotNull);
    });

    test('a device already removed cannot be removed again', () async {
      final g = await folderGroup(2);
      await g.owner.removeDevice(g.devices[1].device.id);
      await expectLater(
        g.owner.removeDevice(g.devices[1].device.id),
        throwsA(isA<KodsyncException>()),
      );
    });
  });

  group('leaving a folder pool', () {
    test(
      'a device that leaves keeps its records visible to devices joining later',
      () async {
        final g = await folderGroup(2);
        g.adapters[1].put(
          'notes',
          'n1',
          'written by the leaver',
          modifiedMs: 1,
        );
        await g.devices[1].sync(g.adapters[1]);
        await g.devices[1].leavePool(adapter: g.adapters[1]);

        final newcomer = folderDevice('newcomer', 9);
        await newcomer.open();
        final adapter = MemoryAdapter();
        final offer = await newcomer.openOffer(
          adapter: adapter,
          folder: FolderMode(store: g.folder, archive: MemoryFeedArchive()),
        );
        final approval = await g.owner.approveOffer(
          await g.owner.readOffer(offer.qrText),
        );
        final (welcome, _) = await admitOffer(
          g.owner,
          approval,
          newcomer,
          offer,
        );
        await newcomer.acceptWelcome(
          welcome!,
          digits: welcome.digits,
          adapter: adapter,
        );
        await newcomer.sync(adapter);

        expect(adapter.text('notes', 'n1'), 'written by the leaver');
      },
    );
  });

  group('a rotation whose wraps already exist', () {
    test('is refused before the remove entry is written', () async {
      final store = _RefusingFolder('wraps/2/');
      final g = await folderGroup(3, folder: store);
      store.refuse = true;
      await expectLater(
        g.owner.removeDevice(g.devices[2].device.id),
        throwsA(isA<KodsyncException>()),
      );
      expect(store.files.keys.where((k) => k.startsWith('wraps/2/')), isEmpty);
    });
  });
}
