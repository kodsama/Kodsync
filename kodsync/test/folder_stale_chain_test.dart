import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

/// A store that takes the writes of wrap files away, as a provider that drops
/// them does, so an owner's rotation never lands.
class _WrapDroppingFolder extends MemoryFolderStore {
  bool dropWraps = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (dropWraps && path.startsWith('wraps/')) {
      throw StateError('the provider dropped the wrap');
    }
    return super.writeOnce(path, bytes);
  }
}

/// A view of [inner] that does not show [hidden], as a route withholding one
/// segment does. Everything else reads through unchanged.
class _WithholdingFolder implements FolderStore {
  _WithholdingFolder(this._inner, this._hidden);

  final FolderStore _inner;
  final String _hidden;

  @override
  Future<List<String>> list(String dir) async => [
    for (final n in await _inner.list(dir))
      if ('$dir/$n' != _hidden) n,
  ];

  @override
  Future<Uint8List?> read(String path) async =>
      path == _hidden ? null : _inner.read(path);

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) =>
      _inner.writeOnce(path, bytes);

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
}

void main() {
  group('a read the device refused to adopt', () {
    test('holds the writes of a device that adopted a removal the route now '
        'withholds', () async {
      final folder = _WrapDroppingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final ownerId = g.owner.device.id;
      folder.dropWraps = true;
      await expectLater(
        g.owner.removeDevice(g.devices[2].device.id),
        throwsStateError,
      );
      // The member reads the removal, so its adopted chain holds the rotation
      // that is still due. Its epoch is the one the removed device may hold.
      await g.devices[1].sync(g.adapters[1]);
      expect((await g.devices[1].status()).rotationDue, isTrue);

      // The route now withholds the owner's newest segment, the one with the
      // removal. This member reads from the route alone.
      final withheld = 'feeds/$ownerId/${highestSeqOf(folder, ownerId)}.seg';
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        openFolder: (_) => FolderMode(
          store: _WithholdingFolder(folder, withheld),
          archive: MemoryFeedArchive(),
        ),
      );
      await member.open();
      final memberId = member.device.id;
      final before = highestSeqOf(folder, memberId);
      final adapter = MemoryAdapter()
        ..put('notes', 'n1', 'written under the held epoch', modifiedMs: 1);

      final report = await member.sync(adapter);

      expect(report.writesHeld, isTrue);
      expect(
        report.refusals.map((r) => r.kind),
        contains(FolderRefusalKind.staleChain),
      );
      expect(highestSeqOf(folder, memberId), before);
      expect((await member.status()).writesHeld, isTrue);
      expect(member.pool, isNotNull);
    });

    test('keeps the pool keys when the read lacks the entry that admitted the '
        'device', () async {
      final folder = MemoryFolderStore();
      final g = await folderGroup(2, folder: folder);
      final ownerId = g.owner.device.id;
      // The owner's newest segment is the one that admitted the member.
      final withheld = 'feeds/$ownerId/${highestSeqOf(folder, ownerId)}.seg';
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        openFolder: (_) => FolderMode(
          store: _WithholdingFolder(folder, withheld),
          archive: MemoryFeedArchive(),
        ),
      );
      await member.open();

      final report = await member.sync(MemoryAdapter());

      expect(member.pool, isNotNull);
      expect(
        report.refusals.map((r) => r.kind),
        contains(FolderRefusalKind.staleChain),
      );
    });
  });
}
