import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart'
    show
        FolderLimits,
        FolderStore,
        MalformedListingException,
        MemoryFolderStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// A view of [_inner] whose listing of [_dir] is refused, as a provider that
/// cannot list it does. Everything else reads through unchanged.
class _UnlistableFolder implements FolderStore {
  _UnlistableFolder(this._inner, this._dir);

  final FolderStore _inner;
  final String _dir;

  @override
  Future<List<String>> list(String dir) async {
    if (dir.endsWith(_dir)) {
      throw const MalformedListingException('the listing has no names');
    }
    return _inner.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) => _inner.read(path);

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) =>
      _inner.writeOnce(path, bytes);

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
}

bool _refusedWithoutDevice(SyncReport report, FolderRefusalKind kind) =>
    report.refusals.any((r) => r.kind == kind && r.deviceId == null);

void main() {
  group('the recovery files a read takes', () {
    test('a recovery listing over the sync file cap is refused, not read as '
        'no recovery open', () async {
      final folder = MemoryFolderStore();
      final archive = MemoryFeedArchive();
      final g = await folderGroup(2, folder: folder, ownerArchive: archive);
      await g.syncAll();
      for (var i = 0; i < 3; i++) {
        folder.files['recover/junk$i.start'] = Uint8List.fromList([1, 2, 3]);
      }
      final owner = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        folder: folder,
        archive: archive,
        limits: const FolderLimits(filesPerSync: 2),
      );
      await owner.open();

      final report = await owner.sync(g.ownerAdapter);

      expect(
        _refusedWithoutDevice(report, FolderRefusalKind.overLimit),
        isTrue,
      );
    });

    test('a recovery listing the store cannot read is refused, not read as '
        'no recovery open', () async {
      final folder = MemoryFolderStore();
      final archive = MemoryFeedArchive();
      final g = await folderGroup(2, folder: folder, ownerArchive: archive);
      await g.syncAll();
      final owner = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        deviceFolder: FolderMode(
          store: _UnlistableFolder(MemoryFolderStore(), 'recover'),
          archive: archive,
        ),
      );
      await owner.open();

      final report = await owner.sync(g.ownerAdapter);

      expect(
        _refusedWithoutDevice(report, FolderRefusalKind.malformed),
        isTrue,
      );
    });
  });
}
