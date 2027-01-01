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

/// A view of [_inner] whose listing of [_dir], or reads under it, are
/// refused, as a provider that cannot list or read it does. Everything else
/// reads through unchanged.
class _UnlistableFolder implements FolderStore {
  _UnlistableFolder(this._inner, this._dir, {this.reads = false});

  final FolderStore _inner;
  final String _dir;

  /// Refuse the reads under [_dir] instead of its listing.
  final bool reads;

  @override
  Future<List<String>> list(String dir) async {
    if (!reads && dir == _dir) {
      throw const MalformedListingException('the listing has no names');
    }
    return _inner.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) async {
    if (reads && path.startsWith('$_dir/')) {
      throw const KodsyncException('the file cannot be read');
    }
    return _inner.read(path);
  }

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
        folder.files['recover/${'a' * 85}$i.start'] = Uint8List.fromList([
          1,
          2,
          3,
        ]);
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

    test('names that are not entry names do not count toward the cap, and a '
        'file that does not hash to its name is skipped', () async {
      final folder = MemoryFolderStore();
      final archive = MemoryFeedArchive();
      final g = await folderGroup(2, folder: folder, ownerArchive: archive);
      await g.syncAll();
      for (var i = 0; i < 3; i++) {
        folder.files['recover/junk$i.start'] = Uint8List.fromList([1, 2, 3]);
      }
      folder.files['recover/${'c' * 86}.start'] = Uint8List.fromList([4]);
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

      // Only the feeds are over so small a cap; the recovery files are not.
      expect(report.refusals.where((r) => r.deviceId == null), isEmpty);
    });

    test('recovery files over the sync byte cap are refused, not read as no '
        'recovery open', () async {
      final folder = MemoryFolderStore();
      final archive = MemoryFeedArchive();
      final g = await folderGroup(2, folder: folder, ownerArchive: archive);
      await g.syncAll();
      const cap = 1024 * 1024;
      folder.files['recover/${'b' * 86}.start'] = Uint8List(cap + 1);
      final owner = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        folder: folder,
        archive: archive,
        limits: const FolderLimits(bytesPerSync: cap),
      );
      await owner.open();

      final report = await owner.sync(g.ownerAdapter);

      expect(
        _refusedWithoutDevice(report, FolderRefusalKind.overLimit),
        isTrue,
      );
    });

    test('a recovery listing the store cannot read takes the route down, not '
        'read as no recovery open', () async {
      final folder = MemoryFolderStore();
      final archive = MemoryFeedArchive();
      final g = await folderGroup(2, folder: folder, ownerArchive: archive);
      await g.syncAll();
      final owner = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        archive: archive,
        openFolder: (_) => FolderMode(
          store: _UnlistableFolder(folder, 'recover'),
          archive: archive,
        ),
      );
      await owner.open();

      final report = await owner.sync(g.ownerAdapter);

      // The pool's folder refuses a top-level listing as a route failure, so
      // the sync reports the route down instead of a recovery that is not open.
      expect(report.routes.single.error, isA<MalformedListingException>());
    });

    test(
      'a recovery file the store cannot read is refused, not skipped',
      () async {
        final folder = MemoryFolderStore();
        final archive = MemoryFeedArchive();
        final g = await folderGroup(2, folder: folder, ownerArchive: archive);
        await g.syncAll();
        folder.files['recover/${'x' * 86}.start'] = Uint8List.fromList([
          1,
          2,
          3,
        ]);
        final owner = folderDevice(
          'owner',
          1,
          secrets: g.secrets[0],
          archive: archive,
          openFolder: (_) => FolderMode(
            store: _UnlistableFolder(folder, 'recover', reads: true),
            archive: archive,
          ),
        );
        await owner.open();

        final report = await owner.sync(g.ownerAdapter);

        expect(
          _refusedWithoutDevice(report, FolderRefusalKind.malformed),
          isTrue,
        );
      },
    );
  });
}
