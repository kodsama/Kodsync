import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show kFullCheckEvery;
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

/// The owner restarted over the same archive and secrets, with [limits]. Its
/// clock is [clock] when given.
Kodsync _owner(
  FolderGroup g,
  String archivePath,
  FolderLimits limits, {
  DateTime Function()? clock,
}) => folderDevice(
  'owner',
  1,
  secrets: g.secrets[0],
  archive: DirectoryFeedArchive(archivePath),
  limits: limits,
  clock: clock,
);

/// A clock a full check interval ahead of now. A restarted owner whose sync
/// runs under it reads every folder copy, as a full check does.
DateTime _afterFullCheck() => DateTime.now().add(kFullCheckEvery);

/// A folder where the owner has archived the member's first segment, and the
/// member then wrote more. The owner's archive is on disk so it survives the
/// restart that applies the caps under test; the caps are applied only after
/// that restart.
Future<({FolderGroup group, String archivePath, String member})> _archivedPool(
  Directory root,
) async {
  final archivePath = '${root.path}/owner-archive';
  final g = await folderGroup(
    2,
    ownerArchive: DirectoryFeedArchive(archivePath),
  );
  final member = g.devices[1].device.id;
  g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
  await g.syncAll();
  // The owner reads the member's first segment only after it was written.
  await g.devices[0].sync(g.adapters[0]);
  for (var i = 2; i <= 4; i++) {
    g.adapters[1].put('notes', 'm$i', 'v$i', modifiedMs: i);
    await g.devices[1].sync(g.adapters[1]);
  }
  return (group: g, archivePath: archivePath, member: member);
}

Map<String, Uint8List> _feedFiles(MemoryFolderStore folder, [String? device]) {
  final prefix = device == null ? 'feeds/' : 'feeds/$device/';
  return {
    for (final e in folder.files.entries)
      if (e.key.startsWith(prefix)) e.key: e.value,
  };
}

bool _overLimitOf(SyncReport report, String device) => report.refusals.any(
  (FolderRefusal r) =>
      r.kind == FolderRefusalKind.overLimit && r.deviceId == device,
);

void main() {
  late Directory root;

  setUp(() {
    root = Directory.systemTemp.createTempSync('kodsync-limits-');
  });

  tearDown(() => root.deleteSync(recursive: true));

  test('a feed over the per-feed cap is refused and read as archived, and '
      'the owner\'s sync goes on', () async {
    final p = await _archivedPool(root);
    final memberFiles = _feedFiles(p.group.folder, p.member).length;
    expect(memberFiles, greaterThan(1));

    final owner = _owner(
      p.group,
      p.archivePath,
      FolderLimits(filesPerFeed: memberFiles - 1),
    );
    await owner.open();
    p.group.adapters[0].put('notes', 'o1', 'owner', modifiedMs: 10);
    final report = await owner.sync(p.group.ownerAdapter);

    expect(_overLimitOf(report, p.member), isTrue);
    expect(report.pushed, greaterThan(0));
    expect(p.group.ownerAdapter.text('notes', 'm1'), 'v1');
  });

  test(
    'a read past the per-sync file cap refuses the feed that crosses it',
    () async {
      final p = await _archivedPool(root);
      final totalFiles = _feedFiles(p.group.folder).length;

      final owner = _owner(
        p.group,
        p.archivePath,
        FolderLimits(filesPerSync: totalFiles - 1),
        clock: _afterFullCheck,
      );
      await owner.open();
      final report = await owner.sync(p.group.ownerAdapter);

      expect(
        report.refusals.where(
          (FolderRefusal r) => r.kind == FolderRefusalKind.overLimit,
        ),
        isNotEmpty,
      );
    },
  );

  test(
    'once the file budget is spent, a later feed is refused unread',
    () async {
      final archivePath = '${root.path}/owner-archive';
      final g = await folderGroup(
        3,
        ownerArchive: DirectoryFeedArchive(archivePath),
      );
      for (var i = 1; i <= 3; i++) {
        g.adapters[1].put('notes', 'a$i', 'a$i', modifiedMs: i);
        await g.devices[1].sync(g.adapters[1]);
        g.adapters[2].put('notes', 'b$i', 'b$i', modifiedMs: i);
        await g.devices[2].sync(g.adapters[2]);
      }
      final perMember = _feedFiles(g.folder, g.devices[1].device.id).length;

      // Each member's feed holds the same count, so the budget is spent exactly
      // by the first feed read and the next one is refused unread.
      final owner = _owner(
        g,
        archivePath,
        FolderLimits(filesPerSync: perMember),
      );
      await owner.open();
      final report = await owner.sync(g.ownerAdapter);

      expect(
        report.refusals.where((r) => r.kind == FolderRefusalKind.overLimit),
        isNotEmpty,
      );
    },
  );

  test('a read past the byte cap refuses the feed that crosses it', () async {
    final p = await _archivedPool(root);
    final totalBytes = _feedFiles(p.group.folder).values
        .fold<int>(0, (int sum, Uint8List b) => sum + b.length);

    final owner = _owner(
      p.group,
      p.archivePath,
      FolderLimits(bytesPerSync: totalBytes - 1),
      clock: _afterFullCheck,
    );
    await owner.open();
    final report = await owner.sync(p.group.ownerAdapter);

    expect(
      report.refusals.where(
        (FolderRefusal r) => r.kind == FolderRefusalKind.overLimit,
      ),
      isNotEmpty,
    );
  });

  test('a feed that vanished from the folder is a rollback that refuses only '
      'that feed', () async {
    final p = await _archivedPool(root);
    p.group.folder.files.removeWhere(
      (path, _) => path.startsWith('feeds/${p.member}/'),
    );

    final owner = _owner(p.group, p.archivePath, const FolderLimits());
    await owner.open();
    await expectLater(owner.sync(p.group.ownerAdapter), completes);
    expect(p.group.ownerAdapter.text('notes', 'm1'), 'v1');
  });
}
