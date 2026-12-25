import 'dart:async';
import 'dart:typed_data';

import 'package:kodsync/src/client.dart' show kFullCheckEvery;
import 'package:kodsync/src/feed_writer.dart' show segmentPath;
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// A folder that records the segment reads and writes a sync makes, and holds
/// every listing of the feeds until [gate] completes.
class _CountingFolder extends MemoryFolderStore {
  final List<String> segmentReads = [];
  final List<String> segmentWrites = [];
  Completer<void>? gate;
  Completer<void>? entered;

  void resetCounts() {
    segmentReads.clear();
    segmentWrites.clear();
  }

  @override
  Future<Uint8List?> read(String path) async {
    if (path.endsWith('.seg')) segmentReads.add(path);
    return super.read(path);
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (path.endsWith('.seg')) segmentWrites.add(path);
    return super.writeOnce(path, bytes);
  }

  @override
  Future<List<String>> list(String dir) async {
    final held = gate;
    if (held != null && dir == 'feeds') {
      entered?.complete();
      await held.future;
    }
    return super.list(dir);
  }
}

void main() {
  group('reads between full checks', () {
    test(
      'a sync with nothing new in the folder reads and writes no segment',
      () async {
        final clock = TestClock();
        final folder = _CountingFolder();
        final g = await folderGroup(2, folder: folder, clock: clock.call);
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();
        await g.owner.sync(g.ownerAdapter);

        folder.resetCounts();
        await g.owner.sync(g.ownerAdapter);
        expect(folder.segmentReads, isEmpty);
        expect(folder.segmentWrites, isEmpty);
      },
    );

    test(
      'a sync after a member writes reads exactly the segments it wrote',
      () async {
        final clock = TestClock();
        final folder = _CountingFolder();
        final g = await folderGroup(2, folder: folder, clock: clock.call);
        await g.syncAll();
        await g.owner.sync(g.ownerAdapter);

        g.adapters[1].put('notes', 'n1', 'from member', modifiedMs: 2);
        folder.resetCounts();
        await g.devices[1].sync(g.adapters[1]);
        final written = List.of(folder.segmentWrites);
        expect(written, isNotEmpty);

        folder.resetCounts();
        await g.owner.sync(g.ownerAdapter);
        // The owner also publishes its seen segment in this sync and reads that
        // one back to confirm the write, so each of its writes is read once.
        expect(
          folder.segmentReads,
          unorderedEquals([...written, ...folder.segmentWrites]),
        );
        expect(g.ownerAdapter.text('notes', 'n1'), 'from member');
      },
    );
  });

  group('full checks', () {
    test(
      'a full check reports a segment that changed, a sync between does not',
      () async {
        final clock = TestClock();
        final folder = _CountingFolder();
        final g = await folderGroup(2, folder: folder, clock: clock.call);
        g.adapters[1].put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();
        await g.owner.sync(g.ownerAdapter);
        final member = g.devices[1].device.id;
        final path = segmentPath(member, 0);
        final changed = Uint8List.fromList(folder.files[path]!);
        changed[changed.length - 1] ^= 0x01;
        folder.files[path] = changed;

        folder.resetCounts();
        final between = await g.owner.sync(g.ownerAdapter);
        expect(between.changedSegments, isEmpty);
        expect(folder.segmentReads, isNot(contains(path)));

        clock.ms += kFullCheckEvery.inMilliseconds;
        final full = await g.owner.sync(g.ownerAdapter);
        expect(full.changedSegments, {
          member: [0],
        });
        expect(folder.segmentReads, contains(path));
      },
    );

    test(
      'a clock that ran backwards makes the next sync a full check',
      () async {
        final clock = TestClock();
        final folder = _CountingFolder();
        final g = await folderGroup(2, folder: folder, clock: clock.call);
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();
        await g.owner.sync(g.ownerAdapter);

        clock.ms -= kFullCheckEvery.inMilliseconds;
        folder.resetCounts();
        await g.owner.sync(g.ownerAdapter);
        expect(folder.segmentReads, isNotEmpty);
      },
    );

    test('the time of the last full check is kept with the pool', () async {
      final clock = TestClock();
      final folder = _CountingFolder();
      final archive = MemoryFeedArchive();
      final g = await folderGroup(
        2,
        folder: folder,
        clock: clock.call,
        ownerArchive: archive,
      );
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      await g.owner.sync(g.ownerAdapter);

      final restarted = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        archive: archive,
        clock: clock.call,
      );
      await restarted.open();
      folder.resetCounts();
      await restarted.sync(g.ownerAdapter);
      expect(
        folder.segmentReads,
        isEmpty,
        reason: 'checked within the interval',
      );

      clock.ms += kFullCheckEvery.inMilliseconds;
      await restarted.sync(g.ownerAdapter);
      expect(folder.segmentReads, isNotEmpty, reason: 'due after the interval');
    });

    test(
      'a pool stored before full checks existed checks on its first sync',
      () async {
        final clock = TestClock();
        final folder = _CountingFolder();
        final archive = MemoryFeedArchive();
        final g = await folderGroup(
          2,
          folder: folder,
          clock: clock.call,
          ownerArchive: archive,
        );
        g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await g.syncAll();

        final pool = await storedPoolJson(g.secrets[0]);
        pool.remove('lastFullCheckMs');
        await writeStoredPoolJson(g.secrets[0], pool);

        final restarted = folderDevice(
          'owner',
          1,
          secrets: g.secrets[0],
          archive: archive,
          clock: clock.call,
        );
        await restarted.open();
        folder.resetCounts();
        await restarted.sync(g.ownerAdapter);
        expect(folder.segmentReads, isNotEmpty);
      },
    );
  });

  group('status while a sync holds the lane', () {
    test(
      'answers from the last settled read instead of waiting for the sync',
      () async {
        final folder = _CountingFolder();
        final g = await folderGroup(2, folder: folder);
        await g.syncAll();
        final before = await g.owner.status();

        folder.gate = Completer<void>();
        folder.entered = Completer<void>();
        final syncing = g.owner.sync(g.ownerAdapter);
        await folder.entered!.future;
        try {
          final during = await g.owner.status().timeout(
            const Duration(seconds: 5),
          );
          expect(during.recordCount, before.recordCount);
          expect(
            during.members.map((m) => m.id),
            before.members.map((m) => m.id),
          );
        } finally {
          folder.gate!.complete();
          folder.gate = null;
        }
        await syncing;
      },
    );
  });
}
