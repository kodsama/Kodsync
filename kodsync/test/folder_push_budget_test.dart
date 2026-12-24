import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show kFolderCompactEvery;
import 'package:kodsync/src/feed.dart' show kFeedMaxEntries;
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

/// A folder that refuses the one segment path [refused], as a provider that
/// drops a write does.
class _RefusingFolder extends MemoryFolderStore {
  String? refused;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (path == refused) {
      throw const KodsyncException('the folder refused the snapshot');
    }
    return super.writeOnce(path, bytes);
  }
}

/// Text of [length] bytes that deflate cannot shrink, so the records fill
/// segments the way real data does.
String _incompressible(Random rnd, int length) =>
    String.fromCharCodes(List.generate(length, (_) => rnd.nextInt(256)));

void main() {
  group('a push larger than one segment', () {
    test('is split across segments and every row arrives', () async {
      final g = await folderGroup(2);
      final rnd = Random(7);
      final bodies = [
        for (var i = 0; i < 50; i++) _incompressible(rnd, 180000),
      ];
      for (var i = 0; i < bodies.length; i++) {
        g.ownerAdapter.put('notes', 'r$i', bodies[i], modifiedMs: i + 1);
      }

      final report = await g.owner.sync(g.ownerAdapter);

      expect(report.pushed, 50);
      expect(report.oversized, isEmpty);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].live, hasLength(50));
      expect(g.adapters[1].text('notes', 'r0'), bodies[0]);
      expect(g.adapters[1].text('notes', 'r49'), bodies[49]);
    });
  });

  group('a re-seal larger than one segment', () {
    test(
      'is split by entry count, and the owner re-seals every record',
      () async {
        final g = await folderGroup(2);
        final member = g.devices[1];
        final memberId = member.device.id;
        final ownerId = g.owner.device.id;
        const count = kFeedMaxEntries + 76;
        for (var i = 0; i < count; i++) {
          g.adapters[1].put('notes', 'm$i', 'x$i', modifiedMs: i + 1);
        }
        await member.sync(g.adapters[1]);
        await g.owner.sync(g.ownerAdapter);
        await g.owner.removeDevice(memberId);

        await expectLater(g.owner.sync(g.ownerAdapter), completes);

        expect(g.ownerAdapter.live, hasLength(count));
        var resealed = 0;
        for (var seq = 0; seq <= highestSeqOf(g.folder, ownerId); seq++) {
          resealed += recordEpochsIn(
            g.folder,
            ownerId,
            seq,
          ).where((e) => e == 2).length;
        }
        // The removed device's member record is re-sealed too.
        expect(resealed, greaterThanOrEqualTo(count));
      },
    );
  });

  group('compaction', () {
    test('a snapshot the folder refuses fails the sync', () async {
      final folder = _RefusingFolder();
      final g = await folderGroup(2, folder: folder);
      final ownerId = g.owner.device.id;
      // The member verifies the owner's feed, and the owner reads that back,
      // so compaction is not held for the member.
      g.ownerAdapter.put('notes', 'n0', 'v0', modifiedMs: 1);
      await g.syncAll();
      await g.owner.sync(g.ownerAdapter);
      var n = 1;
      while (highestSeqOf(folder, ownerId) < kFolderCompactEvery - 1) {
        g.ownerAdapter.put('notes', 'n$n', 'v$n', modifiedMs: n + 1);
        await g.owner.sync(g.ownerAdapter);
        n++;
      }

      // The push takes the next seq; the snapshot that compaction writes after
      // it is the one the folder refuses.
      folder.refused =
          'feeds/$ownerId/${highestSeqOf(folder, ownerId) + 2}.seg';
      g.ownerAdapter.put('notes', 'last', 'v', modifiedMs: n + 1);
      await expectLater(
        g.owner.sync(g.ownerAdapter),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            'the folder refused the snapshot',
          ),
        ),
      );
    });
  });
}
