import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_archive.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/config.dart';
import 'package:kodsync/src/feed_state.dart' show nextPosition;
import 'package:kodsync/src/feed_writer.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';

const _app = 'notes';
const _pool = 'K7M2XD4RTPV9QW3H';
const _dev = 'DEVICEAAAAAAAAAAAAAAAA';

/// A folder that can crash before a write, or tear one (leave half the bytes,
/// then crash), the way a process dies in the middle of a write.
class _Folder implements FolderStore {
  final Map<String, Uint8List> files = {};
  bool crashNext = false;
  bool tearNext = false;
  bool crashOnRead = false;
  bool dropWrites = false;
  bool refuseWrites = false;
  bool ignoreDelete = false;
  int reads = 0;
  int writes = 0;

  @override
  Future<List<String>> list(String dir) async {
    final prefix = '$dir/';
    return {
      for (final p in files.keys)
        if (p.startsWith(prefix)) p.substring(prefix.length).split('/').first,
    }.toList()..sort();
  }

  @override
  Future<Uint8List?> read(String path) async {
    reads++;
    if (crashOnRead) throw StateError('crash before the read-back');
    return files[path];
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    writes++;
    if (crashNext) {
      crashNext = false;
      throw StateError('crash before the write');
    }
    if (refuseWrites) return false;
    if (dropWrites) return true;
    if (files.containsKey(path)) return false;
    if (tearNext) {
      tearNext = false;
      files[path] = Uint8List.sublistView(bytes, 0, bytes.length ~/ 2);
      throw StateError('crash during the write');
    }
    files[path] = bytes;
    return true;
  }

  @override
  Future<void> delete(String path) async {
    if (!ignoreDelete) files.remove(path);
  }

  @override
  Future<int?> modifiedMs(String path) async => null;
}

Future<FeedWriter> _writer(
  FeedArchive archive,
  _Folder folder, {
  PublishMarker? marker,
}) async => FeedWriter(
  app: _app,
  poolId: _pool,
  deviceId: _dev,
  archive: archive,
  folder: folder,
  signer: SignKey.fromSeed(Uint8List.fromList(List.filled(32, 5))),
  random: Random(7),
  marker: marker ?? PublishMarker(MemorySecretStore(), 'publish'),
);

List<FeedEntry> _entries(int n) => [
  FeedEntry(FeedKind.cut, RemovalCut(deviceId: 'X$n', seq: n).encode()),
];

void main() {
  group('feed writer', () {
    test('archives first, then writes the same bytes to the folder', () async {
      final archive = MemoryFeedArchive();
      final folder = _Folder();
      final writer = await _writer(archive, folder);
      final raw = await writer.append(_entries(0));
      expect(await archive.segment(_dev, 0), raw);
      expect(folder.files[segmentPath(_dev, 0)], raw);
    });

    test(
      'a crash after the archive write leaves the segment in the archive, '
      'so the next append does not reuse its seq and repair writes it',
      () async {
        final archive = MemoryFeedArchive();
        final folder = _Folder();
        final writer = await _writer(archive, folder);
        folder.crashNext = true;
        await expectLater(writer.append(_entries(0)), throwsStateError);
        expect(await archive.highestSeq(_dev), 0);
        expect(folder.files.containsKey(segmentPath(_dev, 0)), isFalse);

        final restarted = await _writer(archive, folder);
        await restarted.repair();
        expect(
          folder.files[segmentPath(_dev, 0)],
          await archive.segment(_dev, 0),
        );
        final next = await restarted.append(_entries(1));
        expect(await archive.highestSeq(_dev), 1);
        expect(folder.files[segmentPath(_dev, 1)], next);
      },
    );

    test('repair replaces a torn segment with the archived bytes', () async {
      final archive = MemoryFeedArchive();
      final folder = _Folder();
      final marker = PublishMarker(MemorySecretStore(), 'publish');
      final writer = await _writer(archive, folder, marker: marker);
      folder.tearNext = true;
      await expectLater(writer.append(_entries(0)), throwsStateError);
      final torn = folder.files[segmentPath(_dev, 0)]!;
      expect(torn.length, lessThan((await archive.segment(_dev, 0))!.length));

      final restarted = await _writer(archive, folder, marker: marker);
      await restarted.repair();
      expect(
        folder.files[segmentPath(_dev, 0)],
        await archive.segment(_dev, 0),
      );
    });

    test('repair restores a confirmed segment the folder changed to bytes this '
        'device never signed', () async {
      final archive = MemoryFeedArchive();
      final folder = _Folder();
      final writer = await _writer(archive, folder);
      await writer.append(_entries(0));
      final mine = folder.files[segmentPath(_dev, 0)]!;
      folder.files[segmentPath(_dev, 0)] = Uint8List.fromList(mine)
        ..[mine.length - 1] ^= 1;

      await writer.repair(full: true);
      expect(folder.files[segmentPath(_dev, 0)], mine);
    });

    test('a folder that already holds the same bytes is left alone', () async {
      final archive = MemoryFeedArchive();
      final folder = _Folder();
      final writer = await _writer(archive, folder);
      await writer.append(_entries(0));
      await writer.repair();
      await writer.repair();
      expect(folder.files.length, 1);
    });

    test('a clean feed costs no reads and no writes to repair', () async {
      final folder = _Folder();
      final writer = await _writer(MemoryFeedArchive(), folder);
      await writer.append(_entries(0));
      await writer.append(_entries(1));
      folder.reads = 0;
      folder.writes = 0;
      await writer.repairIfDue();
      expect(folder.reads, 0);
      expect(folder.writes, 0);
    });

    test(
      'repair writes only the segment the listing lacks, from one listing',
      () async {
        final archive = MemoryFeedArchive();
        final folder = _Folder();
        final writer = await _writer(archive, folder);
        for (var i = 0; i < 3; i++) {
          await writer.append(_entries(i));
        }
        final lost = (await archive.segment(_dev, 1))!;
        folder.files.remove(segmentPath(_dev, 1));
        folder.reads = 0;
        folder.writes = 0;

        await writer.repair();
        expect(folder.files[segmentPath(_dev, 1)], lost);
        expect(folder.writes, 1);
        expect(
          folder.reads,
          1,
          reason: 'the read-back of the one segment written',
        );
      },
    );

    test('repair of a listing that has every segment writes nothing', () async {
      final folder = _Folder();
      final writer = await _writer(MemoryFeedArchive(), folder);
      for (var i = 0; i < 3; i++) {
        await writer.append(_entries(i));
      }
      folder.reads = 0;
      folder.writes = 0;
      await writer.repair();
      expect(folder.reads, 0);
      expect(folder.writes, 0);
    });

    test(
      'a full repair heals a torn segment that a listing cannot show',
      () async {
        final archive = MemoryFeedArchive();
        final folder = _Folder();
        final writer = await _writer(archive, folder);
        await writer.append(_entries(0));
        await writer.append(_entries(1));
        final good = (await archive.segment(_dev, 0))!;
        folder.files[segmentPath(_dev, 0)] = Uint8List.sublistView(
          good,
          0,
          good.length ~/ 2,
        );

        await writer.repair();
        expect(folder.files[segmentPath(_dev, 0)]!.length, good.length ~/ 2);
        await writer.repair(full: true);
        expect(folder.files[segmentPath(_dev, 0)], good);
      },
    );

    test('a folder missing its newest archived segment is repaired', () async {
      final folder = _Folder();
      final writer = await _writer(MemoryFeedArchive(), folder);
      await writer.append(_entries(0));
      final raw = await writer.append(_entries(1));
      folder.files.remove(segmentPath(_dev, 1));
      await writer.repairIfDue();
      expect(folder.files[segmentPath(_dev, 1)], raw);
    });

    test('a crash between publish and read-back is repaired by the next '
        'sync', () async {
      final folder = _Folder();
      final archive = MemoryFeedArchive();
      final marker = PublishMarker(MemorySecretStore(), 'publish');
      final writer = await _writer(archive, folder, marker: marker);
      folder.crashOnRead = true;
      await expectLater(writer.append(_entries(0)), throwsA(isA<StateError>()));
      expect(await marker.isSet(), isTrue);
      expect(folder.files.containsKey(segmentPath(_dev, 0)), isTrue);

      folder.crashOnRead = false;
      folder.reads = 0;
      final restarted = await _writer(archive, folder, marker: marker);
      await restarted.repairIfDue();
      expect(folder.reads, greaterThan(0));
      expect(await marker.isSet(), isFalse);
    });

    test(
      'repair refuses to go on when the archive lacks an own segment',
      () async {
        final archive = MemoryFeedArchive();
        final signer = SignKey.fromSeed(Uint8List.fromList(List.filled(32, 5)));
        await archive.store(
          _dev,
          1,
          await buildSegment(
            app: _app,
            poolId: _pool,
            deviceId: _dev,
            seq: 1,
            prev: Uint8List(64),
            entries: _entries(1),
            signer: signer,
            random: Random(3),
          ),
        );
        final writer = await _writer(archive, _Folder());
        await expectLater(writer.repair(), throwsA(isA<IntegrityException>()));
      },
    );

    test(
      'a folder that loses a segment right after writing it is an error',
      () async {
        final folder = _Folder()..dropWrites = true;
        final writer = await _writer(MemoryFeedArchive(), folder);
        await expectLater(
          writer.append(_entries(0)),
          throwsA(isA<KodsyncException>()),
        );
      },
    );

    test(
      'a folder that refuses a segment and holds none is an error',
      () async {
        final archive = MemoryFeedArchive();
        final folder = _Folder();
        final writer = await _writer(archive, folder);
        await writer.append(_entries(0));
        folder.files.clear();
        folder.refuseWrites = true;
        await expectLater(writer.repair(), throwsA(isA<KodsyncException>()));
      },
    );

    test(
      'a folder that keeps a torn segment after delete is an error',
      () async {
        final archive = MemoryFeedArchive();
        final folder = _Folder();
        final marker = PublishMarker(MemorySecretStore(), 'publish');
        final writer = await _writer(archive, folder, marker: marker);
        folder.tearNext = true;
        await expectLater(writer.append(_entries(0)), throwsStateError);
        folder.ignoreDelete = true;
        final restarted = await _writer(archive, folder, marker: marker);
        await expectLater(restarted.repair(), throwsA(isA<KodsyncException>()));
      },
    );

    test('foreign bytes at the next segment path are replaced, so the feed goes on', () async {
      final archive = MemoryFeedArchive();
      final folder = _Folder();
      final writer = await _writer(archive, folder);
      await writer.append(_entries(0));
      folder.files[segmentPath(_dev, 1)] = Uint8List.fromList([1, 2, 3]);

      final raw = await writer.append(_entries(1));
      expect(folder.files[segmentPath(_dev, 1)], raw);
      await writer.append(_entries(2));
      expect(folder.files.containsKey(segmentPath(_dev, 2)), isTrue);
    });

    test('another segment this device signed at its next seq blocks later '
        'appends, not skip it', () async {
      final archive = MemoryFeedArchive();
      final folder = _Folder();
      final writer = await _writer(archive, folder);
      await writer.append(_entries(0));
      final next = await nextPosition(archive, _dev);
      folder.files[segmentPath(_dev, 1)] = await buildSegment(
        app: _app,
        poolId: _pool,
        deviceId: _dev,
        seq: next.seq,
        prev: next.prev,
        entries: _entries(9),
        signer: SignKey.fromSeed(Uint8List.fromList(List.filled(32, 5))),
        random: Random(9),
      );

      await expectLater(
        writer.append(_entries(1)),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        writer.append(_entries(2)),
        throwsA(isA<IntegrityException>()),
      );
      expect(folder.files.containsKey(segmentPath(_dev, 2)), isFalse);
    });
  });
}
