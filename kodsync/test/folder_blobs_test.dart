import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/blobs.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

Uint8List _bytes(int length) =>
    Uint8List.fromList(List.generate(length, (i) => (i * 31 + 7) & 0xff));

/// A folder whose first write of chunk [index] drops the connection.
class _DropsOnce extends MemoryFolderStore {
  _DropsOnce([this.index = 0]);

  final int index;
  bool dropped = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (!dropped && path.endsWith('/$index.chunk')) {
      dropped = true;
      throw http.ClientException('connection dropped');
    }
    return super.writeOnce(path, bytes);
  }
}

/// A folder that drops the first write of chunk 1 and lists a chunk the blob
/// does not have.
class _ListsStrayChunk extends _DropsOnce {
  _ListsStrayChunk() : super(1);

  @override
  Future<List<String>> list(String dir) async => [
    ...await super.list(dir),
    if (dir.startsWith('blobs/')) '99.chunk',
  ];
}

/// A folder that drops the first write of chunk 0 and then lists a chunk 0 the
/// folder does not hold, as a provider can after a dropped upload.
class _ListsUnwrittenChunk extends _DropsOnce {
  _ListsUnwrittenChunk() : super(0);

  @override
  Future<List<String>> list(String dir) async => [
    ...await super.list(dir),
    if (dir.startsWith('blobs/')) '0.chunk',
  ];
}

/// A folder that drops the first write of chunk 1 and, in that gap, puts
/// bytes of a chunk's size under chunk 0, as another writer of the folder can.
class _SwapsChunk extends _DropsOnce {
  _SwapsChunk() : super(1);

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (!dropped && path.endsWith('/1.chunk')) {
      final first = path.replaceFirst('/1.chunk', '/0.chunk');
      await delete(first);
      await super.writeOnce(first, Uint8List(kBlobSealedBytes));
    }
    return super.writeOnce(path, bytes);
  }
}

void main() {
  group('blobs in a folder pool', () {
    test(
      'chunks sit in the folder and another device reads them back',
      () async {
        final g = await folderGroup(2);
        final data = _bytes(kBlobChunkBytes + 123);
        final ref = await g.owner.putBlob(data);

        final chunk0 = g.folder.files['blobs/${ref.id}/0.chunk']!;
        expect(chunk0, hasLength(kBlobSealedBytes));
        expect(g.folder.files, contains('blobs/${ref.id}/1.chunk'));
        expect(await g.devices[1].getBlob(ref), data);
      },
    );

    test('a chunk changed in the folder fails the read', () async {
      final g = await folderGroup(2);
      final ref = await g.owner.putBlob(_bytes(1000));
      final chunk = g.folder.files['blobs/${ref.id}/0.chunk']!;
      g.folder.files['blobs/${ref.id}/0.chunk'] = Uint8List.fromList(
        chunk..[chunk.length - 1] ^= 1,
      );
      await expectLater(
        g.devices[1].getBlob(ref),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a missing chunk fails the read', () async {
      final g = await folderGroup(2);
      final ref = await g.owner.putBlob(_bytes(kBlobChunkBytes + 1));
      g.folder.files.remove('blobs/${ref.id}/1.chunk');
      await expectLater(
        g.devices[1].getBlob(ref),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'a chunk name already held with other bytes refuses the put',
      () async {
        final g = await folderGroup(2);
        final data = _bytes(1000);
        await expectLater(
          g.owner.putBlob(
            data,
            onStart: (id) {
              g.folder.files['blobs/$id/0.chunk'] = Uint8List.fromList([
                1,
                2,
                3,
              ]);
            },
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('deleteBlob removes the chunk files', () async {
      final g = await folderGroup(2);
      final ref = await g.owner.putBlob(_bytes(kBlobChunkBytes + 1));
      await g.devices[1].deleteBlob(ref);
      expect(
        g.folder.files.keys.where((k) => k.startsWith('blobs/${ref.id}/')),
        isEmpty,
      );
      await expectLater(
        g.owner.getBlob(ref),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('an upload that drops on its first chunk is tried again', () async {
      final store = _DropsOnce();
      final g = await folderGroup(2, folder: store);
      final data = _bytes(kBlobChunkBytes + 123);
      final ref = await g.owner.putBlob(data);
      expect(store.dropped, isTrue);
      expect(await g.devices[1].getBlob(ref), data);
    });

    test('a chunk swapped for junk during a retry fails the upload, not the '
        'later read', () async {
      final store = _SwapsChunk();
      final g = await folderGroup(2, folder: store);
      final data = _bytes(kBlobChunkBytes + 123);
      await expectLater(
        g.owner.putBlob(data),
        throwsA(isA<IntegrityException>()),
      );
      expect(store.dropped, isTrue);
    });

    test('a chunk the folder lists but does not hold is uploaded again on '
        'resume', () async {
      final store = _ListsUnwrittenChunk();
      final g = await folderGroup(2, folder: store);
      final data = _bytes(kBlobChunkBytes + 123);
      final ref = await g.owner.putBlob(data);
      expect(store.dropped, isTrue);
      expect(await g.devices[1].getBlob(ref), data);
    });

    test('a folder that lists a chunk outside the blob fails the resumed '
        'upload', () async {
      final store = _ListsStrayChunk();
      final g = await folderGroup(1, folder: store);
      await expectLater(
        g.owner.putBlob(_bytes(2 * kBlobChunkBytes + 5)),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('outside the blob'),
          ),
        ),
      );
    });

    test(
      'an upload that drops after its first chunk resumes from the folder',
      () async {
        final store = _DropsOnce(1);
        final g = await folderGroup(2, folder: store);
        final data = _bytes(2 * kBlobChunkBytes + 5);
        final ref = await g.owner.putBlob(data);
        expect(store.dropped, isTrue);
        expect(await g.devices[1].getBlob(ref), data);
      },
    );
  });
}
