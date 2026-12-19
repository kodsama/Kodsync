import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/blobs.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// A file of [length] bytes, distinct enough that a shifted chunk shows.
Uint8List _file(int length) => Uint8List.fromList([
  for (var i = 0; i < length; i++) (i * 131 + i ~/ 256) & 0xff,
]);

void main() {
  group('blob integrity against an in-memory server', () {
    late FakeServer server;
    late TestDevice a;
    late String poolId;

    setUp(() async {
      server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      poolId = a.sync.pool!.poolId;
    });

    FakePool pool() => server.pools[poolId]!;

    /// Blob [id]'s chunks as the server stores them, by index.
    Map<int, Uint8List> chunks(String? id) => {
      for (final e in pool().files.entries)
        if (e.key.startsWith('blobs/$id/'))
          int.parse(e.key.split('/').last.split('.').first): e.value.bytes,
    };

    void put(String id, int index, Uint8List bytes) =>
        pool().files['blobs/$id/$index.chunk'] = (bytes: bytes, writtenMs: 0);

    test('a tampered chunk is refused', () async {
      final data = _file(kBlobChunkBytes);
      final ref = await a.sync.putBlob(data);
      chunks(ref.id)[0]![100] ^= 1;
      await expectLater(
        a.sync.getBlob(ref),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a chunk moved to another index is refused', () async {
      final data = _file(2 * kBlobChunkBytes);
      final ref = await a.sync.putBlob(data);
      final held = chunks(ref.id);
      put(ref.id, 0, held[1]!);
      put(ref.id, 1, held[0]!);
      await expectLater(
        a.sync.getBlob(ref),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a truncated blob is refused', () async {
      final data = _file(2 * kBlobChunkBytes);
      final ref = await a.sync.putBlob(data);
      pool().files.remove('blobs/${ref.id}/1.chunk');
      await expectLater(
        a.sync.getBlob(ref),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('chunk 1 is missing'),
          ),
        ),
      );
    });

    test('a chunk stored at the wrong size is refused', () async {
      final ref = await a.sync.putBlob(_file(10));
      put(ref.id, 0, Uint8List(kBlobSealedBytes - 1));
      await expectLater(
        a.sync.getBlob(ref),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a reference with another hash is refused after its bytes', () async {
      final data = _file(1000);
      final ref = await a.sync.putBlob(data);
      final forged = BlobRef(
        id: ref.id,
        key: ref.key,
        length: ref.length,
        chunks: ref.chunks,
        sha512: Uint8List(64),
      );
      await expectLater(
        a.sync.getBlob(forged),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('hash'),
          ),
        ),
      );
    });

    test('a reference that names more chunks than it needs is malformed', () {
      expect(
        () => BlobRef(
          id: b64u(List.filled(16, 1)),
          key: Uint8List(64),
          length: 10,
          chunks: 0,
          sha512: Uint8List(64),
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(
        () => BlobRef(
          id: b64u(List.filled(16, 1)),
          key: Uint8List(64),
          length: 3 * kBlobChunkBytes,
          chunks: 2,
          sha512: Uint8List(64),
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'high sensitivity stores padding chunks up to a power of two',
      () async {
        final data = _file(3 * kBlobChunkBytes);
        final ref = await a.sync.putBlob(data, sensitivity: Sensitivity.high);
        expect(ref.chunks, 4);
        expect(chunks(ref.id).keys, [0, 1, 2, 3]);
        for (final sealed in chunks(ref.id).values) {
          expect(sealed.length, kBlobSealedBytes);
        }
        expect(await a.sync.getBlob(ref), data);
      },
    );

    test(
      'a streamed high sensitivity blob stores the padding chunks',
      () async {
        final data = _file(3 * kBlobChunkBytes);
        final ref = await a.sync.putBlobStream(
          Stream.fromIterable([data]),
          length: data.length,
          sensitivity: Sensitivity.high,
        );
        expect(ref.chunks, 4);
        expect(chunks(ref.id).keys, [0, 1, 2, 3]);
        expect(await a.sync.getBlob(ref), data);
      },
    );

    test(
      'an interrupted upload resumes and sends only missing chunks',
      () async {
        final data = _file(3 * kBlobChunkBytes);
        var puts = 0;
        var failed = false;
        server.intercept = (r) {
          if (r.method == 'PUT' && r.url.path.contains('/chunks/')) {
            puts++;
            if (!failed && r.url.path.endsWith('/1.chunk')) {
              failed = true;
              return http.Response('', 503);
            }
          }
          return null;
        };
        final ref = await a.sync.putBlob(data);
        expect(failed, isTrue);
        // Chunks 0, 1 (refused once), 1 again and 2: one upload per chunk
        // plus the one that was refused. Chunk 0 was not sent again.
        expect(puts, 4);
        server.intercept = null;
        expect(await a.sync.getBlob(ref), data);
      },
    );

    // A retry must not skip a chunk the server only lists: here it claims
    // chunks 1 and 2, which it never stored after the refused upload.
    test(
      'a retry reads back the chunks the server lists before skipping them',
      () async {
        final data = _file(3 * kBlobChunkBytes);
        var failed = false;
        server.intercept = (r) {
          if (r.method == 'PUT' && r.url.path.endsWith('/1.chunk') && !failed) {
            failed = true;
            return http.Response('', 503);
          }
          if (failed &&
              r.method == 'GET' &&
              r.url.path.contains('/blobs/') &&
              !r.url.path.contains('/chunks/')) {
            return http.Response(
              jsonEncode({
                'chunks': [0, 1, 2],
              }),
              200,
            );
          }
          return null;
        };
        final ref = await a.sync.putBlob(data);
        server.intercept = null;
        expect(failed, isTrue);
        expect(await a.sync.getBlob(ref), data);
      },
    );

    test(
      'a retry refuses a chunk list that names chunks outside the blob',
      () async {
        final data = _file(3 * kBlobChunkBytes);
        var failed = false;
        server.intercept = (r) {
          if (r.method == 'PUT' && r.url.path.endsWith('/1.chunk') && !failed) {
            failed = true;
            return http.Response('', 503);
          }
          if (failed &&
              r.method == 'GET' &&
              r.url.path.contains('/blobs/') &&
              !r.url.path.contains('/chunks/')) {
            return http.Response(
              jsonEncode({
                'chunks': [0, 9],
              }),
              200,
            );
          }
          return null;
        };
        await expectLater(
          a.sync.putBlob(data),
          throwsA(isA<IntegrityException>()),
        );
        server.intercept = null;
      },
    );

    test('a failed upload deletes the chunks it stored', () async {
      final data = _file(3 * kBlobChunkBytes);
      String? started;
      server.intercept = (r) {
        if (r.method == 'PUT' && r.url.path.endsWith('/2.chunk')) {
          return http.Response('', 503);
        }
        return null;
      };
      await expectLater(
        a.sync.putBlob(data, onStart: (id) => started = id),
        throwsA(isA<KodsyncException>()),
      );
      server.intercept = null;
      expect(started, isNotNull);
      expect(chunks(started), isEmpty);
    });

    test('a streamed upload that fails deletes its chunks too', () async {
      String? started;
      server.intercept = (r) {
        if (r.method == 'PUT' && r.url.path.endsWith('/1.chunk')) {
          return http.Response('', 400);
        }
        return null;
      };
      final data = _file(2 * kBlobChunkBytes);
      await expectLater(
        a.sync.putBlobStream(
          Stream.value(data),
          length: data.length,
          onStart: (id) => started = id,
        ),
        throwsA(isA<KodsyncException>()),
      );
      server.intercept = null;
      expect(chunks(started), isEmpty);
    });

    test('chunks left by a crash are freed by id', () async {
      String? started;
      server.intercept = (r) {
        if (r.method == 'DELETE') return http.Response('', 503);
        if (r.method == 'PUT' && r.url.path.endsWith('/1.chunk')) {
          return http.Response('', 400);
        }
        return null;
      };
      final data = _file(2 * kBlobChunkBytes);
      await expectLater(
        a.sync.putBlob(data, onStart: (id) => started = id),
        throwsA(isA<KodsyncException>()),
      );
      server.intercept = null;
      expect(chunks(started), isNotEmpty);
      await a.sync.deleteBlobId(started!);
      expect(chunks(started), isEmpty);
    });
  });

  group('blob reference spelling', () {
    test('a reference may not name chunks past its size class', () {
      BlobRef blob(int length, int chunks) => BlobRef(
        id: b64u(List.filled(16, 1)),
        key: Uint8List(64),
        length: length,
        chunks: chunks,
        sha512: Uint8List(64),
      );
      // An empty file needs one chunk; 1024 is only the cap for a 4 GiB file.
      expect(() => blob(0, kBlobMaxChunks), throwsA(isA<IntegrityException>()));
      // A high file pads to the next power of two, and nothing else is valid.
      expect(blob(3 * kBlobChunkBytes, 4).chunks, 4);
      expect(blob(3 * kBlobChunkBytes, 3).chunks, 3);
      expect(
        () => blob(3 * kBlobChunkBytes, 5),
        throwsA(isA<IntegrityException>()),
      );
    });
    // 22 base64url characters carry 132 bits; the last four must be zero.
    final nonCanonicalId = '${'A' * 21}B';

    test('an id with nonzero pad bits is refused at construction', () {
      expect(
        () => BlobRef(
          id: nonCanonicalId,
          key: Uint8List(64),
          length: 0,
          chunks: 1,
          sha512: Uint8List(64),
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a key with nonzero pad bits in JSON is refused as malformed', () {
      // 64 bytes need 86 characters; the last one carries four pad bits.
      expect(
        () => BlobRef.fromJson({
          'id': 'A' * 22,
          'key': '${'A' * 85}B',
          'length': 0,
          'chunks': 1,
          'sha512': b64u(Uint8List(64)),
        }),
        throwsA(isA<IntegrityException>()),
      );
    });
  });
  group('incremental SHA-512', () {
    test('pieces fed in turn give the one-shot digest', () async {
      final data = Uint8List.fromList(List.generate(300, (i) => i & 0xff));
      final hash = BlobHash()
        ..add(data.sublist(0, 100))
        ..add(const [])
        ..add(data.sublist(100));
      expect(hash.finish(), await sha512(data));
    });

    test('a finished hash refuses a second finish and more input', () {
      final hash = BlobHash()..add([1, 2, 3]);
      hash.finish();
      expect(hash.finish, throwsStateError);
      expect(() => hash.add([4]), throwsStateError);
    });
  });
}
