import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/blobs.dart' show kBlobSealedBytes;
import 'package:kodsync/src/client.dart'
    show KodsyncPeerSteps, decodeBlobFetch, encodeBlobFetch, kPeerBlobChunksMax;
import 'package:kodsync/src/codec.dart' show cat, u32;
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';

/// A pool of peers alone keeps its files on the devices: a member that lacks a
/// chunk fetches it from another member, and keeps it once it opens.
void main() {
  late FakeServer fake;
  late Env env;

  setUp(() {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
  });

  Future<(TestDevice, Directory)> device(String name) async {
    final dir = Directory.systemTemp.createTempSync('kodsync-blob-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final d = await TestDevice.create(
      env,
      name,
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
      peerHosts: const ['127.0.0.1'],
    );
    return (d, dir);
  }

  /// A and B in one pool of peers alone, A holding a blob of two chunks.
  Future<({TestDevice a, Directory aDir, TestDevice b, Directory bDir})>
  pool() async {
    final (a, aDir) = await device('A');
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final (b, bDir) = await device('B');
    await pairDevices(a, b);
    return (a: a, aDir: aDir, b: b, bDir: bDir);
  }

  File? chunkFile(Directory dir, String blobId, int index) {
    for (final f in dir.listSync(recursive: true).whereType<File>()) {
      if (f.path.endsWith('/$blobId/$index.chunk')) return f;
    }
    return null;
  }

  /// A serves and posts its presence, so B finds it.
  Future<PeerServer> online(TestDevice a) async {
    final server = await a.sync.servePeers(
      adapter: a.adapter,
      host: '127.0.0.1',
    );
    await a.sync.sync(a.adapter);
    return server;
  }

  final bytes = Uint8List.fromList(
    List.generate(kBlobChunkBytes + 10, (i) => i % 251),
  );

  test('a member reads a blob another member holds, keeps it for reads '
      'offline, and its delete frees its own copy', () async {
    final p = await pool();
    final ref = await p.a.sync.putBlob(bytes);
    final server = await online(p.a);
    try {
      expect(await p.b.sync.getBlob(ref), bytes);
    } finally {
      await server.close();
    }
    expect(chunkFile(p.bDir, ref.id, 1), isNotNull);
    expect(await p.b.sync.getBlob(ref), bytes);

    await p.b.sync.deleteBlob(ref);
    expect(chunkFile(p.bDir, ref.id, 0), isNull);
    expect(chunkFile(p.aDir, ref.id, 0), isNotNull);
    await expectLater(
      p.b.sync.getBlob(ref),
      throwsA(isA<BlobUnavailableException>()),
    );
  });

  test('a chunk name past an int does not stop the fetch', () async {
    final p = await pool();
    final ref = await p.a.sync.putBlob(bytes);
    // Any member may write under blobs/, so a name the pattern matches but
    // no int holds is planted where B lists the blob's chunks.
    final held = chunkFile(p.aDir, ref.id, 0)!.parent.path;
    final planted = Directory(p.bDir.path + held.substring(p.aDir.path.length))
      ..createSync(recursive: true);
    File('${planted.path}/99999999999999999999.chunk').writeAsBytesSync([0]);
    final server = await online(p.a);
    try {
      expect(await p.b.sync.getBlob(ref), bytes);
    } finally {
      await server.close();
    }
  });

  test('a chunk that does not open under the record\'s key is not kept, and '
      'the file reads as unavailable', () async {
    final p = await pool();
    final ref = await p.a.sync.putBlob(bytes);
    final file = chunkFile(p.aDir, ref.id, 0)!;
    final altered = file.readAsBytesSync();
    altered[altered.length - 1] ^= 0x01;
    file.writeAsBytesSync(altered);
    final server = await online(p.a);
    try {
      await expectLater(
        p.b.sync.getBlob(ref),
        throwsA(isA<BlobUnavailableException>()),
      );
    } finally {
      await server.close();
    }
    expect(chunkFile(p.bDir, ref.id, 0), isNull);
  });

  test('a pool with a store route still reports a chunk it lacks as an '
      'integrity failure', () async {
    final (a, _) = await device('A');
    await a.sync.createPool();
    final ref = await a.sync.putBlob(bytes);
    final pool = fake.pools.values.single;
    pool.files.removeWhere((path, _) => path.endsWith('/0.chunk'));
    await expectLater(a.sync.getBlob(ref), throwsA(isA<IntegrityException>()));
  });

  group('a member answering a fetch', () {
    test('sends none of a blob it does not hold, and closes on an id that '
        'is not one', () async {
      final p = await pool();
      final server = await p.a.sync.servePeers(
        adapter: p.a.adapter,
        host: '127.0.0.1',
      );
      try {
        final (host, port) = _split(server.endpoint);
        Future<PeerSession> open() async => p.b.sync.openPeerSession(
          await dialPeer(host, port, allowLoopback: true),
          initiator: true,
          expectPeer: p.a.sync.device.id,
        );

        final s = await open();
        await s.send(encodeBlobFetch('AAAAAAAAAAAAAAAAAAAAAA', [0]));
        await s.receive();
        expect(
          await s.receive(),
          cat([
            [0x02],
            u32(0),
          ]),
        );
        await s.close();

        final bad = await open();
        await bad.send(encodeBlobFetch('../x', [0]));
        await bad.receive();
        await expectLater(bad.receive(), throwsA(isA<PeerException>()));
      } finally {
        await server.close();
      }
    });
  });

  group('a fetching member refuses an answer out of protocol', () {
    late ({TestDevice a, Directory aDir, TestDevice b, Directory bDir}) p;
    late BlobRef ref;

    setUp(() async {
      p = await pool();
      ref = await p.a.sync.putBlob(bytes);
    });

    /// B fetches chunk 0 from a member that answers with [frames].
    Future<(Object?, List<int>)> answered(List<Uint8List> frames) async {
      final listener = await listenPeer('127.0.0.1', 0);
      final PeerSession fetcher;
      final PeerSession member;
      try {
        final accepted = listener.connections.first;
        final dialed = await dialPeer(
          '127.0.0.1',
          listener.port,
          allowLoopback: true,
        );
        final served = await accepted;
        final opened = await Future.wait([
          p.b.sync.openPeerSession(
            dialed,
            initiator: true,
            expectPeer: p.a.sync.device.id,
          ),
          p.a.sync.openPeerSession(served, initiator: false),
        ]);
        fetcher = opened[0];
        member = opened[1];
      } finally {
        await listener.close();
      }
      final wanted = [0];
      final fetch = p.b.sync
          .fetchBlobChunks(fetcher, ref, wanted)
          .then<Object?>((_) => null, onError: (Object e) => e);
      await member.receive();
      await member.send(Uint8List(0));
      for (final f in frames) {
        await member.send(f);
      }
      final result = await fetch;
      await member.close();
      return (result, wanted);
    }

    Uint8List chunk(int index, [int fill = 0]) => cat([
      [0x01],
      u32(index),
      Uint8List(kBlobSealedBytes)..fillRange(0, kBlobSealedBytes, fill),
    ]);

    test('an unknown frame', () async {
      final (error, wanted) = await answered([
        Uint8List.fromList([0x09]),
      ]);
      expect(error, isA<PeerException>());
      expect(wanted, [0]);
    });

    test('a chunk it did not ask for', () async {
      final (error, _) = await answered([chunk(3)]);
      expect(error, isA<PeerException>());
    });

    test('an end whose count is not what came', () async {
      final (error, _) = await answered([
        cat([
          [0x02],
          u32(1),
        ]),
      ]);
      expect(error, isA<PeerException>());
    });

    test('a chunk that does not open, which it does not keep', () async {
      final (error, wanted) = await answered([chunk(0, 7)]);
      expect(error, isA<IntegrityException>());
      expect(wanted, [0]);
      expect(chunkFile(p.bDir, ref.id, 0), isNull);
    });

    test('but takes an answer that holds nothing', () async {
      final (error, wanted) = await answered([
        cat([
          [0x02],
          u32(0),
        ]),
      ]);
      expect(error, isNull);
      expect(wanted, [0]);
    });
  });

  test('a blob fetch decodes as encoded, and one out of bounds is refused', () {
    final fetch = decodeBlobFetch(encodeBlobFetch('abc', [0, 2, 2]));
    expect(fetch.blobId, 'abc');
    expect(fetch.indices, {0, 2});
    for (final frame in [
      Uint8List.fromList([0x01, 0, 0]),
      encodeBlobFetch('abc', []),
      encodeBlobFetch('abc', List.generate(kPeerBlobChunksMax + 1, (i) => i)),
      Uint8List.sublistView(encodeBlobFetch('', [0, 1]), 0, 9),
      encodeBlobFetch('abc', [kBlobMaxChunks]),
    ]) {
      expect(() => decodeBlobFetch(frame), throwsA(isA<PeerException>()));
    }
  });
}

(String, int) _split(String endpoint) {
  final at = endpoint.lastIndexOf(':');
  return (endpoint.substring(0, at), int.parse(endpoint.substring(at + 1)));
}
