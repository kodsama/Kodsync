import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/feed_archive.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';
import 'support/pool_layout.dart';

FolderMode _folder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-sync-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

FolderMode _folderWith(FeedArchive archive) {
  final dir = Directory.systemTemp.createTempSync('kodsync-sync-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(store: DirectoryStore(dir.path), archive: archive);
}

/// An archive that serves the segments of [truncateFor] one byte short, as a
/// hostile peer would send them.
class _TruncArchive implements FeedArchive {
  _TruncArchive(this._inner);

  final FeedArchive _inner;
  String? truncateFor;

  @override
  Future<int?> highestSeq(String deviceId) => _inner.highestSeq(deviceId);

  @override
  Future<Uint8List?> segment(String deviceId, int seq) async {
    final raw = await _inner.segment(deviceId, seq);
    if (raw == null || truncateFor != deviceId) return raw;
    return Uint8List.sublistView(raw, 0, raw.length - 1);
  }

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) =>
      _inner.store(deviceId, seq, raw);
}

/// B joins A's peer pool over loopback, as the new device joins a pool.

void main() {
  late FakeServer fake;
  late Env env;

  setUp(() async {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
  });

  test(
    'a peer segment that does not parse is refused and the sync goes on',
    () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final archiveB = _TruncArchive(MemoryFeedArchive());
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _folderWith(archiveB),
        peerHosts: const ['127.0.0.1'],
      );
      await pairDevices(a, b);
      final serveA = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      final serveB = await b.sync.servePeers(
        adapter: b.adapter,
        host: '127.0.0.1',
      );
      try {
        a.adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
        await a.sync.sync(a.adapter);
        await b.sync.sync(b.adapter);
        expect(b.adapter.text('notes', 'n1'), 'hello');

        // B writes a segment A lacks, then serves it one byte short, as a
        // hostile peer would.
        b.adapter.put('notes', 'n2', 'bye', modifiedMs: 2);
        await b.sync.sync(b.adapter);
        archiveB.truncateFor = archiveKey(
          b.sync.pool!.poolId,
          b.sync.device.id,
        );
        final round = await a.sync.sync(a.adapter);
        expect(round.peers.single.error, isNull);
        expect(a.adapter.text('notes', 'n2'), isNull);
        expect(a.adapter.text('notes', 'n1'), 'hello');
      } finally {
        await serveA.close();
        await serveB.close();
      }
    },
  );

  test(
    'a peer pool syncs over loopback and the server holds nothing',
    () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _folder(),
        peerHosts: const ['127.0.0.1'],
      );
      await pairDevices(a, b);

      final serveA = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      final serveB = await b.sync.servePeers(
        adapter: b.adapter,
        host: '127.0.0.1',
      );
      try {
        // A writes a record larger than one megabyte, so its feed segment needs
        // chunks on the wire.
        final text = 'x' * (1024 * 1024 + 4096);
        a.adapter.put('notes', 'n1', text, modifiedMs: 1);

        // B posts its presence first, so A finds it in its round.
        await b.sync.sync(b.adapter);
        final fromA = await a.sync.sync(a.adapter);
        expect(fromA.peers, hasLength(1));
        expect(fromA.peers.single.error, isNull);
        expect(fromA.peers.single.report, isNotNull);

        await b.sync.sync(b.adapter);
        expect(b.adapter.text('notes', 'n1'), text);
      } finally {
        await serveA.close();
        await serveB.close();
      }

      expect(fake.pools, isEmpty);
      expect(fake.offers, isEmpty);
    },
  );
}
