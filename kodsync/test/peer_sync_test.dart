import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;
import 'package:kodsync/src/peer_session.dart';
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

/// One direction of an in-memory link. A write waits while [window] bytes sit
/// unread, as a socket does once its buffers fill, and gives up after
/// [stall]: a link that stalls both ways fails the exchange instead of hanging.
class _Wire {
  _Wire(this._window);

  final int _window;
  static const Duration _stall = Duration(seconds: 10);
  final Queue<Uint8List> _chunks = Queue<Uint8List>();
  int _offset = 0;
  int _queued = 0;
  Completer<void>? _readable;
  Completer<void>? _drained;

  Future<void> write(Uint8List bytes) async {
    while (_queued >= _window) {
      final drained = _drained = Completer<void>();
      await drained.future.timeout(
        _stall,
        onTimeout: () => throw const PeerException('the peer stopped reading'),
      );
    }
    _chunks.add(bytes);
    _queued += bytes.length;
    _readable?.complete();
    _readable = null;
  }

  Future<Uint8List> read(int count, Duration timeout) async {
    while (_queued < count) {
      final readable = _readable = Completer<void>();
      await readable.future.timeout(
        timeout,
        onTimeout: () => throw const PeerException('the peer sent nothing'),
      );
    }
    final out = Uint8List(count);
    var filled = 0;
    while (filled < count) {
      final head = _chunks.first;
      final take = min(head.length - _offset, count - filled);
      out.setRange(filled, filled + take, head, _offset);
      filled += take;
      _offset += take;
      _queued -= take;
      if (_offset == head.length) {
        _chunks.removeFirst();
        _offset = 0;
      }
    }
    _drained?.complete();
    _drained = null;
    return out;
  }
}

/// One end of a [_Wire] pair, as a peer channel.
class _Link implements PeerChannel {
  _Link(this._out, this._in);

  final _Wire _out;
  final _Wire _in;

  @override
  Future<void> write(Uint8List bytes) => _out.write(bytes);

  @override
  Future<Uint8List> read(int count, Duration timeout) =>
      _in.read(count, timeout);

  @override
  Future<void> close() async {}
}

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

  test('members that both hold megabytes unsent exchange them over a link that '
      'buffers little', () async {
    final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final b = await TestDevice.create(
      env,
      'B',
      deviceFolder: _folder(),
      peerHosts: const ['127.0.0.1'],
    );
    await pairDevices(a, b);
    final rng = Random(5);
    final blobs = [
      for (var i = 0; i < 24; i++)
        base64Encode(List<int>.generate(180 * 1024, (_) => rng.nextInt(256))),
    ];
    for (var i = 0; i < blobs.length; i++) {
      a.adapter.put('notes', 'a$i', blobs[i], modifiedMs: i + 1);
      b.adapter.put('notes', 'b$i', blobs[i], modifiedMs: i + 1);
    }
    await a.sync.sync(a.adapter);
    await b.sync.sync(b.adapter);

    // A few hundred KiB of buffer each way: a side that sends everything
    // before it reads cannot finish while the other does the same.
    final ab = _Wire(64 * 1024);
    final ba = _Wire(64 * 1024);
    final opened = await Future.wait([
      a.sync.openPeerSession(
        _Link(ab, ba),
        initiator: true,
        expectPeer: b.sync.device.id,
      ),
      b.sync.openPeerSession(_Link(ba, ab), initiator: false),
    ]);
    final reports = await Future.wait([
      a.sync.syncWithPeer(opened[0], a.adapter),
      b.sync.syncWithPeer(opened[1], b.adapter),
    ]);
    expect(reports[0].applied, blobs.length);
    expect(reports[1].applied, blobs.length);
    expect(a.adapter.text('notes', 'b5')?.length, blobs[5].length);
    expect(b.adapter.text('notes', 'a5')?.length, blobs[5].length);
  }, timeout: const Timeout(Duration(minutes: 2)));
}
