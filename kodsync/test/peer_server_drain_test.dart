import 'dart:async';
import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

/// An adapter whose every call waits for [gate], and which says when the first
/// call arrives: a session that applies a record is then inside the adapter.
class _HeldAdapter implements SyncAdapter {
  _HeldAdapter(this._inner, this.gate);

  final SyncAdapter _inner;
  final Completer<void> gate;
  final Completer<void> reached = Completer<void>();

  Future<T> _hold<T>(Future<T> Function() call) async {
    if (!reached.isCompleted) reached.complete();
    await gate.future;
    return call();
  }

  @override
  Future<List<OutgoingChange>> pendingChanges({required int limit}) =>
      _hold(() => _inner.pendingChanges(limit: limit));

  @override
  Future<void> markPushed(List<OutgoingChange> changes) =>
      _hold(() => _inner.markPushed(changes));

  @override
  Future<void> applyRemote(List<IncomingChange> changes) =>
      _hold(() => _inner.applyRemote(changes));

  @override
  Future<ConflictChoice> resolve(OutgoingChange local, IncomingChange remote) =>
      _hold(() => _inner.resolve(local, remote));

  @override
  Future<bool> hasPendingChange(String collection, String id) =>
      _hold(() => _inner.hasPendingChange(collection, id));

  @override
  Future<bool> hasData() => _hold(_inner.hasData);

  @override
  Future<void> wipe() => _hold(_inner.wipe);
}

FolderMode _folder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-drain-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  test('a close waits for a session already running, then returns', () async {
    final env = Env(Uri.parse('https://sync.test'), FakeServer().client);
    final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
    final b = await TestDevice.create(
      env,
      'B',
      deviceFolder: _folder(),
      peerHosts: const ['127.0.0.1'],
    );
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    await pairDevices(a, b);
    final c = await TestDevice.create(
      env,
      'C',
      deviceFolder: _folder(),
      peerHosts: const ['127.0.0.1'],
    );
    await pairDevices(a, c);
    // B's change reaches its feed before A serves, so A's first session from B
    // carries a record that A must apply through its adapter.
    b.adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
    await b.sync.sync(b.adapter);
    final gate = Completer<void>();
    final held = _HeldAdapter(a.adapter, gate);
    final serveA = await a.sync.servePeers(adapter: held, host: '127.0.0.1');
    await a.sync.exchangePresences([serveA.endpoint]);
    final serveB = await b.sync.servePeers(
      adapter: b.adapter,
      host: '127.0.0.1',
    );
    final dial = b.sync.sync(b.adapter).then<void>((_) {}, onError: (_) {});
    addTearDown(() async {
      if (!gate.isCompleted) gate.complete();
      await dial;
      await serveB.close();
    });
    await held.reached.future.timeout(const Duration(seconds: 20));
    // C dials while B's session holds the lane, so its session queues behind it.
    final queued = c.sync.sync(c.adapter);
    await Future<void>.delayed(const Duration(milliseconds: 300));

    var closed = false;
    final closing = serveA.close().then((_) => closed = true);
    await Future<void>.delayed(const Duration(milliseconds: 200));
    expect(
      closed,
      isFalse,
      reason: 'the running session is still in the adapter',
    );
    gate.complete();
    await closing.timeout(const Duration(seconds: 20));
    expect(closed, isTrue);
    // The queued session met the close before the lane, so it ran no exchange.
    final outcome = (await queued).peers.firstWhere(
      (o) => o.deviceId == a.sync.device.id,
    );
    expect(outcome.report, isNull);
    expect(outcome.error, isNotNull);
  });
}
