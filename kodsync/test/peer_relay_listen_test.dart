import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart'
    show kInboundUnauthedPerSource, kRelayedUnauthedMax, kRelayRetryEvery;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/tls_front.dart';
import 'support/memory_feed_archive.dart';

void main() {
  late HttpServer relay;
  late FakeServer fake;
  late TestDevice a;

  setUp(() async {
    relay = await HttpServer.bind('127.0.0.1', 0);
    addTearDown(() => relay.close(force: true));
    final front = await TlsFront.start(relay.port);
    addTearDown(front.close);
    fake = FakeServer()..relay = true;
    final env = Env(front.url, fake.client, false, null, front.anchors);
    final dir = Directory.systemTemp.createTempSync('kodsync-relay-listen-');
    addTearDown(() => dir.deleteSync(recursive: true));
    a = await TestDevice.create(
      env,
      'A',
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
    );
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
  });

  test(
    'a relay listen that connects after the server closed is shut',
    () async {
      final shut = Completer<void>();
      relay.listen((request) async {
        final socket = await WebSocketTransformer.upgrade(request);
        socket.listen((_) {}, onDone: shut.complete);
      });
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      await serve.close();
      await shut.future.timeout(const Duration(seconds: 10));
    },
  );

  test('a failed relay listen is tried again', () async {
    var attempts = 0;
    final listening = Completer<void>();
    relay.listen((request) async {
      attempts++;
      if (attempts == 1) {
        request.response.statusCode = HttpStatus.internalServerError;
        await request.response.close();
        return;
      }
      final socket = await WebSocketTransformer.upgrade(request);
      socket.listen((_) {});
      listening.complete();
    });
    final serve = await runZoned(
      () => a.sync.servePeers(adapter: a.adapter, host: '127.0.0.1'),
      zoneSpecification: ZoneSpecification(
        createTimer: (self, parent, zone, duration, f) => parent.createTimer(
          zone,
          duration == kRelayRetryEvery
              ? const Duration(milliseconds: 10)
              : duration,
          f,
        ),
      ),
    );
    addTearDown(serve.close);
    await listening.future.timeout(const Duration(seconds: 10));
    expect(attempts, 2);
  });

  test('relayed sessions share one cap on handshakes that never finish, so '
      'the one past it is the first closed', () async {
    // Each listen is paired at once, and the dialer behind it never sends a TLS
    // handshake. The listens come one after another, so the first one closed is
    // the one past the cap, whatever the queue allows.
    var opened = 0;
    final firstClosed = Completer<int>();
    relay.listen((request) async {
      final socket = await WebSocketTransformer.upgrade(request);
      if (request.uri.queryParameters['role'] != 'listen') {
        await socket.close();
        return;
      }
      final index = opened++;
      socket.add(Uint8List.fromList([0]));
      socket.listen(
        (_) {},
        onDone: () {
          if (!firstClosed.isCompleted) firstClosed.complete(index);
        },
      );
    });
    final serve = await a.sync.servePeers(
      adapter: a.adapter,
      host: '127.0.0.1',
    );
    addTearDown(serve.close);
    // Relayed handshakes share a cap above the per-source one, so one stalled
    // relayed peer does not hold the second one out.
    expect(kRelayedUnauthedMax, greaterThan(kInboundUnauthedPerSource));
    expect(
      await firstClosed.future.timeout(const Duration(seconds: 5)),
      kRelayedUnauthedMax,
    );
  });
}
