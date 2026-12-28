import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:http/http.dart' as http;
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/client.dart' show kPeerRecoveryBytesMax;
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/folder_store.dart' show kMaxFileBytes;
import 'package:kodsync/src/kit.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/tls/openssl.dart' show TlsIntegrityFailure;
import 'package:test/test.dart';

import 'support/folder_group.dart' show TestClock;
import 'support/kit_support.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';
import 'support/pool_layout.dart';

import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;

FolderMode _folder({FolderLimits limits = const FolderLimits()}) {
  final dir = Directory.systemTemp.createTempSync('kodsync-recover-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
    limits: limits,
  );
}

/// A loopback relay in front of a member's listener. Each connection is
/// counted, and one that [dropAt] names is closed at once, before any byte
/// reaches the member: the network ends that session.
/// The wrap file names a folder holds, under `wraps/<epoch>/<auth>/`.
Future<List<String>> _wrapNames(FolderStore store) async {
  final out = <String>[];
  for (final e in await store.list('wraps')) {
    for (final a in await store.list('wraps/$e')) {
      out.addAll(await store.list('wraps/$e/$a'));
    }
  }
  return out;
}

class _DroppingRelay {
  _DroppingRelay._(this._server, this._target);

  final ServerSocket _server;
  final int _target;
  int _accepted = 0;
  final Set<int> _dropped = {};

  static Future<_DroppingRelay> start(int target) async {
    final relay = _DroppingRelay._(
      await ServerSocket.bind(InternetAddress.loopbackIPv4, 0),
      target,
    );
    relay._server.listen(relay._accept);
    return relay;
  }

  String get endpoint => '127.0.0.1:${_server.port}';

  /// Drops the connection [n] after the last one accepted so far.
  void dropAt(int n) => _dropped.add(_accepted + n);

  Future<void> close() => _server.close();

  Future<void> _accept(Socket client) async {
    final index = ++_accepted;
    if (_dropped.contains(index)) {
      client.destroy();
      return;
    }
    final upstream = await Socket.connect(
      InternetAddress.loopbackIPv4,
      _target,
    );
    client.listen(
      upstream.add,
      onDone: upstream.destroy,
      onError: (_) => upstream.destroy(),
    );
    upstream.listen(
      client.add,
      onDone: client.destroy,
      onError: (_) => client.destroy(),
    );
  }
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  late FakeServer fake;
  late Env env;

  setUp(() async {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
  });

  group('a peer pool recovery topic', () {
    test('a kit holder finds the members without the naming key', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      await a.sync.exchangePresences(['127.0.0.1:4000']);

      final found = await a.sync.recoveryPeerEndpoints(
        poolId: kit.poolId,
        words: kit.words.join(" "),
        server: env.server,
      );
      expect(found, ['127.0.0.1:4000']);
    });

    test('words of another pool find no member', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      await a.sync.exchangePresences(['127.0.0.1:4000']);

      final other = await TestDevice.create(env, 'O', deviceFolder: _folder());
      final otherKit = await other.sync.createPool(
        routes: const [PoolRoute.peers()],
      );
      final found = await a.sync.recoveryPeerEndpoints(
        poolId: otherKit.poolId,
        words: otherKit.words.join(" "),
        server: env.server,
      );
      expect(found, isEmpty);
    });
  });
  group('a peer pool recovery with forged presences', () {
    test('a presence sealed under the kit id whose package does not open is '
        'skipped for the next one', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final poolId = normalizePoolId(kit.poolId)!;
      final kitId = await kitIdOf(await decodeBip39(kit.words.join(' ')));
      final topic = await recoveryTopic(
        kitId: kitId,
        app: 'notes',
        poolId: poolId,
      );
      final forged = await sealRecoveryPresence(
        kitId: kitId,
        app: 'notes',
        poolId: poolId,
        topic: topic,
        deviceId: 'FORGEDDEVICE00000000',
        endpoints: const ['127.0.0.1:5'],
        package: Uint8List(64),
        random: Random(7),
      );
      await env.client!.put(
        Uri.parse('https://sync.test/v1/rendezvous/${b64u(topic)}'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({'presence': b64u(forged)}),
      );
      await a.sync.exchangePresences(['127.0.0.1:4000']);

      final found = await a.sync.recoveryPeerEndpoints(
        poolId: kit.poolId,
        words: kit.words.join(' '),
        server: env.server,
      );
      expect(found, contains('127.0.0.1:4000'));
    });
  });

  group('a peer pool recovery session', () {
    test(
      'a member of another pool is refused for the words of this one',
      () async {
        final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
        final kitA = await a.sync.createPool(routes: const [PoolRoute.peers()]);
        final x = await TestDevice.create(env, 'X', deviceFolder: _folder());
        await x.sync.createPool(routes: const [PoolRoute.peers()]);
        final serveX = await x.sync.servePeers(
          adapter: x.adapter,
          host: '127.0.0.1',
        );
        addTearDown(serveX.close);

        // X, of another pool, posts its endpoint under A's recovery topic. The
        // words of A name that topic, so a joiner with them dials X.
        final kitId = await kitIdOf(await decodeBip39(kitA.words.join(' ')));
        final topic = await recoveryTopic(
          kitId: kitId,
          app: 'notes',
          poolId: kitA.poolId,
        );
        final presence = await sealRecoveryPresence(
          kitId: kitId,
          app: 'notes',
          poolId: kitA.poolId,
          topic: topic,
          deviceId: x.sync.device.id,
          endpoints: [serveX.endpoint],
          random: Random(4),
        );
        await SyncApi(
          env.server,
          client: env.client,
        ).putPresence(topic, presence);

        final b = await TestDevice.create(env, 'B', sleep: (_) async {});
        final store = _folder();
        await expectLater(
          b.sync.fetchRecoverySnapshot(
            poolId: kitA.poolId,
            words: kitA.words.join(' '),
            server: env.server,
            folder: store,
          ),
          throwsA(isA<KodsyncException>()),
        );
        expect(await store.store.list('feeds'), isEmpty);
      },
    );

    test('a joiner with the words takes the pool snapshot', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        await a.sync.exchangePresences([serve.endpoint]);
        final store = _folder();
        await a.sync.fetchRecoverySnapshot(
          poolId: kit.poolId,
          words: kit.words.join(' '),
          server: env.server,
          folder: store,
        );
        expect(await store.store.list('feeds'), isNotEmpty);
      } finally {
        await serve.close();
      }
    });

    test(
      'a joiner that already holds the recovery budget takes no snapshot',
      () async {
        final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
        final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
        final serve = await a.sync.servePeers(
          adapter: a.adapter,
          host: '127.0.0.1',
        );
        try {
          await a.sync.exchangePresences([serve.endpoint]);
          // Nine files of the largest size a folder file may be: more than the
          // recovery budget, kept across snapshots under recover/.
          final store = _folder();
          final filler = Uint8List(kMaxFileBytes - 4096);
          for (var i = 0; i < 9; i++) {
            await store.store.writeOnce('recover/filler$i.bin', filler);
          }
          await expectLater(
            a.sync.fetchRecoverySnapshot(
              poolId: kit.poolId,
              words: kit.words.join(' '),
              server: env.server,
              folder: store,
            ),
            throwsA(isA<KodsyncException>()),
          );
        } finally {
          await serve.close();
        }
      },
      timeout: const Timeout(Duration(minutes: 3)),
    );

    test('a snapshot over the joiner byte budget is refused', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        await a.sync.exchangePresences([serve.endpoint]);
        await expectLater(
          a.sync.fetchRecoverySnapshot(
            poolId: kit.poolId,
            words: kit.words.join(' '),
            server: env.server,
            folder: _folder(limits: const FolderLimits(bytesPerSync: 1)),
          ),
          throwsA(isA<KodsyncException>()),
        );
      } finally {
        await serve.close();
      }
    });

    test(
      'a kit-key session before the complete takes no epoch wraps',
      () async {
        final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
        final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
        final serve = await a.sync.servePeers(
          adapter: a.adapter,
          host: '127.0.0.1',
        );
        try {
          await a.sync.exchangePresences([serve.endpoint]);
          final store = _folder();
          await a.sync.fetchRecoverySnapshot(
            poolId: kit.poolId,
            words: kit.words.join(' '),
            server: env.server,
            folder: store,
          );
          expect(await store.store.list('feeds'), isNotEmpty);
          expect(await store.store.list('wraps'), isEmpty);
        } finally {
          await serve.close();
        }
      },
    );

    test('a responder that fails its check after filling the budget leaves '
        'the next endpoint its own', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final poolId = normalizePoolId(kit.poolId)!;
      final kitId = await kitIdOf(await decodeBip39(kit.words.join(' ')));
      final topic = await recoveryTopic(
        kitId: kitId,
        app: 'notes',
        poolId: poolId,
      );
      // A responder that is no member: it sends files that fill the whole
      // recovery budget, then ends. Its check then refuses it.
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      final identity = TlsIdentity.fromSeed(
        Uint8List.fromList(List.filled(kMlDsaSeedBytes, 7)),
      );
      addTearDown(identity.close);
      unawaited(
        listener.connections.first.then((channel) async {
          final tls = await acceptPeerTls(
            channel,
            identity: identity,
            admit: (_) => true,
          );
          final session = PeerSession(tls, peerKey: tls.peerPublicKey);
          // The frame tags of an offer file and of the end, as the joiner reads them.
          const fileTag = 0x02;
          const endTag = 0x03;
          // Each message is capped at kMaxFileBytes with its header; nine
          // files come to one byte under the budget. A budget shared across
          // endpoints would leave the genuine member one byte.
          final full = Uint8List(kMaxFileBytes - 4096);
          final last = Uint8List(kPeerRecoveryBytesMax - 8 * full.length - 1);
          for (var i = 0; i < 9; i++) {
            await session.send(
              cat([
                [fileTag],
                lp(utf8.encode('feeds/fake/${900000001 + i}.seg')),
                i == 8 ? last : full,
              ]),
            );
          }
          await session.send(Uint8List.fromList([endTag]));
        }),
      );
      final forged = await sealRecoveryPresence(
        kitId: kitId,
        app: 'notes',
        poolId: poolId,
        topic: topic,
        deviceId: 'FAKERESPONDER0000000',
        endpoints: ['127.0.0.1:${listener.port}'],
        random: Random(11),
      );
      await env.client!.put(
        Uri.parse('https://sync.test/v1/rendezvous/${b64u(topic)}'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({'presence': b64u(forged)}),
      );
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        await a.sync.exchangePresences([serve.endpoint]);
        final store = _folder();
        await a.sync.fetchRecoverySnapshot(
          poolId: kit.poolId,
          words: kit.words.join(' '),
          server: env.server,
          folder: store,
        );
        expect(await store.store.list('feeds'), isNot(contains('fake')));
        expect(await store.store.list('feeds'), isNotEmpty);
      } finally {
        await serve.close();
      }
    }, timeout: const Timeout(Duration(minutes: 3)));

    test('a responder that is no member is refused before its recover files '
        'are read', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      // The server holds the kit package, which the presence carries.
      final kit = await a.sync.createPool(
        routes: const [PoolRoute.server(), PoolRoute.peers()],
      );
      final poolId = normalizePoolId(kit.poolId)!;
      final kitId = await kitIdOf(await decodeBip39(kit.words.join(' ')));
      final package = await packageOfWords(fake, poolId, kit.words);
      final topic = await recoveryTopic(
        kitId: kitId,
        app: 'notes',
        poolId: poolId,
      );
      // The responder holds a key no member has. It sends a feed file and a
      // recover file, then no end frame: a check that waits for the end never
      // runs, so the joiner waits out the session instead of refusing it.
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      final identity = TlsIdentity.fromSeed(
        Uint8List.fromList(List.filled(kMlDsaSeedBytes, 9)),
      );
      addTearDown(identity.close);
      final held = Completer<PeerSession>();
      unawaited(
        listener.connections.first
            .then((channel) async {
              final tls = await acceptPeerTls(
                channel,
                identity: identity,
                admit: (_) => true,
              );
              final session = PeerSession(tls, peerKey: tls.peerPublicKey);
              held.complete(session);
              const fileTag = 0x02;
              await session.send(
                cat([
                  [fileTag],
                  lp(utf8.encode('feeds/fake/900000001.seg')),
                  Uint8List(16),
                ]),
              );
              await session.send(
                cat([
                  [fileTag],
                  lp(utf8.encode('recover/fake/900000002.rec')),
                  Uint8List(16),
                ]),
              );
            })
            .catchError((Object _) {}),
      );
      addTearDown(() async {
        if (held.isCompleted) await (await held.future).close();
      });
      final forged = await sealRecoveryPresence(
        kitId: kitId,
        app: 'notes',
        poolId: poolId,
        topic: topic,
        deviceId: 'FAKERESPONDER0000000',
        endpoints: ['127.0.0.1:${listener.port}'],
        random: Random(13),
        package: package,
      );
      await env.client!.put(
        Uri.parse('https://sync.test/v1/rendezvous/${b64u(topic)}'),
        headers: {'content-type': 'application/json'},
        body: jsonEncode({'presence': b64u(forged)}),
      );
      final store = _folder();
      await expectLater(
        a.sync.fetchRecoverySnapshot(
          poolId: kit.poolId,
          words: kit.words.join(' '),
          server: env.server,
          folder: store,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(await store.store.list('recover'), isEmpty);
    }, timeout: const Timeout(Duration(seconds: 12)));

    test('a snapshot past the staging cap is refused before the responder is '
        'checked', () async {
      final dir = Directory.systemTemp.createTempSync('kodsync-stage-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final a = await TestDevice.create(
        env,
        'A',
        deviceFolder: FolderMode(
          store: DirectoryStore(dir.path),
          archive: MemoryFeedArchive(),
        ),
      );
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      await a.sync.sync(a.adapter);
      // Nine files of the largest size a folder file may be: more than the
      // staging cap, and no chain a joiner could verify. The cap refuses the
      // snapshot while it is still in memory.
      final seg = await dir
          .list(recursive: true)
          .firstWhere((e) => e is File && e.path.endsWith('.seg'));
      final feedDir = File(seg.path).parent;
      final filler = Uint8List(kMaxFileBytes - 4096);
      for (var i = 0; i < 9; i++) {
        await File('${feedDir.path}/${900000001 + i}.seg').writeAsBytes(filler);
      }
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        await a.sync.exchangePresences([serve.endpoint]);
        final store = _folder();
        await expectLater(
          a.sync.fetchRecoverySnapshot(
            poolId: kit.poolId,
            words: kit.words.join(' '),
            server: env.server,
            folder: store,
          ),
          throwsA(
            isA<KodsyncException>().having(
              (e) => e.code,
              'code',
              'no_member_answers',
            ),
          ),
        );
        expect(await store.store.list('feeds'), isEmpty);
      } finally {
        await serve.close();
      }
    }, timeout: const Timeout(Duration(minutes: 3)));

    test('a responder whose chain fails verification is refused as an '
        'integrity failure, not as no member answering', () async {
      final dir = Directory.systemTemp.createTempSync('kodsync-forged-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final a = await TestDevice.create(
        env,
        'A',
        deviceFolder: FolderMode(
          store: DirectoryStore(dir.path),
          archive: MemoryFeedArchive(),
        ),
      );
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      await a.sync.sync(a.adapter);
      // The member serves its feed files as they lie on disk, so inverting every
      // byte of them makes the chain it serves fail verification.
      var corrupted = 0;
      await for (final entry in dir.list(recursive: true)) {
        if (entry is! File || !entry.path.endsWith('.seg')) continue;
        final bytes = await entry.readAsBytes();
        for (var i = 0; i < bytes.length; i++) {
          bytes[i] ^= 0xff;
        }
        await entry.writeAsBytes(bytes);
        corrupted++;
      }
      expect(corrupted, isPositive);
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        await a.sync.exchangePresences([serve.endpoint]);
        await expectLater(
          a.sync.fetchRecoverySnapshot(
            poolId: kit.poolId,
            words: kit.words.join(' '),
            server: env.server,
            folder: _folder(),
          ),
          throwsA(isA<IntegrityException>()),
        );
      } finally {
        await serve.close();
      }
    });

    test('a joiner without the kit key is refused at the handshake', () async {
      final a = await TestDevice.create(env, 'A', deviceFolder: _folder());
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        final stranger = SignKey.fromSeed(List.filled(32, 9));
        final channel = await dialPeer(
          '127.0.0.1',
          int.parse(serve.endpoint.split(':').last),
          allowLoopback: true,
        );
        // The member refuses in the handshake. The joiner's client side
        // finishes first, so the refusal shows at its first read.
        final tls = await dialKitTls(
          channel,
          identity: TlsIdentity.fromSeed(stranger.seed),
        );
        final session = PeerSession(tls, peerKey: tls.peerPublicKey);
        await expectLater(
          session.receive(timeout: const Duration(seconds: 5)),
          throwsA(isA<KodsyncException>()),
        );
      } finally {
        await serve.close();
      }
    });
    test('a kit key the handshake admits is no member, so the listener '
        'refuses the session after it', () async {
      final a = await TestDevice.create(env, 'A', sleep: (_) async {});
      final kit = await a.sync.createPool();
      final material = await kitMaterial(
        kit.words,
        await packageOfWords(fake, fake.pools.keys.single, kit.words),
      );
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      final accepted = listener.connections.first;
      final dialed = await dialPeer(
        '127.0.0.1',
        listener.port,
        allowLoopback: true,
      );
      final served = await accepted;
      final r = await Future.wait<Object>([
        dialKitTls(
          dialed,
          identity: TlsIdentity.fromSeed(material.sign.seed),
        ).then<Object>((s) => s, onError: (Object e) => e),
        a.sync
            .openPeerSession(served, initiator: false)
            .then<Object>((s) => s, onError: (Object e) => e),
      ]);
      expect(r[1], isA<PeerException>());
    });
  });
  group('a peer pool recovery wait and veto', () {
    const wait = Duration(hours: 72);
    late Env waitEnv;

    setUp(() {
      waitEnv = Env(env.server, fake.client);
    });

    /// A peer pool with one member serving, and a joiner that has started its
    /// recovery with the kit. The joiner's folder is returned for completion.
    /// With [serverDown], the pool is made while the server refuses everything.
    Future<
      ({
        TestDevice a,
        TestDevice b,
        RecoveryKit kit,
        String words,
        PeerServer serve,
        _DroppingRelay relay,
        FolderMode bFolder,
        RecoveryAttempt attempt,
        TestClock clockA,
      })
    >
    started({bool serverDown = false}) async {
      final clockA = TestClock();
      final a = await TestDevice.create(
        waitEnv,
        'A',
        clock: clockA.call,
        deviceFolder: _folder(),
      );
      if (serverDown) {
        fake.intercept = (_) => http.Response('', 503);
      }
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      fake.intercept = null;
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      final words = kit.words.join(' ');
      final relay = await _DroppingRelay.start(
        int.parse(serve.endpoint.split(':').last),
      );
      addTearDown(relay.close);
      await a.sync.exchangePresences([relay.endpoint]);
      final bFolder = _folder();
      final b = await TestDevice.create(waitEnv, 'B', deviceFolder: bFolder);
      final attempt = await b.sync.recover(
        poolId: kit.poolId,
        words: words,
        route: const PoolRoute.peers(),
      );
      // The member first sees the start now, on its own clock.
      await a.sync.sync(a.adapter);
      return (
        a: a,
        b: b,
        kit: kit,
        words: words,
        serve: serve,
        relay: relay,
        bFolder: bFolder,
        attempt: attempt,
        clockA: clockA,
      );
    }

    /// Advances the member's clock by [wait], then has the member countersign:
    /// the folder rule, on the member's own clock.
    Future<void> waitAndCountersign(
      ({
        TestDevice a,
        TestDevice b,
        RecoveryKit kit,
        String words,
        PeerServer serve,
        _DroppingRelay relay,
        FolderMode bFolder,
        RecoveryAttempt attempt,
        TestClock clockA,
      })
      r,
    ) async {
      r.clockA.ms += wait.inMilliseconds;
      await r.a.sync.sync(r.a.adapter);
    }

    Future<PoolMembership> complete(
      ({
        TestDevice a,
        TestDevice b,
        RecoveryKit kit,
        String words,
        PeerServer serve,
        _DroppingRelay relay,
        FolderMode bFolder,
        RecoveryAttempt attempt,
        TestClock clockA,
      })
      r,
    ) async {
      await r.a.sync.exchangePresences([r.relay.endpoint]);
      return r.b.sync.completeRecovery(
        poolId: r.kit.poolId,
        words: r.words,
        adapter: r.b.adapter,
        route: const PoolRoute.peers(),
      );
    }

    test('a countersigned recovery completes, and the recovered device reads '
        'the pool', () async {
      final r = await started();
      try {
        expect(r.attempt.completesAt.difference(r.attempt.startedAt), wait);
        r.a.adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
        await r.a.sync.sync(r.a.adapter);
        await expectLater(complete(r), throwsA(isA<KodsyncException>()));
        expect(r.b.sync.pool, isNull);

        await waitAndCountersign(r);
        final membership = await complete(r);
        expect(membership.poolId, normalizePoolId(r.kit.poolId));
        expect(r.b.sync.pool!.poolId, normalizePoolId(r.kit.poolId));
        expect(membership.currentEpoch, 1);

        // The member sends a joiner the kit's wraps, never another member's.
        final wraps = await _wrapNames(r.bFolder.store);
        expect(wraps, isNot(contains('${r.a.sync.device.id}.wrap')));

        await r.b.sync.sync(r.b.adapter);
        expect(r.b.adapter.text('notes', 'n1'), 'hello');
      } finally {
        await r.serve.close();
      }
    });

    test('a complete whose push drops once is pushed again in the same call', () async {
      final r = await started();
      try {
        r.a.adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
        await r.a.sync.sync(r.a.adapter);
        await waitAndCountersign(r);

        // Connections after this point: the snapshot, the push, the push again,
        // then the wraps. The first two pushes are dropped, so only a second
        // retry lets the wraps session follow.
        fake.advanceClock(const Duration(minutes: 3));
        r.relay.dropAt(2);
        r.relay.dropAt(3);
        final membership = await complete(r);
        expect(membership.poolId, normalizePoolId(r.kit.poolId));
      } finally {
        await r.serve.close();
      }
    });

    test('a wraps session that drops is retried, and the joiner still '
        'completes', () async {
      final r = await started();
      try {
        r.a.adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
        await r.a.sync.sync(r.a.adapter);
        await waitAndCountersign(r);

        // The member applies the complete, then its wraps session ends before
        // any wrap is sent. The joiner has the complete, but no epoch keys yet.
        // The first attempt opens three connections: the snapshot, the complete's
        // push, then the wraps. The third is dropped.
        // Presences the members posted directly expire, so the relay is the only
        // endpoint the joiner has.
        fake.advanceClock(const Duration(minutes: 3));
        r.relay.dropAt(3);
        await expectLater(complete(r), throwsA(isA<KodsyncException>()));
        expect(r.b.sync.pool, isNull);

        // The member's kit is spent, so the retry takes the wraps over a member
        // session, not the kit's.
        final membership = await complete(r);
        expect(membership.poolId, normalizePoolId(r.kit.poolId));
        await r.b.sync.sync(r.b.adapter);
        expect(r.b.adapter.text('notes', 'n1'), 'hello');
      } finally {
        await r.serve.close();
      }
    });

    test('a joiner dials no loopback endpoint a member names for the wraps', () async {
      final lan = (await localPeerHosts()).firstOrNull;
      if (lan == null) {
        markTestSkipped('no network address to listen on');
        return;
      }
      final clockA = TestClock();
      final a = await TestDevice.create(
        waitEnv,
        'A',
        clock: clockA.call,
        deviceFolder: _folder(),
      );
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final serve = await a.sync.servePeers(adapter: a.adapter, host: lan);
      final counter = await listenPeer('127.0.0.1', 0);
      addTearDown(counter.close);
      var dialed = 0;
      counter.connections.listen((channel) {
        dialed++;
        unawaited(channel.close());
      });
      // The loopback endpoint comes first, so the wraps fetch reaches it before
      // the member on the network. The member posts them with the kit package.
      await a.sync.exchangePresences([
        '127.0.0.1:${counter.port}',
        serve.endpoint,
      ]);
      try {
        final bFolder = _folder();
        final b = await TestDevice.create(
          waitEnv,
          'B',
          deviceFolder: bFolder,
          loopbackPeers: false,
        );
        await b.sync.recover(
          poolId: kit.poolId,
          words: kit.words.join(' '),
          route: const PoolRoute.peers(),
        );
        await a.sync.sync(a.adapter);
        clockA.ms += const Duration(hours: 72).inMilliseconds;
        await a.sync.sync(a.adapter);
        final membership = await b.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.words.join(' '),
          adapter: b.adapter,
          route: const PoolRoute.peers(),
        );
        expect(membership.poolId, normalizePoolId(kit.poolId));
        expect(dialed, 0);
      } finally {
        await serve.close();
      }
    });

    test('a push whose only other answer fails its chain check is an integrity '
        'failure, not a retry that ends in a wraps fetch', () async {
      final r = await started();
      try {
        r.a.adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
        await r.a.sync.sync(r.a.adapter);
        await waitAndCountersign(r);

        // The member's snapshot is the complete's first connection. Its push is
        // the second, and it drops, so the member never applies the complete.
        // The member re-posts its presence before the responder's, so the
        // member is listed first and the responder is the push's last word.
        fake.advanceClock(const Duration(minutes: 3));
        await r.a.sync.exchangePresences([r.relay.endpoint]);
        r.relay.dropAt(2);

        // A responder that is no member answers after the member, so the push's
        // last word is its failed chain check.
        final identity = TlsIdentity.fromSeed(
          Uint8List.fromList(List.filled(kMlDsaSeedBytes, 7)),
        );
        addTearDown(identity.close);
        final listener = await listenPeer('127.0.0.1', 0);
        addTearDown(listener.close);
        listener.connections.listen((channel) async {
          final tls = await acceptPeerTls(
            channel,
            identity: identity,
            admit: (_) => true,
          );
          final session = PeerSession(tls, peerKey: tls.peerPublicKey);
          await session.send(Uint8List.fromList([0x03]));
        });
        final kitId = await kitIdOf(await decodeBip39(r.words));
        final topic = await recoveryTopic(
          kitId: kitId,
          app: 'notes',
          poolId: normalizePoolId(r.kit.poolId)!,
        );
        final presence = await sealRecoveryPresence(
          kitId: kitId,
          app: 'notes',
          poolId: normalizePoolId(r.kit.poolId)!,
          topic: topic,
          deviceId: 'FAKERESPONDER0000000',
          endpoints: ['127.0.0.1:${listener.port}'],
          random: Random(12),
        );
        await SyncApi(
          env.server,
          client: env.client,
        ).putPresence(topic, presence);

        await expectLater(
          r.b.sync.completeRecovery(
            poolId: r.kit.poolId,
            words: r.words,
            adapter: r.b.adapter,
            route: const PoolRoute.peers(),
          ),
          throwsA(isA<IntegrityException>()),
        );
      } finally {
        await r.serve.close();
      }
    });

    test('a recovery completes with no outside clock: the countersign is the '
        'whole wait', () async {
      final r = await started(serverDown: true);
      try {
        await waitAndCountersign(r);
        final membership = await complete(r);
        expect(membership.poolId, normalizePoolId(r.kit.poolId));
      } finally {
        await r.serve.close();
      }
    });

    test('a start and a complete pushed together with no countersign are '
        'refused by the member', () async {
      final dirA = Directory.systemTemp.createTempSync('kodsync-recover-a-');
      addTearDown(() => dirA.deleteSync(recursive: true));
      final a = await TestDevice.create(
        waitEnv,
        'A',
        deviceFolder: FolderMode(
          store: DirectoryStore(dirA.path),
          archive: MemoryFeedArchive(),
        ),
      );
      final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      addTearDown(serve.close);
      await a.sync.exchangePresences([serve.endpoint]);
      final b = await TestDevice.create(waitEnv, 'B', deviceFolder: _folder());
      await b.sync.recover(
        poolId: kit.poolId,
        words: kit.words.join(' '),
        route: const PoolRoute.peers(),
      );
      // The joiner's start is now in the member's folder. The complete is
      // signed by the kit and pushed beside it, with no countersign.
      final recoverDir = Directory(
        '${dirA.path}/${poolPath(a.sync.pool!.poolId, 'recover')}',
      );
      final startFile = recoverDir.listSync().whereType<File>().singleWhere(
        (f) => f.path.endsWith('.start'),
      );
      final start = ChainEntry.parse(startFile.readAsBytesSync());
      final material = await kitMaterial(
        kit.words,
        await _kitPackageIn(
          Directory('${dirA.path}/${poolPath(a.sync.pool!.poolId, '')}'),
        ),
      );
      final complete = await buildChainEntry(
        app: 'notes',
        poolId: start.poolId,
        seq: start.seq + 1,
        prev: await start.hash(),
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        payload: ChainPayload.recoverComplete(deviceId: b.sync.device.id),
        signer: material.sign,
        random: Random(7),
      );
      File('${recoverDir.path}/${b64u(await sha512(complete))}.complete')
          .writeAsBytesSync(complete);

      await a.sync.sync(a.adapter);
      final status = await a.sync.status();
      expect(
        status.members.any((m) => m.id == b.sync.device.id),
        isFalse,
        reason: 'a complete without a countersign admits no device',
      );
    });

    test('a member veto stops the recovery', () async {
      final r = await started();
      try {
        await r.a.sync.vetoRecovery(r.attempt.deviceId);
        await waitAndCountersign(r);
        await expectLater(complete(r), throwsA(isA<KodsyncException>()));
        expect(r.b.sync.pool, isNull);
      } finally {
        await r.serve.close();
      }
    });

    test(
      'a member refuses the kit key at the handshake once the kit is spent',
      () async {
        final a = await TestDevice.create(env, 'A', sleep: (_) async {});
        final kit = await a.sync.createPool(
          routes: const [PoolRoute.server(), PoolRoute.peers()],
        );
        final b = await TestDevice.create(env, 'B', sleep: (_) async {});
        await b.sync.recover(poolId: kit.poolId, words: kit.wordsText);
        await a.sync.vetoRecovery(b.sync.device.id);
        final material = await kitMaterial(
          kit.words,
          await packageOfWords(fake, fake.pools.keys.single, kit.words),
        );
        final listener = await listenPeer('127.0.0.1', 0);
        addTearDown(listener.close);
        final accepted = listener.connections.first;
        final dialed = await dialPeer(
          '127.0.0.1',
          listener.port,
          allowLoopback: true,
        );
        final served = await accepted;
        final res = await Future.wait<Object>([
          dialKitTls(
            dialed,
            identity: TlsIdentity.fromSeed(material.sign.seed),
          ).then<Object>((s) => s, onError: (Object e) => e),
          a.sync
              .openPeerSession(served, initiator: false)
              .then<Object>((s) => s, onError: (Object e) => e),
        ]);
        // The handshake refuses the kit key. The membership check, which
        // names an active member, is reached only when the handshake admits it.
        expect(res[1], isA<TlsIntegrityFailure>());
        expect(res[1].toString(), isNot(contains('not an active member')));
      },
    );
  });
}

/// The kit package the pool's genesis carries, read from a member's folder.
Future<Uint8List> _kitPackageIn(Directory folder) async {
  for (final f in Directory('${folder.path}/feeds').listSync(recursive: true)) {
    if (f is! File) continue;
    for (final e in Segment.parse(f.readAsBytesSync()).entries) {
      if (e.kind != FeedKind.chain) continue;
      final entry = ChainEntry.parse(e.bytes);
      if (entry.kind == ChainKind.genesis) {
        return ChainBody.parse(entry.kind, entry.payload).kitPackage!;
      }
    }
  }
  throw StateError('the folder holds no genesis');
}
