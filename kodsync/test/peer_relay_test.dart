import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/tls_front.dart';
import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerTesting;

/// The relay the tests run: pairs a listen and a dial that name one token and
/// copies frames both ways, as the server's relay does.
class _Relay {
  _Relay._(this._http);

  final HttpServer _http;
  final Map<String, WebSocket> _listening = {};

  /// Every byte the relay forwarded, in both directions, as the server sees it.
  final BytesBuilder _forwarded = BytesBuilder(copy: false);

  Uint8List get forwarded => _forwarded.toBytes();

  /// Added to the source port each rendezvous post is answered with, so a
  /// punch toward the answered port lands on nothing.
  int portShift = 0;

  /// The address every rendezvous post is answered with. A punch refuses
  /// loopback, so the default is a TEST-NET address that no test host routes.
  String observedAddress = '192.0.2.1';

  /// When set, every rendezvous post is answered with this port, so both
  /// sides of a punch dial the same listener.
  int? answerPort;

  /// Rendezvous posts received: a device's reflexive endpoint is one of them.
  int presencePosts = 0;

  static Future<_Relay> start() async {
    final relay = _Relay._(await HttpServer.bind('127.0.0.1', 0));
    relay._front = await TlsFront.start(relay._http.port);
    relay._http.listen(relay._handle);
    return relay;
  }

  late final TlsFront _front;

  Uri get url => _front.url;

  /// An environment that reaches this relay over https.
  Env env(FakeServer fake) =>
      Env(url, fake.client, false, null, _front.anchors);

  bool isListening(Uint8List token) =>
      _listening.containsKey(base64Url.encode(token).replaceAll('=', ''));

  Future<void> close() async {
    await _front.close();
    await _http.close(force: true);
  }

  Future<void> _handle(HttpRequest request) async {
    if (request.method == 'PUT') return _answerPresence(request);
    final token = request.uri.pathSegments.last;
    final socket = await WebSocketTransformer.upgrade(request);
    if (request.uri.queryParameters['role'] == 'listen') {
      _listening[token] = socket;
      return;
    }
    final listener = _listening.remove(token);
    if (listener == null) {
      await socket.close();
      return;
    }
    listener.listen((data) {
      _forwarded.add(data as List<int>);
      socket.add(data);
    }, onDone: socket.close);
    socket.listen((data) {
      _forwarded.add(data as List<int>);
      listener.add(data);
    }, onDone: listener.close);
  }

  /// Answers a rendezvous post as the server does: the caller's address and the
  /// source port it posted from, shifted by [portShift].
  Future<void> _answerPresence(HttpRequest request) async {
    presencePosts++;
    await request.drain<void>();
    final from = request.connectionInfo!;
    final answer = utf8.encode(
      jsonEncode({
        'expiresAt': 1,
        'observed': observedAddress,
        'observedPort':
            answerPort ?? _front.sourcePortOf(from.remotePort) + portShift,
      }),
    );
    request.response
      ..statusCode = HttpStatus.created
      ..headers.contentType = ContentType.json
      ..contentLength = answer.length
      ..add(answer);
    await request.response.close();
  }
}

/// Whether [needle] occurs in [haystack].
bool _contains(Uint8List haystack, List<int> needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    var j = 0;
    while (j < needle.length && haystack[i + j] == needle[j]) {
      j++;
    }
    if (j == needle.length) return true;
  }
  return false;
}

/// Waits until a listener is waiting on [token] at [relay].
Future<void> _untilListening(_Relay relay, Uint8List token) async {
  final until = DateTime.now().add(const Duration(seconds: 60));
  while (!relay.isListening(token)) {
    if (DateTime.now().isAfter(until)) fail('no relay listener came up');
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
}

FolderMode _folder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-relay-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

/// B joins A's peer pool over loopback, as a new device joins a pool.

/// A loopback port nothing listens on: bound, then released.
Future<String> _deadEndpoint() async {
  final l = await listenPeer('127.0.0.1', 0);
  final port = l.port;
  await l.close();
  return '127.0.0.1:$port';
}

void main() {
  late FakeServer fake;
  late _Relay relay;
  late Env env;
  late TestDevice a;
  late TestDevice b;

  setUp(() async {
    relay = await _Relay.start();
    addTearDown(relay.close);
    fake = FakeServer()..relay = true;
    env = relay.env(fake);
    a = await TestDevice.create(env, 'A', deviceFolder: _folder());
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    b = await TestDevice.create(
      env,
      'B',
      peerHosts: const ['127.0.0.1'],
      deviceFolder: _folder(),
    );
    await pairDevices(a, b);
  });

  test('a dial falls through to the relay when the direct address '
      'does not answer', () async {
    final serveB = await b.sync.servePeers(
      adapter: b.adapter,
      host: '127.0.0.1',
    );
    addTearDown(serveB.close);
    await _untilListening(relay, serveB.relayToken);

    final round = PresenceRound(
      observed: null,
      peers: {
        b.sync.device.id: [await _deadEndpoint()],
      },
      dropped: const [],
      relays: {b.sync.device.id: serveB.relayToken},
    );
    final outcomes = await a.sync.dialPeers(round, a.adapter, ownEndpoint: '');
    expect(outcomes.single.error, isNull);
    expect(outcomes.single.report, isNotNull);
  });

  test(
    'the relay forwards TLS only: no device id or endpoint in the clear',
    () async {
      final serveB = await b.sync.servePeers(
        adapter: b.adapter,
        host: '127.0.0.1',
      );
      addTearDown(serveB.close);
      await _untilListening(relay, serveB.relayToken);

      final round = PresenceRound(
        observed: null,
        peers: {
          b.sync.device.id: [await _deadEndpoint()],
        },
        dropped: const [],
        relays: {b.sync.device.id: serveB.relayToken},
      );
      const ownEndpoint = 'relay-check.example:4321';
      final outcomes = await a.sync.dialPeers(
        round,
        a.adapter,
        ownEndpoint: ownEndpoint,
      );
      expect(outcomes.single.report, isNotNull);

      final carried = relay.forwarded;
      expect(carried, isNotEmpty);
      // The first bytes the dialer sends are a TLS handshake record.
      expect(carried.first, 0x16);
      for (final clear in [a.sync.device.id, b.sync.device.id, ownEndpoint]) {
        expect(_contains(carried, utf8.encode(clear)), isFalse, reason: clear);
      }
    },
  );

  test('a relayed exchange stays on the relay when no punch lands', () async {
    relay.portShift = 1;
    final serveB = await b.sync.servePeers(
      adapter: b.adapter,
      host: '127.0.0.1',
    );
    addTearDown(serveB.close);
    await _untilListening(relay, serveB.relayToken);

    final round = PresenceRound(
      observed: null,
      peers: {
        b.sync.device.id: [await _deadEndpoint()],
      },
      dropped: const [],
      relays: {b.sync.device.id: serveB.relayToken},
    );
    final clock = Stopwatch()..start();
    final outcomes = await a.sync.dialPeers(round, a.adapter, ownEndpoint: '');
    expect(outcomes.single.error, isNull);
    expect(outcomes.single.report, isNotNull);
    // Both sides posted for a reflexive endpoint, then waited out the window.
    expect(relay.presencePosts, greaterThanOrEqualTo(2));
    expect(clock.elapsed, greaterThanOrEqualTo(kPunchWindow ~/ 2));
  });

  test('a relayed sync after a failed punch skips the window', () async {
    relay.portShift = 1;
    final serveB = await b.sync.servePeers(
      adapter: b.adapter,
      host: '127.0.0.1',
    );
    addTearDown(serveB.close);
    await _untilListening(relay, serveB.relayToken);

    final round = PresenceRound(
      observed: null,
      peers: {
        b.sync.device.id: [await _deadEndpoint()],
      },
      dropped: const [],
      relays: {b.sync.device.id: serveB.relayToken},
    );
    // The first sync pays the window and records the failed punch.
    await a.sync.dialPeers(round, a.adapter, ownEndpoint: '');
    await _untilListening(relay, serveB.relayToken);

    final posts = relay.presencePosts;
    final outcomes = await a.sync.dialPeers(round, a.adapter, ownEndpoint: '');
    expect(outcomes.single.error, isNull);
    expect(outcomes.single.report, isNotNull);
    // Neither side posts a reflexive endpoint, so neither waits out the
    // window; a wall-clock bound would only measure machine load.
    expect(relay.presencePosts, posts);
  });

  test('a dead direct address with no relay token is not reached', () async {
    final round = PresenceRound(
      observed: null,
      peers: {
        b.sync.device.id: [await _deadEndpoint()],
      },
      dropped: const [],
    );
    final outcomes = await a.sync.dialPeers(round, a.adapter, ownEndpoint: '');
    expect(outcomes.single.error, isNotNull);
    expect(outcomes.single.report, isNull);
  });

  test('a relay token with no listener on it is refused, not paired', () async {
    final round = PresenceRound(
      observed: null,
      peers: {
        b.sync.device.id: [await _deadEndpoint()],
      },
      dropped: const [],
      relays: {b.sync.device.id: Uint8List.fromList(List.filled(32, 4))},
    );
    final outcomes = await a.sync.dialPeers(round, a.adapter, ownEndpoint: '');
    expect(outcomes.single.error, isNotNull);
  });

  PresenceRound relayedRound(TestDevice to, Uint8List token) => PresenceRound(
    observed: null,
    peers: {
      to.sync.device.id: ['127.0.0.1:1'],
    },
    dropped: const [],
    relays: {to.sync.device.id: token},
  );

  test('a punch toward an address nothing answers leaves the exchange on the '
      'relay', () async {
    final serveB = await b.sync.servePeers(
      adapter: b.adapter,
      host: '127.0.0.1',
    );
    addTearDown(serveB.close);
    await _untilListening(relay, serveB.relayToken);

    final outcomes = await a.sync.dialPeers(
      relayedRound(b, serveB.relayToken),
      a.adapter,
      ownEndpoint: '',
    );
    expect(outcomes.single.error, isNull);
    expect(outcomes.single.report, isNotNull);
    // The failure is remembered: the next sync skips the punch and its posts.
    await _untilListening(relay, serveB.relayToken);
    final posts = relay.presencePosts;
    await a.sync.dialPeers(
      relayedRound(b, serveB.relayToken),
      a.adapter,
      ownEndpoint: '',
    );
    expect(relay.presencePosts, posts);
  });

  group('a punch that reaches a listener which is not the peer', () {
    // A punched socket the far end never answers must not hold the exchange,
    // whichever side is the TLS client. The device ids decide the sides, so
    // each order is built from fixed seeds.
    for (final aIsClient in [true, false]) {
      test(
        'leaves the exchange on the relay, A ${aIsClient ? 'as client' : 'as acceptor'}',
        () async {
          final lan = await _lanAddress();
          if (lan == null) {
            markTestSkipped('no non-loopback IPv4 interface');
            return;
          }
          relay = await _Relay.start();
          addTearDown(relay.close);
          final fake = FakeServer()..relay = true;
          final env = relay.env(fake);
          final (a, b) = await _orderedPair(env, aIsClient: aIsClient);
          await a.sync.createPool(routes: const [PoolRoute.peers()]);
          await pairDevices(a, b);
          final c = await TestDevice.create(
            env,
            'C',
            deviceFolder: _folder(),
            peerHosts: const ['127.0.0.1'],
          );
          await pairDevices(a, c);
          final serveC = await c.sync.servePeers(adapter: c.adapter, host: lan);
          addTearDown(serveC.close);
          // Both sides' presences name C's listener, so the punch reaches C.
          relay
            ..observedAddress = lan
            ..answerPort = int.parse(serveC.endpoint.split(':').last);
          final serveB = await b.sync.servePeers(
            adapter: b.adapter,
            host: '127.0.0.1',
          );
          addTearDown(serveB.close);
          await _untilListening(relay, serveB.relayToken);

          // The timing of the punch cut is proved in first_flight_channel_test.dart
          // (boundPunchedChannel): a wall-clock bound here flakes under load.
          final outcomes = await a.sync.dialPeers(
            relayedRound(b, serveB.relayToken),
            a.adapter,
            ownEndpoint: '',
          );
          expect(outcomes.single.error, isNull);
          expect(outcomes.single.report, isNotNull);
        },
        timeout: const Timeout(Duration(seconds: 60)),
      );
    }

    test(
      'a punch whose socket a third member\'s TLS session lands on is '
      'refused after the handshake, and the exchange stays on the relay',
      () async {
        final lan = await _lanAddress();
        if (lan == null) {
          markTestSkipped('no non-loopback IPv4 interface');
          return;
        }
        relay = await _Relay.start();
        addTearDown(relay.close);
        final fake = FakeServer()..relay = true;
        final env = relay.env(fake);
        final (a, b) = await _orderedPair(env, aIsClient: false);
        await a.sync.createPool(routes: const [PoolRoute.peers()]);
        await pairDevices(a, b);
        final c = await TestDevice.create(
          env,
          'C',
          deviceFolder: _folder(),
          peerHosts: const ['127.0.0.1'],
        );
        await pairDevices(a, c);

        // C holds A's device key as the server it dials. The punch from A lands
        // on this listener, so A's TLS server admits C, not the peer B it expects.
        final aKey = a.sync.device.signPub;
        final cSeed =
            jsonDecode(
                  utf8.decode((await c.secrets.read('kodsync.notes.device'))!),
                )['signSeed']!
                as String;
        final cIdentity = TlsIdentity.fromSeed(unb64u(cSeed));
        final third = await ServerSocket.bind(InternetAddress.anyIPv4, 0);
        addTearDown(third.close);
        third.listen((socket) {
          unawaited(() async {
            try {
              final tls = await dialMemberTls(
                channelOf(socket),
                memberKey: aKey,
                identity: cIdentity,
              );
              await tls.close();
            } on Object {
              socket.destroy();
            }
          }());
        });

        final serveB = await b.sync.servePeers(
          adapter: b.adapter,
          host: '127.0.0.1',
        );
        addTearDown(serveB.close);
        relay
          ..observedAddress = lan
          ..answerPort = third.port;
        await _untilListening(relay, serveB.relayToken);

        final outcomes = await a.sync.dialPeers(
          relayedRound(b, serveB.relayToken),
          a.adapter,
          ownEndpoint: '',
        );
        expect(outcomes.single.error, isNull);
        expect(outcomes.single.report, isNotNull);
      },
      timeout: const Timeout(Duration(seconds: 60)),
    );
  });
}

/// A non-loopback IPv4 address of this host, so a punch may target it.
Future<String?> _lanAddress() async {
  final interfaces = await NetworkInterface.list(
    type: InternetAddressType.IPv4,
  );
  for (final i in interfaces) {
    for (final a in i.addresses) {
      if (!a.isLoopback && !a.isLinkLocal) return a.address;
    }
  }
  return null;
}

/// Two devices, A and B, whose ids order as [aIsClient] needs: A's punch is
/// the TLS client when A's id is the lower one. The seeds fix the ids.
Future<(TestDevice, TestDevice)> _orderedPair(
  Env env, {
  required bool aIsClient,
}) async {
  for (var seed = 1; ; seed++) {
    final a = await TestDevice.create(
      env,
      'A',
      random: Random(seed),
      deviceFolder: _folder(),
    );
    final b = await TestDevice.create(
      env,
      'B',
      random: Random(seed + 1000),
      deviceFolder: _folder(),
      peerHosts: const ['127.0.0.1'],
    );
    final aLower = a.sync.device.id.compareTo(b.sync.device.id) < 0;
    if (aLower == aIsClient) return (a, b);
  }
}
