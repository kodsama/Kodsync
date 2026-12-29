import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart'
    show KodsyncPeerSteps, kInboundHandshakeMax;
import 'package:kodsync/src/codec.dart' show unb64u;
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

FolderMode _folder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-round-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

/// An address that takes the connection and never says a word, as a device
/// that stopped while its socket stayed open does.
Future<String> _silent() async {
  final held = <Socket>[];
  final server = await ServerSocket.bind('127.0.0.1', 0);
  server.listen(held.add);
  addTearDown(() async {
    for (final s in held) {
      s.destroy();
    }
    await server.close();
  });
  return '127.0.0.1:${server.port}';
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  late Env env;
  late TestDevice a;
  late TestDevice b;
  late TestDevice c;
  late PeerServer serveA;

  PresenceRound roundOfA() => PresenceRound(
    observed: null,
    peers: {
      a.sync.device.id: [serveA.endpoint],
    },
    dropped: const [],
  );

  setUp(() async {
    final fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
    Future<TestDevice> device(String name) => TestDevice.create(
      env,
      name,
      deviceFolder: _folder(),
      peerHosts: const ['127.0.0.1'],
    );
    a = await device('A');
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    b = await device('B');
    await pairDevices(a, b);
    c = await device('C');
    await pairDevices(a, c);
    serveA = await a.sync.servePeers(adapter: a.adapter, host: '127.0.0.1');
    addTearDown(serveA.close);
    // B joined before C, so it learns C from A.
    await b.sync.dialPeers(roundOfA(), b.adapter, ownEndpoint: '');
    expect(
      (await b.sync.status()).members.map((m) => m.id),
      contains(c.sync.device.id),
    );
  });

  test('a member removed by an earlier exchange of the round is not dialed '
      'after it', () async {
    await a.sync.removeDevice(c.sync.device.id);

    final outcomes = await b.sync.dialPeers(
      roundOfA(),
      b.adapter,
      ownEndpoint: '',
      remembered: {
        c.sync.device.id: [await _silent()],
      },
    );
    expect(outcomes.map((o) => o.deviceId), [a.sync.device.id]);
    expect(outcomes.single.error, isNull);
  });

  test('a removed member that posts a presence takes no dial slot from a '
      'member', () async {
    await a.sync.removeDevice(c.sync.device.id);
    await b.sync.dialPeers(roundOfA(), b.adapter, ownEndpoint: '');

    final outcomes = await b.sync.dialPeers(
      PresenceRound(
        observed: null,
        peers: {
          c.sync.device.id: [await _silent()],
        },
        dropped: const [],
      ),
      b.adapter,
      ownEndpoint: '',
      remembered: {
        a.sync.device.id: [serveA.endpoint],
      },
      cap: 1,
    );
    expect(outcomes.map((o) => o.deviceId), [a.sync.device.id]);
  });

  test('an address that takes the connection and says nothing holds the '
      'dial no longer than a listener would wait for the handshake', () async {
    final watch = Stopwatch()..start();
    final outcomes = await b.sync.dialPeers(
      const PresenceRound(observed: null, peers: {}, dropped: []),
      b.adapter,
      ownEndpoint: '',
      remembered: {
        c.sync.device.id: [await _silent()],
      },
    );
    expect(outcomes.single.error, isNotNull);
    expect(watch.elapsed, lessThan(kPeerTimeout));
    expect(watch.elapsed, greaterThanOrEqualTo(kInboundHandshakeMax));
  });

  test('an exchange that breaks once its session is open is not run again on '
      "the member's other addresses", () async {
    // A member that completes the handshake as A, then breaks the exchange.
    final stored = jsonDecode(
      utf8.decode((await a.secrets.read('kodsync.notes.device'))!),
    ) as Map;
    final identity = TlsIdentity.fromSeed(unb64u(stored['signSeed'] as String));
    addTearDown(identity.close);
    var opened = 0;
    Future<String> hostile() async {
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      listener.connections.listen((channel) async {
        try {
          final tls = await acceptPeerTls(
            channel,
            identity: identity,
            admit: (_) => true,
          );
          opened++;
          final session = PeerSession(tls, peerKey: tls.peerPublicKey);
          await session.send(Uint8List.fromList([0xff]));
          await session.close();
        } on Object {
          await channel.close();
        }
      });
      return '127.0.0.1:${listener.port}';
    }

    final outcomes = await b.sync.dialPeers(
      PresenceRound(
        observed: null,
        peers: {
          a.sync.device.id: [await hostile(), await hostile()],
        },
        dropped: const [],
      ),
      b.adapter,
      ownEndpoint: '',
    );
    expect(outcomes.single.error, isNotNull);
    expect(opened, 1);
  });
}
