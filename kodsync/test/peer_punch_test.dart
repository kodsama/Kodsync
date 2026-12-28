import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/codec.dart' show constantTimeEquals;
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/https_client.dart';
import 'package:test/test.dart';

import 'tls/support/peer_support.dart';
import 'tls/support/tls_support.dart';
import 'support/net.dart';
import 'support/tls_front.dart';

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  test('a presence posted from a source port is answered with that port as observed', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    final front = await TlsFront.start(server.port);
    addTearDown(front.close);
    server.listen((request) async {
      await request.drain<void>();
      final from = request.connectionInfo!;
      final answer = utf8.encode(
        jsonEncode({
          'expiresAt': 1,
          'observed': from.remoteAddress.address,
          'observedPort': front.sourcePortOf(from.remotePort),
        }),
      );
      request.response
        ..statusCode = HttpStatus.created
        ..headers.contentType = ContentType.json
        ..contentLength = answer.length
        ..add(answer);
      await request.response.close();
    });
    final source = await freePort();
    final api = SyncApi(
      front.url,
      client: ProfileHttpClient(
        sourcePort: source,
        anchorsPem: front.anchors,
        allowLoopback: true,
      ),
    );
    final topic = Uint8List.fromList(List<int>.filled(32, 7));

    final put = await api.putPresence(topic, Uint8List.fromList([1, 2, 3]));

    expect(put.observed, '127.0.0.1');
    expect(put.observedPort, source);
  });

  // A loopback simultaneous open depends on scheduling, and refused attempts
  // can hold the port, so the punch dial is proven against a listener instead:
  // the peer must see the connection arrive from the chosen source port.
  test('a punch dial leaves from its source port and carries bytes', () async {
    final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(listener.close);
    final arrived = listener.first;
    final source = await freePort();

    final left = await dialPeerFrom(
      '127.0.0.1',
      listener.port,
      source,
      allowLoopback: true,
    );
    addTearDown(left.close);
    final right = await arrived;
    addTearDown(right.destroy);

    expect(right.remotePort, source);
    await left.write(Uint8List.fromList([1, 2, 3]));
    expect(await right.first, [1, 2, 3]);
  });

  test('a punched socket carries the mutual TLS member session', () async {
    final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(listener.close);
    final arrived = listener.first;
    final source = await freePort();
    final dialer = deviceIdentity(41);
    final listened = deviceIdentity(42);

    final left = await dialPeerFrom(
      '127.0.0.1',
      listener.port,
      source,
      allowLoopback: true,
    );
    final right = await arrived;
    addTearDown(right.destroy);

    final results = await Future.wait<PeerSession>([
      dialMemberTls(left, memberKey: listened.publicKey, identity: dialer).then(
        (tls) => PeerSession(
          tls,
          peerKey: tls.peerPublicKey,
          peerDeviceId: 'listened',
        ),
      ),
      acceptPeerTls(
        channelOf(right),
        identity: listened,
        admit: (key) => constantTimeEquals(key, dialer.publicKey),
      ).then(
        (tls) => PeerSession(
          tls,
          peerKey: tls.peerPublicKey,
          peerDeviceId: 'dialer',
        ),
      ),
    ]);
    await results[0].send(Uint8List.fromList([5, 6]));
    expect(await results[1].receive(), [5, 6]);
    expect(results[1].peerKey, dialer.publicKey);
  }, skip: openSslSkip);
}
