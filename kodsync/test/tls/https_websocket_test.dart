import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/https_client.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:kodsync/src/tls/websocket.dart';
import 'package:test/test.dart';

import 'support/tls_servers.dart';
import 'support/tls_support.dart';
import '../support/net.dart';
import '../support/tls_front.dart';

import 'package:kodsync/src/codec.dart';

const Duration _wait = Duration(seconds: 10);
const String _guid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/// Serves one TLS connection on [server] with [handler], then closes it.
Future<void> _serveOnce(
  ServerSocket server,
  TlsIdentity identity,
  Future<void> Function(TlsSession session, Socket raw) handler,
) async {
  final raw = await server.first;
  final session = await TlsSession.accept(
    channelOf(raw),
    identity: identity,
    timeout: _wait,
  );
  // Destroyed, not closed: the client may already have gone, and a close
  // would write to a socket the peer has ended.
  try {
    await handler(session, raw);
  } finally {
    raw.destroy();
  }
}

Future<ServerSocket> _listen() =>
    ServerSocket.bind(InternetAddress.loopbackIPv4, 0);

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('ProfileHttpClient', () {
    late TlsIdentity identity;
    late String pem;

    setUp(() {
      identity = TlsIdentity.fromSeed(seedOf(90), commonName: 'localhost');
      pem = certificatePemOf(identity);
    });
    tearDown(() => identity.close());

    test('reads a Content-Length body and the status', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        expect(await readRequestHead(session), contains('GET /x HTTP/1.1'));
        await session.write(
          Uint8List.fromList(
            'HTTP/1.1 201 Created\r\nContent-Length: 5\r\n'
                    'Content-Type: text/plain\r\n\r\nhello'
                .codeUnits,
          ),
        );
      });
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      final response = await client.get(
        Uri.parse('https://localhost:${server.port}/x'),
      );
      expect(response.statusCode, 201);
      expect(response.body, 'hello');
      expect(response.headers['content-type'], 'text/plain');
      await served;
    }, skip: openSslSkip);

    test('reads a chunked body', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        await readRequestHead(session);
        await session.write(
          Uint8List.fromList(
            'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
                    '5\r\nhello\r\n6\r\n world\r\n0\r\nX-End: 1\r\n\r\n'
                .codeUnits,
          ),
        );
      });
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      final response = await client.get(
        Uri.parse('https://localhost:${server.port}/'),
      );
      expect(response.body, 'hello world');
      await served;
    }, skip: openSslSkip);

    test('reads a body that runs to close_notify', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        await readRequestHead(session);
        await session.write(
          Uint8List.fromList(
            'HTTP/1.0 200 OK\r\nServer: test\r\n\r\nno length here'.codeUnits,
          ),
        );
        await session.close(); // close_notify ends the body
      });
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      final response = await client.get(
        Uri.parse('https://localhost:${server.port}/'),
      );
      expect(response.body, 'no length here');
      await served;
    }, skip: openSslSkip);

    test('refuses a body cut before close_notify', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, raw) async {
        await readRequestHead(session);
        await session.write(
          Uint8List.fromList('HTTP/1.0 200 OK\r\n\r\npartial'.codeUnits),
        );
        raw.destroy(); // a cut connection: no close_notify
      }).catchError((Object _) {});
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      await expectLater(
        client.get(Uri.parse('https://localhost:${server.port}/')),
        throwsA(isA<PeerException>()),
      );
      await served;
    }, skip: openSslSkip);

    test('sends the POST body with its length', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        final lines = await readRequestHead(session);
        expect(lines, contains('Content-Length: 4'));
        final body = await session.read(4, _wait);
        await session.write(
          Uint8List.fromList(
            'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n'.codeUnits + body,
          ),
        );
      });
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      final response = await client.post(
        Uri.parse('https://localhost:${server.port}/put'),
        body: 'data',
      );
      expect(response.body, 'data');
      await served;
    }, skip: openSslSkip);

    test('refuses a response over its body cap', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        await readRequestHead(session);
        await session.write(
          Uint8List.fromList(
            'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n123456789'.codeUnits,
          ),
        );
      });
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        maxBodyBytes: 4,
        allowLoopback: true,
      );
      addTearDown(client.close);
      await expectLater(
        client.get(Uri.parse('https://localhost:${server.port}/')),
        throwsA(isA<PeerException>()),
      );
      await served.catchError((Object _) {});
    }, skip: openSslSkip);

    test('refuses a certificate for another host name', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(
        server,
        identity,
        (_, _) async {},
      ).catchError((Object _) {});
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      // The certificate names localhost; the IP address does not match it.
      await expectLater(
        client.get(Uri.parse('https://127.0.0.1:${server.port}/')),
        throwsA(isA<TlsFailure>()),
      );
      await served;
    }, skip: openSslSkip);

    test(
      'a loopback origin is not dialed when the client refuses loopback',
      () async {
        final tcp = await _listen();
        addTearDown(tcp.close);
        var dialed = false;
        tcp.listen((socket) {
          dialed = true;
          socket.destroy();
        });
        // An origin a member supplied may not make this device connect to its own machine.
        final client = ProfileHttpClient(timeout: _wait, allowLoopback: false);
        addTearDown(client.close);
        await expectLater(
          client.get(Uri.parse('https://127.0.0.1:${tcp.port}/')),
          throwsA(isA<PeerException>()),
        );
        expect(dialed, isFalse, reason: 'refused before any connection');
      },
    );

    test('refuses plain http, loopback included', () async {
      final tcp = await _listen();
      addTearDown(tcp.close);
      var dialed = false;
      tcp.listen((socket) {
        dialed = true;
        socket.destroy();
      });
      final client = ProfileHttpClient(timeout: _wait, allowLoopback: true);
      addTearDown(client.close);
      for (final url in [
        'http://example.com/',
        'http://127.0.0.1:${tcp.port}/',
        'http://localhost:${tcp.port}/',
      ]) {
        await expectLater(
          client.get(Uri.parse(url)),
          throwsA(isA<TlsFailure>()),
          reason: url,
        );
      }
      expect(dialed, isFalse, reason: 'refused before any connection');
    });

    test('binds the source port for a punch', () async {
      final server = await _listen();
      addTearDown(server.close);
      final source = await freePort();
      int? seenPort;
      final served = _serveOnce(server, identity, (session, raw) async {
        seenPort = raw.remotePort;
        await readRequestHead(session);
        await session.write(
          Uint8List.fromList(
            'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'.codeUnits,
          ),
        );
      });
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        sourcePort: source,
        timeout: _wait,
        allowLoopback: true,
      );
      addTearDown(client.close);
      await client.get(Uri.parse('https://localhost:${server.port}/'));
      await served;
      expect(seenPort, source);
    }, skip: openSslSkip);

    Future<Object?> chunkedAnswer(String wire) async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((socket) async {
        final head = StringBuffer();
        await for (final chunk in socket) {
          head.write(utf8.decode(chunk, allowMalformed: true));
          if (head.toString().contains('\r\n\r\n')) break;
        }
        socket.add(utf8.encode(wire));
        await socket.close();
      });
      final front = await TlsFront.start(server.port);
      addTearDown(front.close);
      try {
        final response = await ProfileHttpClient(
          anchorsPem: front.anchors,
          allowLoopback: true,
        ).get(front.url.resolve('/x'));
        return response.bodyBytes;
      } on Object catch (e) {
        return e;
      }
    }

    test('a chunk not followed by CRLF is refused', () async {
      final answer = await chunkedAnswer(
        'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
        '3\r\nabcXY0\r\n\r\n',
      );
      expect(
        answer,
        isA<PeerException>().having(
          (e) => e.message,
          'message',
          'malformed chunk',
        ),
      );
    });

    test('endless trailer fields are refused at the count cap', () async {
      final trailers = List.filled(kMaxTrailerLines + 5, 'X: y\r\n').join();
      final answer = await chunkedAnswer(
        'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
        '0\r\n$trailers\r\n',
      );
      expect(
        answer,
        isA<PeerException>().having(
          (e) => e.message,
          'message',
          'response trailers are too large',
        ),
      );
    });

    test(
      'a chunk size that overflows the body cap is refused unread',
      () async {
        final answer = await chunkedAnswer(
          'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
          '1\r\nX\r\n7fffffffffffffff\r\n',
        );
        expect(
          answer,
          isA<PeerException>().having(
            (e) => e.message,
            'message',
            'response body is too large',
          ),
        );
      },
    );

    test('an interim 100 answer is read past to the final one', () async {
      final answer = await chunkedAnswer(
        'HTTP/1.1 100 Continue\r\n\r\n'
        'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok',
      );
      expect(answer, utf8.encode('ok'));
    });

    test('header bytes, not characters, count against the head cap', () async {
      // Each line holds 1000 characters of 3 bytes: 3000 bytes, 40 lines.
      final lines = [
        for (var i = 0; i < 40; i++) 'X-$i: ${'\u20ac' * 1000}\r\n',
      ].join();
      final answer = await chunkedAnswer(
        'HTTP/1.1 200 OK\r\n${lines}Content-Length: 0\r\n\r\n',
      );
      expect(
        answer,
        isA<PeerException>().having(
          (e) => e.message,
          'message',
          'HTTP line too long',
        ),
      );
    });

    test(
      'a HEAD answer has no body, even one that names a chunked body',
      () async {
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        server.listen((socket) async {
          // Read the request head, then answer with headers only, as HEAD does.
          final head = StringBuffer();
          await for (final chunk in socket) {
            head.write(utf8.decode(chunk, allowMalformed: true));
            if (head.toString().contains('\r\n\r\n')) break;
          }
          socket.add(
            utf8.encode(
              'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n'
              'Connection: close\r\n\r\n',
            ),
          );
          await socket.close();
        });
        final front = await TlsFront.start(server.port);
        addTearDown(front.close);
        final response = await ProfileHttpClient(
          anchorsPem: front.anchors,
          allowLoopback: true,
        ).head(front.url.resolve('/x'));
        expect(response.statusCode, 200);
        expect(response.bodyBytes, isEmpty);
      },
    );
  });

  group('WebSocketChannel frames', () {
    /// Serves [frames] raw after the upgrade, then reads [count] bytes.
    Future<Object> framesAnswer(List<List<int>> frames, int count) async {
      final server = await _listen();
      addTearDown(server.close);
      server.listen((socket) async {
        final head = StringBuffer();
        await for (final chunk in socket) {
          head.write(utf8.decode(chunk, allowMalformed: true));
          if (head.toString().contains('\r\n\r\n')) break;
        }
        final key = RegExp(r'Sec-WebSocket-Key: (\S+)')
            .firstMatch(head.toString())!
            .group(1)!;
        final accept = base64.encode(sha1Sync(utf8.encode('$key$_guid')));
        socket.add(
          utf8.encode(
            'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
            'Connection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n',
          ),
        );
        for (final frame in frames) {
          socket.add(frame);
        }
        await socket.flush();
      });
      final transport = await dialPeer(
        '127.0.0.1',
        server.port,
        allowLoopback: true,
      );
      final channel = await WebSocketChannel.connect(
        transport,
        host: '127.0.0.1',
        path: '/',
        timeout: _wait,
      );
      addTearDown(channel.close);
      try {
        return await channel.read(count, _wait);
      } on Object catch (e) {
        return e;
      }
    }

    test('a frame with a reserved bit set is refused', () async {
      final answer = await framesAnswer([
        [0xc2, 0x02, 0x61, 0x62],
      ], 2);
      expect(answer, isA<PeerException>());
    });

    test('a continuation with no message open is refused', () async {
      final answer = await framesAnswer([
        [0x80, 0x01, 0x61],
      ], 1);
      expect(answer, isA<PeerException>());
    });

    test('a new message inside an open fragmented one is refused', () async {
      final answer = await framesAnswer([
        [0x02, 0x01, 0x61],
        [0x82, 0x01, 0x62],
      ], 2);
      expect(answer, isA<PeerException>());
    });

    test('fragments are joined into one message', () async {
      final answer = await framesAnswer([
        [0x02, 0x01, 0x61],
        [0x00, 0x01, 0x62],
        [0x80, 0x01, 0x63],
      ], 3);
      expect(answer, utf8.encode('abc'));
    });
  });

  group('WebSocketChannel', () {
    late TlsIdentity identity;
    late String pem;

    setUp(() {
      identity = TlsIdentity.fromSeed(seedOf(95), commonName: 'localhost');
      pem = certificatePemOf(identity);
    });
    tearDown(() => identity.close());

    test('echoes binary frames through a minimal server', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        final frames = await upgradeWebSocket(session);
        final msg = await frames.read(5, _wait);
        await frames.write(msg);
        final big = await frames.read(200000, _wait);
        await frames.write(big);
        await frames.read(1, _wait).catchError((Object _) => Uint8List(0));
      });
      final tls = await TlsSession.connectChain(
        await _dial(server.port),
        hostname: 'localhost',
        anchorsPem: [pem],
        timeout: _wait,
      );
      final ws = await WebSocketChannel.connect(
        tls,
        host: 'localhost',
        path: '/relay/token',
        timeout: _wait,
      );
      await ws.write(Uint8List.fromList('hello'.codeUnits));
      expect(await ws.read(5, _wait), 'hello'.codeUnits);

      final big = Uint8List.fromList(
        List.generate(200000, (i) => i * 7 & 0xff),
      );
      await ws.write(big);
      expect(await ws.read(big.length, _wait), big);
      await ws.close();
      await served;
    }, skip: openSslSkip);

    test('answers a server ping with a pong', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        final frames = await upgradeWebSocket(session);
        await frames.ping(Uint8List.fromList('p1'.codeUnits));
        await frames.write(Uint8List.fromList('ok'.codeUnits));
        await frames.read(1, _wait).catchError((Object _) => Uint8List(0));
        expect(frames.pongs, [Uint8List.fromList('p1'.codeUnits)]);
      });
      final tls = await TlsSession.connectChain(
        await _dial(server.port),
        hostname: 'localhost',
        anchorsPem: [pem],
        timeout: _wait,
      );
      final ws = await WebSocketChannel.connect(
        tls,
        host: 'localhost',
        path: '/',
        timeout: _wait,
      );
      expect(await ws.read(2, _wait), 'ok'.codeUnits);
      await ws.close();
      await served;
    }, skip: openSslSkip);

    test('refuses an upgrade the server does not accept', () async {
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        await readRequestHead(session);
        await session.write(
          Uint8List.fromList('HTTP/1.1 403 Forbidden\r\n\r\n'.codeUnits),
        );
      });
      final tls = await TlsSession.connectChain(
        await _dial(server.port),
        hostname: 'localhost',
        anchorsPem: [pem],
        timeout: _wait,
      );
      await expectLater(
        WebSocketChannel.connect(
          tls,
          host: 'localhost',
          path: '/',
          timeout: _wait,
        ),
        throwsA(isA<PeerException>()),
      );
      await served;
    }, skip: openSslSkip);

    test('carries a peer TLS session inside the WebSocket', () async {
      final peer = TlsIdentity.fromSeed(seedOf(96));
      addTearDown(peer.close);
      final server = await _listen();
      addTearDown(server.close);
      final served = _serveOnce(server, identity, (session, _) async {
        final frames = await upgradeWebSocket(session);
        final inner = await TlsSession.accept(
          frames,
          identity: peer,
          timeout: _wait,
        );
        expect(await inner.read(4, _wait), 'data'.codeUnits);
        await inner.write(Uint8List.fromList('back'.codeUnits));
        // The client ends first; its close_notify is the last word.
        expect(await inner.readSome(_wait), isNull);
      });
      final outer = await TlsSession.connectChain(
        await _dial(server.port),
        hostname: 'localhost',
        anchorsPem: [pem],
        timeout: _wait,
      );
      final ws = await WebSocketChannel.connect(
        outer,
        host: 'localhost',
        path: '/relay',
        timeout: _wait,
      );
      final inner = await TlsSession.connectPinned(
        ws,
        pin: (key) => constantTimeEquals(key, peer.publicKey),
        timeout: _wait,
      );
      await inner.write(Uint8List.fromList('data'.codeUnits));
      expect(await inner.read(4, _wait), 'back'.codeUnits);
      await inner.close();
      await served;
    }, skip: openSslSkip);
  });
}

Future<PeerChannel> _dial(int port) async =>
    channelOf(await Socket.connect(InternetAddress.loopbackIPv4, port));
