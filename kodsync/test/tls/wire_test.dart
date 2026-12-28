import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/https_client.dart';
import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/tls/websocket.dart';
import 'package:test/test.dart';

import '../support/tls_front.dart';

const String _guid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/// Reads one request head from [socket] and returns it as text.
Future<String> _readHead(Socket socket) async {
  final head = StringBuffer();
  await for (final chunk in socket) {
    head.write(utf8.decode(chunk, allowMalformed: true));
    if (head.toString().contains('\r\n\r\n')) break;
  }
  return head.toString();
}

/// Answers a WebSocket upgrade for the request [head] on [socket].
void _accept(Socket socket, String head) {
  final key = RegExp(r'Sec-WebSocket-Key: (.*)\r\n')
      .firstMatch(head)!
      .group(1)!
      .trim();
  final accept = base64.encode(sha1Sync(utf8.encode('$key$_guid')));
  socket.add(
    utf8.encode(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
      'Connection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n',
    ),
  );
}

void main() {
  // The accept key is hashed through libcrypto, so the library must be loaded.

  group('the platform library names', () {
    test('macOS, Windows, Android and other systems each name their own', () {
      expect(defaultLibraryName('ssl', 'macos'), 'libssl.4.dylib');
      expect(defaultLibraryName('crypto', 'macos'), 'libcrypto.4.dylib');
      expect(defaultLibraryName('ssl', 'windows'), 'libssl-4-x64.dll');
      expect(defaultLibraryName('crypto', 'windows'), 'libcrypto-4-x64.dll');
      expect(defaultLibraryName('ssl', 'android'), 'libssl.so');
      expect(defaultLibraryName('crypto', 'linux'), 'libcrypto.so.4');
    });
  });

  group('the HTTP request head', () {
    test('a caller Content-Length is replaced, not sent twice', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final heads = <String>[];
      server.listen((socket) async {
        final head = await _readHead(socket);
        heads.add(head);
        socket.add(utf8.encode('HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'));
        await socket.close();
      });
      final front = await TlsFront.start(server.port);
      addTearDown(front.close);
      final request = http.Request('POST', front.url.resolve('/x'))
        ..headers['content-length'] = '999'
        ..body = 'hi';
      await ProfileHttpClient(
        anchorsPem: front.anchors,
        allowLoopback: true,
      ).send(request);
      final lengths = RegExp(
        r'content-length: (\d+)',
        caseSensitive: false,
      ).allMatches(heads.single).map((m) => m.group(1)).toList();
      expect(lengths, ['2']);
    });
  });

  group('an event stream', () {
    test('delivers each event as it arrives, before the body ends', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      final firstSeen = Completer<void>();
      server.listen((socket) async {
        await _readHead(socket);
        socket.add(
          utf8.encode(
            'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
            'Transfer-Encoding: chunked\r\n\r\n9\r\ndata: a\n\n\r\n',
          ),
        );
        await socket.flush();
        await firstSeen.future;
        socket.add(utf8.encode('9\r\ndata: b\n\n\r\n0\r\n\r\n'));
        await socket.close();
      });
      final front = await TlsFront.start(server.port);
      addTearDown(front.close);
      final response = await ProfileHttpClient(
        anchorsPem: front.anchors,
        allowLoopback: true,
      ).send(http.Request('GET', front.url.resolve('/e')));
      final events = <String>[];
      await for (final text in response.stream.transform(utf8.decoder)) {
        events.add(text);
        if (events.length == 1) firstSeen.complete();
      }
      expect(events, ['data: a\n\n', 'data: b\n\n']);
    });
  });

  group('a header with a line break', () {
    test(
      'is refused before anything is sent, so no header is injected',
      () async {
        final request = http.Request('GET', Uri.parse('https://127.0.0.1:9/x'))
          ..headers['X-Token'] = 'a\r\nInjected: yes';
        await expectLater(
          ProfileHttpClient(allowLoopback: true).send(request),
          throwsA(isA<ArgumentError>()),
        );
      },
    );
  });

  group('a WebSocket', () {
    test(
      'a frame with an opcode the protocol does not use is refused',
      () async {
        final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(server.close);
        server.listen((socket) async {
          final head = await _readHead(socket);
          _accept(socket, head);
          // FIN set, opcode 0x3 (reserved), unmasked, empty payload.
          socket.add([0x83, 0x00]);
          await socket.flush();
        });
        final tcp = await dialPeer(
          '127.0.0.1',
          server.port,
          allowLoopback: true,
        );
        final channel = await WebSocketChannel.connect(
          tcp,
          host: '127.0.0.1',
          path: '/v1/relay',
        );
        await expectLater(
          channel.read(1, const Duration(seconds: 5)),
          throwsA(
            isA<PeerException>().having(
              (e) => e.message,
              'message',
              'unsupported websocket opcode 3',
            ),
          ),
        );
      },
    );
  });

  group('the Host header', () {
    test('names a host by its name, with the port when one is given', () {
      expect(
        hostHeader(Uri.parse('https://sync.example.com')),
        'sync.example.com',
      );
      expect(
        hostHeader(Uri.parse('https://sync.example.com:8443/v1')),
        'sync.example.com:8443',
      );
    });

    test(
      'brackets an IPv6 literal, so its colons stay apart from the port',
      () {
        expect(hostHeader(Uri.parse('https://[::1]')), '[::1]');
        expect(
          hostHeader(Uri.parse('https://[2001:db8::7]:8443')),
          '[2001:db8::7]:8443',
        );
      },
    );
  });
}
