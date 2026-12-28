import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/codec.dart' show b64u, constantTimeEquals;
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/https_client.dart';
import 'package:kodsync/src/tls/relay.dart';
import 'package:kodsync/src/tls/openssl.dart' show TlsIntegrityFailure;
import 'package:test/test.dart';

import 'tls/support/peer_support.dart';
import 'tls/support/tls_support.dart';
import 'support/tls_front.dart';

/// A channel that serves fixed bytes to every read and records its close.
class _Scripted implements PeerChannel {
  _Scripted(List<int> incoming) : _incoming = List.of(incoming);

  final List<int> _incoming;
  bool closed = false;

  @override
  Future<void> write(Uint8List bytes) async {}

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    if (_incoming.length < count) throw const PeerException('peer closed');
    final out = Uint8List.fromList(_incoming.sublist(0, count));
    _incoming.removeRange(0, count);
    return out;
  }

  @override
  Future<void> close() async => closed = true;
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('sockets', () {
    test('a dial that does not connect in time is a PeerException', () async {
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      await expectLater(
        dialPeer(
          '127.0.0.1',
          listener.port,
          timeout: Duration.zero,
          allowLoopback: true,
        ),
        throwsA(
          isA<PeerException>().having(
            (e) => e.message,
            'message',
            'connect timed out',
          ),
        ),
      );
    });

    test('a relay that never upgrades the socket times out', () async {
      final silent = await ServerSocket.bind('127.0.0.1', 0);
      addTearDown(silent.close);
      silent.listen((_) {});
      await expectLater(
        dialRelay(
          Uri.parse('https://127.0.0.1:${silent.port}'),
          Uint8List(32),
          timeout: const Duration(milliseconds: 200),
          allowLoopback: true,
        ),
        throwsA(isA<PeerException>()),
      );
    });

    test('a relay path carries the token and the dial role', () async {
      final http = await HttpServer.bind('127.0.0.1', 0);
      addTearDown(() => http.close(force: true));
      final front = await TlsFront.start(http.port);
      addTearDown(front.close);
      final target = Completer<String>();
      http.listen((request) {
        target.complete(request.uri.toString());
        request.response.statusCode = HttpStatus.badRequest;
        request.response.close();
      });
      final token = Uint8List(32);
      await dialRelay(
        front.url,
        token,
        anchorsPem: front.anchors,
        allowLoopback: true,
      ).then<void>((_) {}, onError: (Object _) {});
      expect(await target.future, '/v1/relay/${b64u(token)}?role=dial');
    });

    test('an https request starts a TLS handshake', () async {
      final tcp = await ServerSocket.bind('127.0.0.1', 0);
      addTearDown(tcp.close);
      final first = Completer<int>();
      tcp.listen((socket) {
        socket.listen((chunk) {
          if (!first.isCompleted) first.complete(chunk.first);
          socket.destroy();
        });
      });
      await expectLater(
        ProfileHttpClient(
          timeout: const Duration(seconds: 2),
          allowLoopback: true,
        ).get(Uri.parse('https://127.0.0.1:${tcp.port}/v1/rendezvous/x')),
        throwsA(isA<Object>()),
      );
      // 0x16 is a TLS handshake record; a plain request would start with 'G'.
      expect(await first.future, 0x16);
    });

    test('a server that never answers times out', () async {
      final tcp = await ServerSocket.bind('127.0.0.1', 0);
      addTearDown(tcp.close);
      tcp.listen((_) {});
      final front = await TlsFront.start(tcp.port);
      addTearDown(front.close);
      await expectLater(
        ProfileHttpClient(
          timeout: const Duration(seconds: 1),
          anchorsPem: front.anchors,
          allowLoopback: true,
        ).get(front.url.resolve('/v1/rendezvous/x')),
        throwsA(
          isA<PeerException>().having(
            (e) => e.message,
            'message',
            'peer timed out',
          ),
        ),
      );
    });

    test(
      'a TLS handshake that never completes times out',
      () async {
        final tcp = await ServerSocket.bind('127.0.0.1', 0);
        addTearDown(tcp.close);
        tcp.listen((_) {});
        await expectLater(
          ProfileHttpClient(
            timeout: const Duration(milliseconds: 200),
            allowLoopback: true,
          ).get(Uri.parse('https://127.0.0.1:${tcp.port}/v1/rendezvous/x')),
          throwsA(isA<PeerException>()),
        );
      },
      // The deadline is 200 ms; a stalled handshake must not outlive it.
      timeout: const Timeout(Duration(seconds: 5)),
      skip: openSslSkip,
    );

    test('an answer over the size cap is refused before its body is read', () async {
      final tcp = await ServerSocket.bind('127.0.0.1', 0);
      addTearDown(tcp.close);
      tcp.listen((socket) {
        socket.listen((_) {}, onError: (Object _) {});
        socket.done.catchError((Object _) {});
        socket.add(
          utf8.encode(
            'HTTP/1.1 200 OK\r\nContent-Length: ${kMaxRendezvousBytes + 1}\r\n\r\n',
          ),
        );
      });
      final front = await TlsFront.start(tcp.port);
      addTearDown(front.close);
      await expectLater(
        ProfileHttpClient(
          maxBodyBytes: kMaxRendezvousBytes,
          timeout: const Duration(seconds: 5),
          anchorsPem: front.anchors,
          allowLoopback: true,
        ).get(front.url.resolve('/v1/rendezvous/x')),
        throwsA(
          isA<PeerException>().having(
            (e) => e.message,
            'message',
            startsWith('response length'),
          ),
        ),
      );
    });
  });

  group('a member session', () {
    test('a dialer that pins another key is refused on both ends', () async {
      final dialer = deviceIdentity(51);
      final listened = deviceIdentity(52);
      final wrongKey = deviceIdentity(53).publicKey;
      final (a, b) = await tcpPair();
      final results = await Future.wait<Object?>([
        dialMemberTls(
          a,
          memberKey: wrongKey,
          identity: dialer,
          timeout: const Duration(seconds: 5),
        ).then<Object?>((_) => null, onError: (Object e) => e),
        acceptPeerTls(
          b,
          identity: listened,
          admit: (key) => constantTimeEquals(key, dialer.publicKey),
          timeout: const Duration(seconds: 5),
        ).then<Object?>((_) => null, onError: (Object e) => e),
      ]);
      expect(results[0], isA<TlsIntegrityFailure>());
      expect(results[1], isA<TlsIntegrityFailure>());
    }, skip: openSslSkip);

    test('a listener refuses a key that is not a member', () async {
      final dialer = deviceIdentity(54);
      final listened = deviceIdentity(55);
      final (a, b) = await tcpPair();
      final results = await Future.wait<Object?>([
        dialMemberTls(
          a,
          memberKey: listened.publicKey,
          identity: dialer,
          timeout: const Duration(seconds: 5),
        ).then<Object?>((_) => null, onError: (Object e) => e),
        acceptPeerTls(
          b,
          identity: listened,
          admit: (_) => false,
          timeout: const Duration(seconds: 5),
        ).then<Object?>((_) => null, onError: (Object e) => e),
      ]);
      // The dialer's client side may finish before the refusal arrives, so the
      // listener is the side that must refuse.
      expect(results[1], isA<TlsIntegrityFailure>());
    }, skip: openSslSkip);

    test('a peer that sends no TLS handshake is refused and closed', () async {
      final member = _Scripted(List.filled(64, 0x41));
      await expectLater(
        dialMemberTls(
          member,
          memberKey: deviceIdentity(56).publicKey,
          identity: deviceIdentity(57),
          timeout: const Duration(seconds: 2),
        ),
        throwsA(isA<TlsIntegrityFailure>()),
      );
      expect(member.closed, isTrue);
    }, skip: openSslSkip);
  });

  group('bounds', () {
    test(
      'a frame over the wire cap is refused before its body is read',
      () async {
        final channel = _Scripted([0xFF, 0xFF, 0xFF, 0xFF]);
        final session = PeerSession(channel, peerKey: Uint8List(0));
        await expectLater(
          session.receive(),
          throwsA(
            isA<PeerException>().having(
              (e) => e.message,
              'message',
              'frame too large',
            ),
          ),
        );
      },
    );

    test('an empty chunk that does not end the message is refused', () async {
      // One frame of one byte: a flag of 0 and nothing after it.
      final channel = _Scripted([0, 0, 0, 1, 0]);
      final session = PeerSession(channel, peerKey: Uint8List(0));
      await expectLater(
        session.receive(),
        throwsA(
          isA<PeerException>().having(
            (e) => e.message,
            'message',
            'malformed chunk',
          ),
        ),
      );
    });

    test('a message whose chunk flag is unknown is refused', () async {
      // One frame of two bytes: a flag of 2, then a byte.
      final channel = _Scripted([0, 0, 0, 2, 2, 9]);
      final session = PeerSession(channel, peerKey: Uint8List(0));
      await expectLater(
        session.receive(),
        throwsA(
          isA<PeerException>().having(
            (e) => e.message,
            'message',
            'malformed chunk',
          ),
        ),
      );
    });
  });

  group('punch targets', () {
    test('an address a punch may reach is a routable unicast address', () {
      expect(isPunchTarget('10.0.0.5'), isTrue);
      expect(isPunchTarget('203.0.113.7'), isTrue);
      expect(isPunchTarget('2001:db8::1'), isTrue);
    });

    test(
      'unspecified, loopback, link-local and multicast addresses are not',
      () {
        for (final host in [
          '0.0.0.0',
          '::',
          '127.0.0.1',
          '::1',
          '169.254.1.9',
          'fe80::1',
          '224.0.0.1',
          'ff02::1',
          'example.com',
        ]) {
          expect(isPunchTarget(host), isFalse, reason: host);
        }
      },
    );

    test('an IPv4-mapped IPv6 address is judged as the IPv4 it names', () {
      expect(isPunchTarget('::ffff:10.0.0.5'), isTrue);
      expect(isPunchTarget('::ffff:203.0.113.7'), isTrue);
      for (final host in [
        '::ffff:127.0.0.1',
        '::ffff:169.254.10.10',
        '::ffff:0.0.0.0',
      ]) {
        expect(isPunchTarget(host), isFalse, reason: host);
      }
    });

    test('a NAT64 or IPv4-compatible address is judged as the IPv4 it '
        'names', () {
      expect(isPunchTarget('64:ff9b::808:808'), isTrue);
      expect(isPunchTarget('::808:808'), isTrue);
      for (final host in [
        '64:ff9b::a9fe:a9fe',
        '64:ff9b::e000:1',
        '64:ff9b::0.0.0.0',
        '::a9fe:a9fe',
        '::e000:1',
        '::',
      ]) {
        expect(isPunchTarget(host), isFalse, reason: host);
      }
    });

    test('a dial refuses a NAT64 or IPv4-compatible link-local address before '
        'any packet', () async {
      for (final host in ['64:ff9b::a9fe:a9fe', '::a9fe:a9fe']) {
        await expectLater(
          dialPeer(host, 9, allowLoopback: true),
          throwsA(
            isA<PeerException>().having(
              (e) => e.message,
              'message',
              'not a peer address: $host',
            ),
          ),
        );
      }
    });
  });

  group('dialing peers', () {
    test('an unspecified, link-local or multicast host is refused before connecting', () async {
      final listener = await listenPeer('127.0.0.1', 0);
      addTearDown(listener.close);
      for (final host in [
        '0.0.0.0',
        '::ffff:0.0.0.0',
        '169.254.169.254',
        '::ffff:169.254.169.254',
        '224.0.0.1',
        // IPv4 forms the address parser does not read, which the resolver does.
        '0xa9.0xfe.0xa9.0xfe',
        '2852039166',
        '3758096385',
      ]) {
        await expectLater(
          dialPeer(host, listener.port, allowLoopback: true),
          throwsA(isA<PeerException>()),
          reason: host,
        );
        await expectLater(
          dialPeerFrom(host, listener.port, 0, allowLoopback: true),
          throwsA(isA<PeerException>()),
          reason: host,
        );
      }
    });

    test('a dial that finishes after its timeout closes its socket', () async {
      final server = await ServerSocket.bind('127.0.0.1', 0);
      addTearDown(server.close);
      final accepted = server.first;
      await expectLater(
        dialPeer(
          '127.0.0.1',
          server.port,
          timeout: Duration.zero,
          allowLoopback: true,
        ),
        throwsA(isA<PeerException>()),
      );
      final peer = await accepted.timeout(const Duration(seconds: 5));
      await peer.drain<void>().timeout(
        const Duration(seconds: 5),
        onTimeout: () => fail('the late socket stayed open'),
      );
    });
  });
}
