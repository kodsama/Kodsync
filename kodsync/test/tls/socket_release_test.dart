import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/https_client.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:test/test.dart';

import '../support/net.dart';
import 'support/tls_servers.dart';
import 'support/tls_support.dart';

/// Requests per case. Each opens one socket, and each must release it.
const int _requests = 3;

const Duration _wait = Duration(seconds: 5);

Uint8List _bytes(String text) => Uint8List.fromList(text.codeUnits);

typedef _Serve = Future<void> Function(TlsSession session, Socket raw);
typedef _Call = Future<void> Function(ProfileHttpClient client, Uri url);

/// One way a request can end: what the server does, what the caller does with
/// the client, and the client's own limits for it.
final class _Case {
  const _Case(
    this.serve,
    this.call, {
    this.timeout = _wait,
    this.maxBodyBytes = kDefaultMaxHttpBodyBytes,
  });

  final _Serve serve;
  final _Call call;
  final Duration timeout;
  final int maxBodyBytes;
}

/// Answers each connection with a handler, then destroys its socket, as the
/// server does after an answer that asked for `Connection: close`.
final class _Server {
  _Server._(this._socket);

  final ServerSocket _socket;
  final List<Future<void>> _served = [];

  static Future<_Server> start(TlsIdentity identity, _Serve serve) async {
    final server = _Server._(
      await ServerSocket.bind(InternetAddress.loopbackIPv4, 0),
    );
    server._socket.listen((raw) {
      server._served.add(() async {
        try {
          final session = await TlsSession.accept(
            channelOf(raw),
            identity: identity,
            timeout: _wait,
          );
          await serve(session, raw);
        } on Object {
          // A client that went away is not this test's failure.
        } finally {
          raw.destroy();
        }
      }());
    });
    return server;
  }

  Uri get url => Uri.parse('https://localhost:${_socket.port}/x');

  Future<void> close() async {
    await _socket.close();
    await Future.wait(_served);
  }
}

Future<void> _answer(
  TlsSession session,
  String head, [
  String body = '',
]) async {
  await readRequestHead(session);
  await session.write(_bytes('$head\r\n\r\n$body'));
}

void main() {
  group('a closed socket is released', () {
    test('by a close after the peer closed first', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((socket) async {
        socket.add([1, 2, 3, 4]);
        await socket.flush();
        socket.destroy();
      });
      await expectSocketsReleased(() async {
        for (var i = 0; i < _requests; i++) {
          final channel = await dialPeer(
            '127.0.0.1',
            server.port,
            allowLoopback: true,
          );
          await channel.read(4, _wait);
          // Long enough for the peer's end to reach this socket.
          await Future<void>.delayed(const Duration(milliseconds: 50));
          await channel.close();
        }
      }, sockets: _requests);
    });

    test('by a close before anything was read', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((socket) => socket.destroy());
      await expectSocketsReleased(() async {
        for (var i = 0; i < _requests; i++) {
          await (await dialPeer(
            '127.0.0.1',
            server.port,
            allowLoopback: true,
          )).close();
        }
      }, sockets: _requests);
    });
  });

  group('ProfileHttpClient', () {
    late TlsIdentity identity;
    late String pem;

    setUpAll(() {
      if (openSslSkip == null) loadOpenSsl();
    });
    setUp(() {
      identity = TlsIdentity.fromSeed(seedOf(91), commonName: 'localhost');
      pem = certificatePemOf(identity);
    });
    tearDown(() => identity.close());

    ProfileHttpClient clientOf({
      Duration timeout = _wait,
      int maxBodyBytes = kDefaultMaxHttpBodyBytes,
    }) {
      final client = ProfileHttpClient(
        anchorsPem: [pem],
        timeout: timeout,
        maxBodyBytes: maxBodyBytes,
        allowLoopback: true,
      );
      addTearDown(client.close);
      return client;
    }

    final cases = <String, _Case>{
      'a Content-Length body read to its end': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2', 'hi'),
        (client, url) => client.get(url),
      ),
      'a chunked body read to its end': _Case(
        (session, _) => _answer(
          session,
          'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked',
          '2\r\nhi\r\n0\r\n\r\n',
        ),
        (client, url) => client.get(url),
      ),
      'a body that ends at close_notify': _Case((session, _) async {
        await _answer(session, 'HTTP/1.0 200 OK', 'hi');
        await session.close();
      }, (client, url) => client.get(url)),
      'a 204 answer': _Case(
        (session, _) => _answer(session, 'HTTP/1.1 204 No Content'),
        (client, url) => client.delete(url),
      ),
      'a 304 answer': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 304 Not Modified\r\nContent-Length: 2'),
        (client, url) => client.get(url),
      ),
      'a HEAD answer': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2'),
        (client, url) => client.head(url),
      ),
      'a non-2xx answer': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 500 Oops\r\nContent-Length: 2', 'no'),
        (client, url) => client.get(url),
      ),
      'an answer the caller never reads': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2', 'hi'),
        (client, url) async {
          await client.send(http.Request('GET', url));
        },
      ),
      'an answer the caller cancels at once': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2', 'hi'),
        (client, url) async {
          final response = await client.send(http.Request('GET', url));
          await response.stream.listen(null).cancel();
        },
      ),
      'an answer the server ended with close_notify first': _Case((
        session,
        _,
      ) async {
        await _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2', 'hi');
        await session.close();
      }, (client, url) => client.get(url)),
      'a body cut short': _Case(
        (session, raw) async {
          await _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 20', 'hi');
          raw.destroy();
        },
        (client, url) =>
            expectLater(client.get(url), throwsA(isA<PeerException>())),
      ),
      'a body over its cap': _Case(
        (session, _) =>
            _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 20', 'hi'),
        (client, url) =>
            expectLater(client.get(url), throwsA(isA<PeerException>())),
        maxBodyBytes: 4,
      ),
      'a server that never answers': _Case(
        (session, _) => Future<void>.delayed(const Duration(seconds: 1)),
        (client, url) =>
            expectLater(client.get(url), throwsA(isA<PeerException>())),
        timeout: const Duration(milliseconds: 200),
      ),
    };

    for (final MapEntry(key: name, value: reached) in cases.entries) {
      test('releases its socket after $name', () async {
        final server = await _Server.start(identity, reached.serve);
        addTearDown(server.close);
        final client = clientOf(
          timeout: reached.timeout,
          maxBodyBytes: reached.maxBodyBytes,
        );
        await expectSocketsReleased(() async {
          for (var i = 0; i < _requests; i++) {
            await reached.call(client, server.url);
          }
        }, sockets: _requests);
      }, skip: openSslSkip);
    }

    test(
      'releases its socket after SyncApi read an answer that is not 2xx',
      () async {
        final server = await _Server.start(
          identity,
          (session, _) => _answer(
            session,
            'HTTP/1.1 503 Unavailable\r\nContent-Length: 2',
            '{}',
          ),
        );
        addTearDown(server.close);
        final api = SyncApi(
          Uri.parse('https://localhost:${server.url.port}'),
          client: clientOf(),
        );
        await expectSocketsReleased(() async {
          for (var i = 0; i < _requests; i++) {
            await expectLater(api.meta(), throwsA(isA<SyncApiException>()));
          }
        }, sockets: _requests);
      },
      skip: openSslSkip,
    );

    test(
      'ends the connection with close_notify before the socket goes',
      () async {
        final ended = Completer<Uint8List?>();
        final server = await _Server.start(identity, (session, _) async {
          await _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2', 'hi');
          // Null is the client's close_notify; a reset would throw.
          ended.complete(await session.readSome(_wait));
        });
        addTearDown(server.close);
        await clientOf().get(server.url);
        expect(await ended.future, isNull);
      },
      skip: openSslSkip,
    );

    test('a close ends an exchange in flight at once', () async {
      final reached = Completer<void>();
      final server = await _Server.start(identity, (session, _) async {
        reached.complete();
        await Future<void>.delayed(const Duration(seconds: 30));
      });
      addTearDown(server.close);
      final client = clientOf(timeout: const Duration(minutes: 1));
      final pending = client.get(server.url);
      await reached.future;
      client.close();
      await expectLater(pending, throwsA(isA<PeerException>())).timeout(_wait);
    }, skip: openSslSkip);

    test(
      'a close during the dial drops the connection the dial makes',
      () async {
        final listener = await ServerSocket.bind(
          InternetAddress.loopbackIPv4,
          0,
        );
        addTearDown(listener.close);
        final accepted = <Socket>[];
        final peerClosed = Completer<void>();
        listener.listen((s) {
          accepted.add(s);
          s.listen((_) {}, onDone: peerClosed.complete);
        });
        final dialing = Completer<void>();
        final release = Completer<void>();
        final client = ProfileHttpClient(
          anchorsPem: [pem],
          timeout: _wait,
          dial: (uri) async {
            dialing.complete();
            await release.future;
            return dialPeer(
              '127.0.0.1',
              listener.port,
              timeout: _wait,
              allowLoopback: true,
            );
          },
          allowLoopback: true,
        );
        final pending = client.get(
          Uri.parse('https://127.0.0.1:${listener.port}/'),
        );
        await dialing.future;
        client.close();
        release.complete();
        await expectLater(pending, throwsA(isA<http.ClientException>()));
        await peerClosed.future.timeout(_wait);
        for (final s in accepted) {
          s.destroy();
        }
      },
      skip: openSslSkip,
    );

    test('a request after close is refused', () async {
      final server = await _Server.start(
        identity,
        (session, _) =>
            _answer(session, 'HTTP/1.1 200 OK\r\nContent-Length: 2', 'hi'),
      );
      addTearDown(server.close);
      final client = clientOf();
      client.close();
      await expectLater(
        client.get(server.url),
        throwsA(isA<http.ClientException>()),
      );
    }, skip: openSslSkip);

    test('cuts off an event stream nobody listens to', () async {
      final ended = Completer<Uint8List?>();
      final server = await _Server.start(identity, (session, _) async {
        await _answer(
          session,
          'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n'
          'Transfer-Encoding: chunked',
        );
        try {
          ended.complete(await session.readSome(_wait));
        } on PeerException {
          ended.complete(null);
        }
      });
      addTearDown(server.close);
      final client = clientOf();
      await expectSocketsReleased(() async {
        Duration? armed;
        void Function()? cutOff;
        await runZoned(
          () => client.send(http.Request('GET', server.url)),
          zoneSpecification: ZoneSpecification(
            createTimer: (self, parent, zone, duration, callback) {
              if (duration != kHttpStreamMax) {
                return parent.createTimer(zone, duration, callback);
              }
              armed = duration;
              cutOff = callback;
              return parent.createTimer(zone, duration, () {});
            },
          ),
        );
        expect(armed, kHttpStreamMax);
        expect(
          ended.isCompleted,
          isFalse,
          reason: 'open until the timer fires',
        );
        cutOff!();
        expect(await ended.future.timeout(_wait), isNull);
      }, sockets: 1);
    }, skip: openSslSkip);
  });
}
