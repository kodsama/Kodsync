import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/tls_front.dart';
import 'tls/support/tls_support.dart';

const Duration _short = Duration(milliseconds: 300);

const String _meta =
    '{"server":"kodsync","api":1,"protocol":{"min":2,"max":2,"recommended":2},'
    '"relay":true}';

/// A client that answers like [inner] except for the paths in [silentOn],
/// which it takes and never answers.
final class _SilentOnClient extends http.BaseClient {
  _SilentOnClient(this.inner, this.silentOn);

  final http.Client inner;
  final Set<String> silentOn;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      silentOn.contains(request.url.path)
      ? Completer<http.StreamedResponse>().future
      : inner.send(request);
}

Kodsync _client(
  Uri server, {
  List<String>? anchors,
  Duration requestTimeout = _short,
}) => Kodsync(
  config: SyncConfig(
    appId: 'notes',
    server: server,
    client: 'notes/1.0',
    platform: 'test',
    deviceName: 'A',
    openSslLibssl: openSslLibPath('ssl'),
    openSslLibcrypto: openSslLibPath('crypto'),
    trustAnchorsPem: anchors,
    requestTimeout: requestTimeout,
  ),
  secrets: MemorySecretStore(),
);

void main() {
  group('serverMeta', () {
    test('does not wait behind a call that holds the lane', () async {
      final fake = FakeServer();
      final env = Env(
        Uri.parse('https://sync.test'),
        _SilentOnClient(fake.client, {'/v1/challenges'}),
      );
      final a = await TestDevice.create(
        env,
        'A',
        requestTimeout: const Duration(seconds: 3),
      );
      // Holds the lane for its whole timeout: the server never answers its
      // first request.
      var stuckEnded = false;
      final stuck = a.sync.createPool().whenComplete(() => stuckEnded = true);
      final reached = a.sync.serverMeta(env.server);
      expect((await reached).server, 'kodsync');
      expect(stuckEnded, isFalse, reason: 'createPool still holds the lane');
      await expectLater(stuck, throwsA(isA<RouteUnavailableException>()));
    });

    test('names an https server with no path only', () async {
      final a = _client(Uri.parse('https://sync.test'));
      for (final bad in ['http://sync.test', 'https://sync.test/api']) {
        await expectLater(
          a.serverMeta(Uri.parse(bad)),
          throwsA(isA<ArgumentError>()),
          reason: bad,
        );
      }
    });

    test('fails as a route that is down when a server takes the connection '
        'and says nothing', () async {
      final silent = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(silent.close);
      final held = <Socket>[];
      addTearDown(() {
        for (final socket in held) {
          socket.destroy();
        }
      });
      silent.listen(held.add);
      final a = _client(Uri.parse('https://127.0.0.1:${silent.port}'));
      addTearDown(a.close);
      final started = Stopwatch()..start();
      await expectLater(
        a.serverMeta(Uri.parse('https://127.0.0.1:${silent.port}')),
        throwsA(isA<RouteUnavailableException>()),
      );
      expect(started.elapsed, lessThan(const Duration(seconds: 5)));
    }, skip: openSslSkip);

    group('over TLS from a private CA', () {
      late HttpServer plain;
      late TlsFront front;
      var status = 200;
      var body = _meta;

      setUpAll(() {
        if (openSslSkip == null) loadOpenSsl();
      });
      setUp(() async {
        status = 200;
        body = _meta;
        plain = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        plain.listen((request) async {
          request.response
            ..statusCode = status
            ..headers.contentType = ContentType.json
            ..write(body);
          await request.response.close();
        });
        front = await TlsFront.start(plain.port);
      });
      tearDown(() async {
        await front.close();
        await plain.close(force: true);
      });

      test('reads what the server reports through the configured trust '
          'anchors', () async {
        final a = _client(front.url, anchors: front.anchors);
        addTearDown(a.close);
        final meta = await a.serverMeta(front.url);
        expect(meta.server, 'kodsync');
        expect(meta.api, 1);
        expect(
          [meta.protocolMin, meta.protocolMax, meta.protocolRecommended],
          [2, 2, 2],
        );
        expect(meta.relay, isTrue);
      }, skip: openSslSkip);

      test('throws SyncApiException for an answer that is not 2xx', () async {
        status = 503;
        body = jsonEncode({
          'error': {'code': 'server_busy', 'message': 'busy'},
        });
        final a = _client(front.url, anchors: front.anchors);
        addTearDown(a.close);
        await expectLater(
          a.serverMeta(front.url),
          throwsA(
            isA<SyncApiException>()
                .having((e) => e.status, 'status', 503)
                .having((e) => e.code, 'code', 'server_busy'),
          ),
        );
      }, skip: openSslSkip);

      test('throws SyncApiException for a 2xx answer that is not a Kodsync '
          'server\'s', () async {
        body = '<html>welcome</html>';
        final a = _client(front.url, anchors: front.anchors);
        addTearDown(a.close);
        await expectLater(
          a.serverMeta(front.url),
          throwsA(
            isA<SyncApiException>().having(
              (e) => e.code,
              'code',
              'malformed_response',
            ),
          ),
        );
      }, skip: openSslSkip);
    });
  });
}
