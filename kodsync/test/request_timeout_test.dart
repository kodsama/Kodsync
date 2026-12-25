import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/config.dart' show kRequestTimeout;
import 'package:kodsync/src/tls/https_client.dart' show kHttpExchangeMax;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

const Duration _short = Duration(milliseconds: 300);

/// A server that takes the request and never answers.
final class _SilentClient extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      Completer<http.StreamedResponse>().future;
}

/// A server that sends its head and then no body.
final class _StalledBodyClient extends http.BaseClient {
  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async =>
      http.StreamedResponse(StreamController<List<int>>().stream, 200);
}

/// A client that reaches [inner] until told to go silent.
final class _SwitchClient extends http.BaseClient {
  _SwitchClient(this.inner);

  final http.Client inner;
  bool silent = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      silent ? Completer<http.StreamedResponse>().future : inner.send(request);
}

/// The duration of every timer [body] asks the zone for.
Future<List<Duration>> _timersOf(Future<void> Function() body) async {
  final durations = <Duration>[];
  await runZoned(
    body,
    zoneSpecification: ZoneSpecification(
      createTimer: (self, parent, zone, duration, callback) {
        durations.add(duration);
        return parent.createTimer(zone, duration, callback);
      },
    ),
  );
  return durations;
}

SyncApi _api(http.Client client, {Duration requestTimeout = _short}) => SyncApi(
  Uri.parse('https://sync.test'),
  client: client,
  requestTimeout: requestTimeout,
);

void main() {
  group('SyncApi', () {
    test('fails a call the server never answers', () async {
      final started = Stopwatch()..start();
      await expectLater(
        _api(_SilentClient()).meta(),
        throwsA(isA<TimeoutException>()),
      );
      expect(started.elapsed, lessThan(const Duration(seconds: 5)));
    });

    test('fails a call whose answer never ends', () async {
      await expectLater(
        _api(_StalledBodyClient()).meta(),
        throwsA(isA<TimeoutException>()),
      );
    });

    test('lets a call that is answered in time through', () async {
      final api = _api(FakeServer().client, requestTimeout: kRequestTimeout);
      expect((await api.meta()).server, 'kodsync');
    });

    test('waits requestTimeout for a call, the exchange bound for a file '
        'transfer', () async {
      final client = MockClient((request) async {
        if (request.url.path == '/v1/meta') {
          return http.Response(
            '{"server":"kodsync","api":1,'
            '"protocol":{"min":2,"max":2,"recommended":2}}',
            200,
          );
        }
        return http.Response('', request.method == 'PUT' ? 201 : 404);
      });
      final api = _api(client, requestTimeout: const Duration(seconds: 7));
      Future<Duration> bound(Future<void> Function() call) async {
        final timers = await _timersOf(call);
        expect(timers, hasLength(1));
        return timers.single;
      }

      expect(
        await bound(api.meta),
        const Duration(seconds: 7),
        reason: 'a call that carries no file',
      );
      expect(
        await bound(() => api.getFile('POOL', 'a/b', 'token')),
        kHttpExchangeMax,
        reason: 'a file read',
      );
      expect(
        await bound(() => api.putFile('POOL', 'a/b', Uint8List(1), 'token')),
        kHttpExchangeMax,
        reason: 'a file write',
      );
    });
  });

  group('Kodsync, with an HTTP client the app passes in', () {
    test('createPool fails as a route that is down, and the calls queued '
        'behind it go on', () async {
      final env = Env(Uri.parse('https://sync.test'), _SilentClient());
      final a = await TestDevice.create(env, 'A', requestTimeout: _short);
      final started = Stopwatch()..start();
      final withServer = a.sync.createPool();
      // Queued behind the call above, which holds the lane.
      final peersOnly = a.sync.createPool(routes: const [PoolRoute.peers()]);
      await expectLater(withServer, throwsA(isA<RouteUnavailableException>()));
      await peersOnly;
      expect(started.elapsed, lessThan(const Duration(seconds: 5)));
      expect(a.sync.pool, isNotNull);
    });

    test('sync reports the server route as down', () async {
      final fake = FakeServer();
      final client = _SwitchClient(fake.client);
      final env = Env(Uri.parse('https://sync.test'), client);
      final a = await TestDevice.create(env, 'A', requestTimeout: _short);
      await a.sync.createPool();
      a.adapter.put('notes', 'n1', 'x', modifiedMs: 1);
      client.silent = true;
      final report = await a.sync.sync(a.adapter);
      final outcome = report.routes.single;
      expect(outcome.route, isA<ServerPoolRoute>());
      expect(outcome.error, isA<RouteUnavailableException>());
    });
  });
}
