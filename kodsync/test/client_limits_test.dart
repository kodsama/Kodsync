import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/events.dart';
import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// Forwards to [inner]; [before] may answer a request itself, [after] may edit a
/// 200 JSON body.
class _Hook extends http.BaseClient {
  _Hook(this.inner);

  final http.Client inner;
  http.Response? Function(http.Request r)? before;
  Map<String, Object?>? Function(http.Request r, Map<String, Object?> body)?
  after;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final r = request as http.Request;
    final injected = before?.call(r);
    if (injected != null) {
      return http.StreamedResponse(
        http.ByteStream.fromBytes(injected.bodyBytes),
        injected.statusCode,
        headers: injected.headers,
        request: request,
      );
    }
    final resp = await inner.send(request);
    var bytes = await resp.stream.toBytes();
    final edit = after;
    if (edit != null && resp.statusCode == 200 && bytes.isNotEmpty) {
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<String, Object?>) {
        final out = edit(r, decoded);
        if (out != null) bytes = utf8.encode(jsonEncode(out));
      }
    }
    final headers = {...resp.headers}..remove('content-length');
    return http.StreamedResponse(
      http.ByteStream.fromBytes(bytes),
      resp.statusCode,
      headers: headers,
      request: request,
    );
  }
}

http.Response _json(Object body, int status) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json'},
);

final _server = Uri.parse('https://kodsync.test');

void main() {
  group('pull cursor progress (CLI-6)', () {
    test('a page that says more with a stuck cursor ends the sync', () async {
      final fake = FakeServer();
      final honest = Env(_server, fake.client);
      final hook = _Hook(fake.client);
      final a = await TestDevice.create(honest, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      final c = await TestDevice.create(honest, 'C');
      await c.joinThrough(a);

      var pulls = 0;
      var active = false;
      hook.before = (r) {
        if (active &&
            r.method == 'GET' &&
            r.url.path == '/v1/pools/$poolId/records') {
          pulls++;
          if (pulls > 50) {
            return _json({
              'error': {'code': 'stop_test'},
            }, 503);
          }
          return _json({'records': <Object>[], 'cursor': 0, 'more': true}, 200);
        }
        return null;
      };
      final cc = await TestDevice.create(Env(_server, hook), 'C2');
      await cc.joinThrough(a);
      active = true;

      await expectLater(
        cc.sync.sync(cc.adapter),
        throwsA(isA<IntegrityException>()),
      );
      expect(pulls, lessThanOrEqualTo(2));
    });
  });

  group('server revs and ids (CLI-7, CLI-11)', () {
    test('an accepted rev that does not follow the write is refused', () async {
      final fake = FakeServer();
      final honest = Env(_server, fake.client);
      final a = await TestDevice.create(honest, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      a.adapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await a.sync.sync(a.adapter);
      final b = await TestDevice.create(honest, 'B');
      await b.joinThrough(a);

      // A's write is accepted, but the answer claims rev 1000000 for it.
      final lying = _Hook(fake.client);
      var once = true;
      lying.after = (r, body) {
        if (once &&
            r.method == 'POST' &&
            r.url.path == '/v1/pools/$poolId/records') {
          once = false;
          final acc = (body['accepted']! as List).cast<Map<String, Object?>>();
          return {
            ...body,
            'accepted': [
              for (final x in acc) {...x, 'rev': 1000000},
            ],
          };
        }
        return null;
      };
      final al = await TestDevice.create(Env(_server, lying), 'AL');
      await al.joinThrough(a);
      al.adapter.put('notes', 'n1', 'v1b', modifiedMs: 2);
      await expectLater(
        al.sync.sync(al.adapter),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'an accepted id that was not sent is refused as integrity error',
      () async {
        final fake = FakeServer();
        final honest = Env(_server, fake.client);
        final a = await TestDevice.create(honest, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;

        final lying = _Hook(fake.client);
        lying.after = (r, body) {
          if (r.method == 'POST' && r.url.path == '/v1/pools/$poolId/records') {
            return {
              ...body,
              'accepted': [
                {'id': 'ffffffffffffffff', 'rev': 1, 'seq': 1},
              ],
            };
          }
          return null;
        };
        final al = await TestDevice.create(Env(_server, lying), 'AL');
        await al.joinThrough(a);
        al.adapter.put('notes', 'n1', 'v1', modifiedMs: 1);
        await expectLater(
          al.sync.sync(al.adapter),
          throwsA(isA<IntegrityException>()),
        );
      },
    );
  });

  group('response and page caps (CLI-9)', () {
    test('a body longer than the answer cap is refused while it arrives', () async {
      final big = http.Response(
        '{"records":[],"cursor":0,"more":false,"pad":"${'x' * (kMaxAnswerBytes + 1)}"}',
        200,
        headers: {'content-type': 'application/json'},
      );
      final api = SyncApi(_server, client: MockClient((_) async => big));
      await expectLater(
        api.pullRecords('p', 't', after: 0),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'malformed_response',
          ),
        ),
      );
    });

    test('a page with more records than asked is refused', () async {
      final record = {
        'id': 'r1',
        'rev': 1,
        'seq': 1,
        'deleted': false,
        'data': base64Url.encode([1, 2, 3]),
      };
      final api = SyncApi(
        _server,
        client: MockClient(
          (_) async => _json({
            'records': <Object>[record, record],
            'cursor': 2,
            'more': false,
          }, 200),
        ),
      );
      await expectLater(
        api.pullRecords('p', 't', after: 0, limit: 1),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'malformed_response',
          ),
        ),
      );
    });
  });

  group('malformed answers (CLI-14)', () {
    test('a pool info answer missing fields is a SyncApiException', () async {
      final api = SyncApi(
        _server,
        client: MockClient((_) async => _json({'unexpected': true}, 200)),
      );
      await expectLater(
        api.poolInfo('p', 't'),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'malformed_response',
          ),
        ),
      );
    });

    test('a push answer with a wrong type is a SyncApiException', () async {
      final api = SyncApi(
        _server,
        client: MockClient(
          (_) async =>
              _json({'accepted': 'nope', 'conflicts': <Object>[]}, 200),
        ),
      );
      await expectLater(
        api.pushRecords('p', 't', protocol: 1, records: const []),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'malformed_response',
          ),
        ),
      );
    });
  });

  group('health() (CLI-16)', () {
    test('a redirect is not followed and fails the check', () async {
      final seen = <bool>[];
      final api = SyncApi(
        _server,
        client: MockClient((r) async {
          seen.add(r.followRedirects);
          return http.Response(
            '',
            302,
            headers: {'location': 'https://evil.test/'},
          );
        }),
      );
      expect(await api.health(), isFalse);
      expect(seen, [false]);
    });
  });

  group('server text in errors (CLI-23)', () {
    test(
      'a long message with control characters is bounded and the code kept',
      () async {
        final noisy = 'line\n${'y' * 5000}\x1b[2J';
        final api = SyncApi(
          _server,
          client: MockClient(
            (_) async => _json({
              'error': {'code': 'pool_missing', 'message': noisy},
            }, 404),
          ),
        );
        final e = await api
            .poolInfo('p', 't')
            .then<Object?>((_) => null, onError: (Object x) => x);
        expect(e, isA<SyncApiException>());
        final err = e! as SyncApiException;
        expect(err.code, 'pool_missing');
        expect(err.message.length, lessThanOrEqualTo(kMaxServerText + 3));
        expect(RegExp(r'[\x00-\x1f\x7f]').hasMatch(err.message), isFalse);
        expect(err.toString().length, lessThan(kMaxServerText + 64));
      },
    );
  });

  group('live event buffering (CLI-15)', () {
    test(
      'a line with no end past the cap is an error, not an unbounded buffer',
      () async {
        final bytes = Stream<List<int>>.fromIterable([
          utf8.encode('data: ${'z' * 5000}'),
        ]);
        await expectLater(
          parseChanges(bytes),
          emitsError(isA<FormatException>()),
        );
      },
    );

    test(
      'an event whose data grows past the cap across lines is an error',
      () async {
        final line = 'data: ${'z' * 1000}\n';
        final bytes = Stream<List<int>>.fromIterable([
          utf8.encode('${line * 6}\n'),
        ]);
        await expectLater(
          parseChanges(bytes),
          emitsError(isA<FormatException>()),
        );
      },
    );

    test('connect-then-close does not reset the reconnect backoff', () async {
      final fake = FakeServer();
      final env = Env(_server, fake.client);
      final sleeps = <Duration>[];
      final a = await TestDevice.create(
        env,
        'A',
        sleep: (d) async => sleeps.add(d),
      );
      await a.sync.createPool();
      // Each connection sends one comment line and then closes. It never
      // completes an event, so it must not count as a working connection.
      fake.intercept = (r) {
        if (!r.url.path.endsWith('/events')) return null;
        return http.Response(
          ':\n',
          200,
          headers: {'content-type': 'text/event-stream'},
        );
      };
      final changes = StreamIterator(a.sync.changes());
      addTearDown(changes.cancel);
      // Three refused connections in a row switch to polling at pollEvery.
      // Before the fix each close reset the count, so no poll delay appeared.
      for (var i = 0; i < 10 && sleeps.length < 3; i++) {
        expect(await changes.moveNext(), isTrue);
      }
      expect(sleeps.length, greaterThanOrEqualTo(3));
      expect(sleeps[2], const Duration(seconds: 30));
    });
  });
}
