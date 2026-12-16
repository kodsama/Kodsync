import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// Forwards to the fake server; [after] may rewrite one 200 JSON answer.
class _Hook extends http.BaseClient {
  _Hook(this.inner);

  final http.Client inner;
  Map<String, Object?>? Function(http.Request r, Map<String, Object?> body)?
  after;
  http.Response? Function(http.Request r)? before;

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
    if (edit != null && resp.statusCode < 300 && bytes.isNotEmpty) {
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<String, Object?>) {
        final out = edit(r, decoded);
        if (out != null) {
          bytes = Uint8List.fromList(utf8.encode(jsonEncode(out)));
        }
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

void main() {
  late FakeServer server;
  late _Hook hook;
  late Env env;

  setUp(() {
    server = FakeServer();
    hook = _Hook(server.client);
    env = Env(Uri.parse('https://sync.test'), hook);
  });

  group('a server claim above what the device verified', () {
    test(
      'an inflated currentEpoch is ignored, reported and never stored',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        var forged = true;
        hook.after = (r, body) {
          if (forged &&
              r.method == 'GET' &&
              r.url.path == '/v1/pools/$poolId') {
            forged = false;
            return {...body, 'currentEpoch': 999};
          }
          return null;
        };
        final first = await a.sync.sync(a.adapter);
        expect(first.serverWarnings, ['currentEpoch']);
        for (var i = 0; i < 3; i++) {
          final honest = await a.sync.sync(a.adapter);
          expect(honest.serverWarnings, isEmpty);
        }
      },
    );

    test(
      'an inflated recordHead is ignored and does not refuse honest answers',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        var forged = true;
        hook.after = (r, body) {
          if (forged &&
              r.method == 'GET' &&
              r.url.path == '/v1/pools/$poolId') {
            forged = false;
            return {...body, 'recordHead': 1000000000};
          }
          return null;
        };
        final first = await a.sync.sync(a.adapter);
        expect(first.serverWarnings, ['recordHead']);
        a.adapter.put('notes', 'n1', 'one', modifiedMs: 1);
        await a.sync.sync(a.adapter);
        final honest = await a.sync.sync(a.adapter);
        expect(honest.serverWarnings, isEmpty);
      },
    );

    test('a create answer that names another pool is refused', () async {
      final a = TestDevice.create(env, 'A');
      hook.after = (r, body) {
        if (r.method == 'POST' && r.url.path == '/v1/pools') {
          final pool = body['pool']! as Map<String, Object?>;
          return {
            ...body,
            'pool': {...pool, 'poolId': 'x/../y'},
          };
        }
        return null;
      };
      await expectLater(
        (await a).sync.createPool(),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'an inflated accepted seq in a push answer is reported, not refused',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        var forged = true;
        hook.after = (r, body) {
          if (forged &&
              r.method == 'POST' &&
              r.url.path == '/v1/pools/$poolId/records') {
            forged = false;
            final accepted = [
              for (final x in body['accepted']! as List<Object?>)
                {...(x! as Map<String, Object?>), 'seq': 1000000000},
            ];
            return {...body, 'accepted': accepted};
          }
          return null;
        };
        a.adapter.put('notes', 'n1', 'mine', modifiedMs: 1);
        await a.sync.sync(a.adapter);
        await a.sync.sync(a.adapter);
        final later = await a.sync.sync(a.adapter);
        expect(later.serverWarnings, ['recordHead']);
        expect(a.adapter.text('notes', 'n1'), 'mine');
      },
    );

    test('a record head below a record this device opened is reported, not refused', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);
      b.adapter.put('notes', 'n1', 'from B', modifiedMs: 1);
      await b.sync.sync(b.adapter);
      await a.sync.sync(a.adapter);
      expect(a.adapter.text('notes', 'n1'), 'from B');
      server.pools[a.sync.pool!.poolId]!.seq = 0;
      final report = await a.sync.sync(a.adapter);
      expect(report.serverWarnings, ['recordHead']);
      expect((await a.sync.status()).serverWarnings, ['recordHead']);
    });

    test(
      'a record head above the records seen is reported by status',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        server.pools[poolId]!.seq = 1000000000;
        expect((await a.sync.status()).serverWarnings, ['recordHead']);
      },
    );
  });

  group('a server claim about rotation', () {
    Future<TestDevice> removedWithRotationStalled() async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.sync(a.adapter);
      await removeWithRotationRefused(server, a, b);
      return a;
    }

    test(
      'a claimed rotationDue with no removal in the chain does not hold writes',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        hook.after = (r, body) =>
            r.method == 'GET' && r.url.path == '/v1/pools/$poolId'
            ? {...body, 'rotationDue': true}
            : null;
        a.adapter.put('notes', 'n1', 'written', modifiedMs: 1);
        final report = await a.sync.sync(a.adapter);
        expect(report.writesHeld, isFalse);
        expect(report.pushed, 1);
        expect(report.serverWarnings, ['rotationDue']);
        expect((await a.sync.status()).writesHeld, isFalse);
        expect((await a.sync.status()).rotationDue, isFalse);
      },
    );

    test('a hidden rotationDue after a real removal does not stop the device '
        'rotating', () async {
      final a = await removedWithRotationStalled();
      final poolId = a.sync.pool!.poolId;
      hook.after = (r, body) =>
          r.method == 'GET' && r.url.path == '/v1/pools/$poolId'
          ? {...body, 'rotationDue': false}
          : null;
      final report = await a.sync.sync(a.adapter);
      expect(report.rotated, isTrue);
      expect(report.writesHeld, isFalse);
      expect(a.sync.pool!.currentEpoch, 2);
      expect(report.serverWarnings, ['rotationDue']);
    });

    test(
      'a claimed currentEpoch above the chain does not stop a due rotation',
      () async {
        final a = await removedWithRotationStalled();
        final poolId = a.sync.pool!.poolId;
        hook.after = (r, body) =>
            r.method == 'GET' && r.url.path == '/v1/pools/$poolId'
            ? {...body, 'currentEpoch': 999}
            : null;
        final report = await a.sync.sync(a.adapter);
        expect(report.rotated, isTrue);
        expect(report.writesHeld, isFalse);
        expect(a.sync.pool!.currentEpoch, 2);
        expect(report.serverWarnings, ['currentEpoch']);
        expect((await a.sync.status()).currentEpoch, 2);
      },
    );
  });

  group('changes() under a protocol this build does not support', () {
    test('reports the refusal and keeps the stream open', () async {
      // A real pause between polls: a no-op sleep would starve the test's timer.
      final a = await TestDevice.create(
        env,
        'A',
        sleep: (d) => Future<void>.delayed(const Duration(milliseconds: 2)),
      );
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      hook.before = (r) => r.url.path == '/v1/pools/$poolId/events'
          ? http.Response(
              jsonEncode({
                'error': {'code': 'protocol_unsupported', 'message': 'x'},
                'details': {'poolProtocol': 3},
              }),
              426,
              headers: {'content-type': 'application/json'},
            )
          : null;
      final errors = <Object>[];
      var done = false;
      final sub = a.sync
          .changes(pollEvery: Duration.zero)
          .listen((_) {}, onError: errors.add, onDone: () => done = true);
      await Future.doWhile(() async {
        await Future<void>.delayed(const Duration(milliseconds: 1));
        return errors.length < 2;
      }).timeout(const Duration(seconds: 10));
      expect(errors.first, isA<IncompatibleProtocolException>());
      expect(done, isFalse);
      await sub.cancel();
    });
  });

  group('the pool protocol from a server answer', () {
    test(
      'a protocol above this build is refused for now and not stored',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        var forged = true;
        hook.after = (r, body) {
          if (forged &&
              r.method == 'GET' &&
              r.url.path == '/v1/pools/$poolId') {
            forged = false;
            return {...body, 'protocol': 3};
          }
          return null;
        };
        await expectLater(
          a.sync.sync(a.adapter),
          throwsA(
            isA<IncompatibleProtocolException>().having(
              (e) => e.poolProtocol,
              'poolProtocol',
              3,
            ),
          ),
        );
        final honest = await a.sync.sync(a.adapter);
        expect(honest.serverWarnings, isEmpty);
      },
    );

    test('a session grant does not raise the stored protocol', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      final restarted = await a.restart(env);
      var forged = true;
      hook.after = (r, body) {
        if (forged && r.method == 'POST' && r.url.path == '/v1/sessions') {
          forged = false;
          return {...body, 'poolProtocol': 3};
        }
        return null;
      };
      // A new session is needed after a restart. Its forged protocol must not
      // be stored, or the honest poolInfo below it would refuse this sync.
      final report = await restarted.sync.sync(restarted.adapter);
      expect(report.serverWarnings, isEmpty);
      expect(server.pools[poolId]!.protocol, 2);
    });
  });
}
