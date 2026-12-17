import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/admit.dart';

/// Passes requests to [inner]. A test can hold a request, drop it, or edit
/// the answer, and each hook is awaited in the order the request runs.
class _Wire extends http.BaseClient {
  _Wire(this.inner);

  final http.Client inner;

  /// Awaited before the request is sent. A throw models a dropped connection.
  Future<void> Function(http.BaseRequest request)? before;

  /// Edits the decoded JSON answer of a request that succeeded.
  Map<String, Object?> Function(
    http.BaseRequest request,
    Map<String, Object?> body,
  )?
  after;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    await before?.call(request);
    final resp = await inner.send(request);
    final edit = after;
    if (edit == null || resp.statusCode != 200) return resp;
    final bytes = await resp.stream.toBytes();
    final body = edit(
      request,
      jsonDecode(utf8.decode(bytes)) as Map<String, Object?>,
    );
    final out = utf8.encode(jsonEncode(body));
    return http.StreamedResponse(
      http.ByteStream.fromBytes(out),
      resp.statusCode,
      headers: {...resp.headers, 'content-length': '${out.length}'},
      request: request,
    );
  }
}

http.Response _error(int status, String code) => http.Response(
  jsonEncode({
    'error': {'code': code, 'message': code},
  }),
  status,
  headers: {'content-type': 'application/json'},
);

void main() {
  late FakeServer server;
  late _Wire wire;
  late Env env;

  setUp(() {
    server = FakeServer();
    wire = _Wire(server.client);
    env = Env(Uri.parse('https://sync.test'), wire);
  });

  group('a kit confirmed while a rotation is held', () {
    test('writes no record until the rotation lands', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.newRecoveryKit();
      await removeWithRotationRefused(server, a, b);
      final pool = server.pools[a.sync.pool!.poolId]!;
      Map<String, int> revs() => {
        for (final e in pool.records.entries) e.key: e.value.rev,
      };

      final before = revs();
      await a.sync.confirmRecoveryKit();
      // A sync while the server still refuses the rotation holds every write.
      final saved = server.intercept;
      server.intercept = (r) => r.url.path.endsWith('/epochs')
          ? _error(409, 'recovery_changed')
          : null;
      try {
        await a.sync.sync(a.adapter);
      } finally {
        server.intercept = saved;
      }
      expect(revs(), before);

      await a.sync.sync(a.adapter);
      expect(revs(), isNot(before));
    });
  });

  group('a kit the server took before this device stored it', () {
    test('is stored by the next sync, not refused', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      final replacement = await a.sync.newRecoveryKit();
      // A second instance on the same storage confirms the kit, then this
      // device is the one that never stored it.
      final other = await a.restart(env);
      await other.sync.confirmRecoveryKit();

      // The removal rotates, and the rotation wraps to the kit the chain holds.
      await a.sync.removeDevice(b.sync.device.id);
      expect(
        await a.sync.checkRecoveryWords(replacement.words.join(' ')),
        isTrue,
      );
      expect((await a.sync.status()).currentEpoch, 2);
    });
  });

  group('a recovery whose chain read fails', () {
    test('is resumed with the same words instead of lost', () async {
      final a = await TestDevice.create(env, 'A');
      final kit = await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.sync.recover(poolId: kit.poolId, words: kit.wordsText);

      var dropChain = true;
      wire.before = (request) async {
        if (dropChain &&
            request.method == 'GET' &&
            request.url.path.endsWith('/chain')) {
          throw http.ClientException('connection dropped');
        }
      };
      await expectLater(
        b.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.wordsText,
          adapter: b.adapter,
        ),
        throwsA(isA<http.ClientException>()),
      );
      expect(b.sync.pool, isNull);

      dropChain = false;
      final membership = await b.sync.completeRecovery(
        poolId: kit.poolId,
        words: kit.wordsText,
        adapter: b.adapter,
      );
      expect(membership.keyword, kit.keyword);
      expect(
        (await b.sync.status()).members.any((m) => m.isThisDevice),
        isTrue,
      );
    });
  });

  group('a joiner whose old pool cannot be left yet', () {
    test('stays in the new pool and finishes the join on a retry', () async {
      final d = await TestDevice.create(env, 'D');
      await d.sync.createPool();
      final e = await TestDevice.create(env, 'E');
      await e.joinThrough(d);
      final f = await TestDevice.create(env, 'F');
      final newKit = await f.sync.createPool();
      final newPool = server.pools[newKit.poolId.replaceAll('-', '')]!;

      final offer = await d.sync.openOffer(adapter: d.adapter);
      final approval = await f.sync.approveOffer(
        await f.sync.readOffer(offer.qrText),
      );
      final (welcome, digits) = await admitOffer(
        f.sync,
        approval,
        d.sync,
        offer,
      );
      await expectLater(
        d.sync.acceptWelcome(welcome!, digits: digits, adapter: d.adapter),
        throwsA(isA<OwnerTransferFirstException>()),
      );
      expect(newPool.devices[d.sync.device.id]!.status, 'active');

      await d.sync.transferOwnership(e.sync.device.id);
      await d.sync.acceptWelcome(welcome, digits: digits, adapter: d.adapter);
      expect(d.sync.pool!.poolId, newPool.id);
    });
  });

  group('two public calls on one device', () {
    test('a call made while a sync is in flight waits for it', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();

      final gate = Completer<void>();
      wire.before = (request) async {
        if (request.method == 'GET' && request.url.path.endsWith('/chain')) {
          wire.before = null;
          await gate.future;
        }
      };
      final syncing = a.sync.sync(a.adapter);
      await Future<void>.delayed(Duration.zero);

      var kitDone = false;
      final kit = a.sync.newRecoveryKit().then((_) => kitDone = true);
      for (var i = 0; i < 20; i++) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(kitDone, isFalse);

      gate.complete();
      await syncing;
      await kit;
      expect(kitDone, isTrue);
    });
  });

  group('the ack a join posts after its pool is stored', () {
    test('a dropped connection does not report the join as failed', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      wire.before = (request) async {
        if (request.method == 'POST' && request.url.path.endsWith('/ack')) {
          throw http.ClientException('connection dropped');
        }
      };
      await b.joinThrough(a);
      expect(b.sync.pool, isNotNull);
    });
  });

  group('a withheld pool key wrap', () {
    test('is refused as one clear error, not an unwrap failure', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      for (var i = 0; i < 2; i++) {
        final c = await TestDevice.create(env, 'C$i');
        await c.joinThrough(a);
        await a.sync.removeDevice(c.sync.device.id);
      }
      expect((await a.sync.status()).currentEpoch, 3);

      wire.after = (request, body) {
        if (request.url.path.endsWith('/wraps')) {
          final wraps = body['wraps']! as List<Object?>;
          body['wraps'] = [
            for (final w in wraps)
              if ((w! as Map<String, Object?>)['epoch'] != 2) w,
          ];
        }
        return body;
      };
      await expectLater(
        b.sync.sync(b.adapter),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('withheld'),
          ),
        ),
      );
    });
  });

  group('a lapsed invite set', () {
    test('rotates once for all its removals', () async {
      var offset = Duration.zero;
      DateTime clock() => DateTime.now().toUtc().add(offset);
      final a = await TestDevice.create(env, 'A', clock: clock);
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B', clock: clock);
      await b.joinThrough(a);
      final before = (await a.sync.status()).currentEpoch;
      for (final name in ['X', 'Y']) {
        final lapsed = await TestDevice.create(env, name, clock: clock);
        final offer = await lapsed.sync.openOffer(adapter: lapsed.adapter);
        final approval = await a.sync.approveOffer(
          await a.sync.readOffer(offer.qrText),
        );
        // Admitted, but the device never accepts its welcome.
        await admitOffer(a.sync, approval, lapsed.sync, offer);
      }
      const by = Duration(hours: 2);
      offset += by;
      server.advanceClock(by);
      server.sweepInvites();

      await a.sync.sync(a.adapter);
      expect((await a.sync.status()).currentEpoch, before + 1);
    });
  });
}
