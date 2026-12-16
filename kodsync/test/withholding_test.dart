import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

http.Response _refused(String code) => http.Response(
  jsonEncode({
    'error': {'code': code, 'message': code},
  }),
  409,
  headers: {'content-type': 'application/json'},
);

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  group('rollback refusal', () {
    test(
      'an epoch below the one seen is refused, also after a restart',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        await a.sync.sync(a.adapter);
        server.pools[a.sync.pool!.poolId]!.epoch = 0;
        await expectLater(
          a.sync.sync(a.adapter),
          throwsA(
            isA<IntegrityException>().having(
              (e) => e.message,
              'message',
              contains('rolled back the epoch'),
            ),
          ),
        );
        final again = await a.restart(env);
        await expectLater(
          again.sync.sync(again.adapter),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('a chain shorter than the one verified is refused', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      await a.sync.rotateDeviceKeys();
      final pool = server.pools[a.sync.pool!.poolId]!;
      await a.sync.sync(a.adapter);
      expect(pool.chain.length, 2);
      pool.chain.removeLast();
      await expectLater(
        a.sync.sync(a.adapter),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('rolled back the chain'),
          ),
        ),
      );
    });
  });

  group('a rotation that is due', () {
    test(
      'holds new records from the moment a rotation is due, and releases them '
      'when it completes',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final b = await TestDevice.create(env, 'B');
        await b.joinThrough(a);
        await a.sync.sync(a.adapter);
        final pool = server.pools[a.sync.pool!.poolId]!;
        server.intercept = (r) => r.url.path.endsWith('/epochs')
            ? _refused('recovery_changed')
            : null;
        await expectLater(
          a.sync.removeDevice(b.sync.device.id),
          throwsA(isA<KodsyncException>()),
        );

        a.adapter.put('notes', 'n1', 'held', modifiedMs: 1);
        final seqBefore = pool.seq;
        final held = await a.sync.sync(a.adapter);
        expect(held.writesHeld, isTrue);
        expect(held.pushed, 0);
        expect(pool.seq, seqBefore, reason: 'nothing reached the server');
        expect(await a.adapter.hasPendingChange('notes', 'n1'), isTrue);
        expect((await a.sync.status()).writesHeld, isTrue);

        server.intercept = null;
        final released = await a.sync.sync(a.adapter);
        expect(released.rotated, isTrue);
        expect(released.writesHeld, isFalse);
        expect(released.pushed, 1);
        expect(await a.adapter.hasPendingChange('notes', 'n1'), isFalse);
        expect((await a.sync.status()).writesHeld, isFalse);
      },
    );

    test('status says when the view was last read to its end', () async {
      var now = DateTime.utc(2026, 12, 2, 9);
      final a = await TestDevice.create(env, 'A', clock: () => now);
      await a.sync.createPool();
      expect((await a.sync.status()).lastFullSync, isNull);
      await a.sync.sync(a.adapter);
      now = now.add(const Duration(hours: 3));
      final synced = (await a.sync.status()).lastFullSync!;
      expect(
        synced.isAtSameMomentAs(DateTime.utc(2026, 12, 2, 9)),
        isTrue,
        reason: 'the sync at 09:00 is the last full read',
      );
    });
  });

  group('removing a device', () {
    test(
      'rotates before removeDevice returns, so the next write is sealed under '
      'the new epoch',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final b = await TestDevice.create(env, 'B');
        await b.joinThrough(a);
        await a.sync.sync(a.adapter);
        expect(a.sync.pool!.currentEpoch, 1);

        await a.sync.removeDevice(b.sync.device.id);
        expect(a.sync.pool!.currentEpoch, 2);
        expect((await a.sync.status()).rotationDue, isFalse);

        a.adapter.put('notes', 'n1', 'after', modifiedMs: 1);
        final report = await a.sync.sync(a.adapter);
        expect(report.writesHeld, isFalse);
        expect(report.pushed, 1);
      },
    );

    test('a rotation that fails is reported and the pool stays due, holding writes', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.sync(a.adapter);

      server.intercept = (r) =>
          r.url.path.endsWith('/epochs') ? _refused('recovery_changed') : null;
      await expectLater(
        a.sync.removeDevice(b.sync.device.id),
        throwsA(isA<KodsyncException>()),
      );
      expect(a.sync.pool!.currentEpoch, 1);
      expect((await a.sync.status()).rotationDue, isTrue);

      a.adapter.put('notes', 'n1', 'held', modifiedMs: 1);
      final report = await a.sync.sync(a.adapter);
      expect(report.writesHeld, isTrue);
      expect(report.pushed, 0);
    });
  });
}
