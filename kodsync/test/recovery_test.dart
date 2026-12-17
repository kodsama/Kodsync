import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain_state.dart' show kRecoveryKitMaxAge;
import 'package:kodsync/src/kit.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

import 'package:kodsync/src/codes.dart';

/// Passes every request on, but loses the reply to the first recover/complete:
/// the server has the completion, and the device never learns of it.
class _LosesFirstCompletion extends http.BaseClient {
  _LosesFirstCompletion(this.inner);

  final http.Client inner;
  bool _lose = true;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final resp = await inner.send(request);
    if (_lose &&
        request.method == 'POST' &&
        request.url.path.endsWith('/recover/complete')) {
      _lose = false;
      await resp.stream.drain<void>();
      throw http.ClientException('connection lost');
    }
    return resp;
  }
}

void main() {
  group('recovery against an in-memory server', () {
    late FakeServer server;
    late TestDevice a;
    late TestDevice b;
    late RecoveryKit kit;
    late String bId;
    late Env env;

    setUp(() async {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      kit = await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
      bId = b.sync.device.id;
      server.advanceToCompletion = false;
    });

    Future<RecoveryAttempt> open() =>
        b.sync.recover(poolId: kit.poolId, words: kit.wordsText);

    test(
      'a recovery waits for the server before the device completes',
      () async {
        final attempt = await open();
        expect(attempt.deviceId, bId);
        expect(
          attempt.completesAt.difference(attempt.startedAt),
          const Duration(hours: 72),
        );
        await expectLater(
          b.sync.completeRecovery(
            poolId: kit.poolId,
            words: kit.wordsText,
            adapter: b.adapter,
          ),
          throwsA(
            isA<SyncApiException>().having(
              (e) => e.code,
              'code',
              'recovery_waiting',
            ),
          ),
        );
        server.advanceClock(const Duration(hours: 73));
        final membership = await b.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.wordsText,
          adapter: b.adapter,
        );
        expect(membership.keyword, kit.keyword);
      },
    );

    test(
      'a completed recovery spends the words and holds new ones to confirm',
      () async {
        await open();
        server.advanceClock(const Duration(hours: 73));
        await b.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.wordsText,
          adapter: b.adapter,
        );
        final fresh = await b.sync.pendingRecoveryKit();
        expect(fresh, isNotNull);
        expect(fresh!.wordsText, isNot(kit.wordsText));
        expect((await b.sync.status()).recoveryKitSpent, isTrue);

        final c = await TestDevice.create(env, 'C');
        await expectLater(
          c.sync.recover(poolId: kit.poolId, words: kit.wordsText),
          throwsA(
            isA<SyncApiException>().having((e) => e.code, 'code', 'kit_spent'),
          ),
        );

        await b.sync.confirmRecoveryKit();
        expect(await b.sync.pendingRecoveryKit(), isNull);
        expect((await b.sync.status()).recoveryKitSpent, isFalse);
        expect(await b.sync.checkRecoveryWords(fresh.wordsText), isTrue);
        final attempt = await c.sync.recover(
          poolId: kit.poolId,
          words: fresh.wordsText,
        );
        expect(attempt.deviceId, c.sync.device.id);
      },
    );

    test('a device whose completion reply was lost resumes it, and reads the kit wraps', () async {
      final lossy = Env(
        Uri.parse('https://sync.test'),
        _LosesFirstCompletion(server.client),
      );
      final d = await TestDevice.create(lossy, 'D');
      await d.sync.recover(poolId: kit.poolId, words: kit.wordsText);
      server.advanceClock(const Duration(hours: 73));
      await expectLater(
        d.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.wordsText,
          adapter: d.adapter,
        ),
        throwsA(isA<http.ClientException>()),
      );
      await d.sync.completeRecovery(
        poolId: kit.poolId,
        words: kit.wordsText,
        adapter: d.adapter,
      );
      expect(d.sync.pool, isNotNull);
      final pool = server.pools.values.single;
      expect(pool.devices[d.sync.device.id]?.status, 'active');
      await d.sync.sync(d.adapter);
    });

    test('the device holds no place in the pool until it completes', () async {
      await open();
      final pool = server.pools[a.sync.pool!.poolId]!;
      expect(pool.devices.containsKey(bId), isFalse);
      expect(pool.wraps.where((w) => w.recipient == bId), isEmpty);
      final status = await a.sync.status();
      expect(status.recoveryAttempt?.deviceId, bId);
      expect(status.singleActiveDevice, isTrue);
    });

    test(
      'a member veto refuses the device and leaves no recovery open',
      () async {
        await open();
        await a.sync.vetoRecovery(bId);
        expect((await a.sync.status()).recoveryAttempt, isNull);

        server.advanceClock(const Duration(hours: 73));
        await expectLater(
          b.sync.completeRecovery(
            poolId: kit.poolId,
            words: kit.wordsText,
            adapter: b.adapter,
          ),
          throwsA(isA<SyncApiException>()),
        );
        await expectLater(
          open(),
          throwsA(
            isA<SyncApiException>().having((e) => e.code, 'code', 'kit_spent'),
          ),
        );
      },
    );

    test('a member asked for a veto and a new kit gets the refusal before its veto lands', () async {
      await open();
      await expectLater(
        b.sync.vetoRecoveryAndReplaceKit(bId),
        throwsA(isA<KodsyncException>()),
      );
      expect((await a.sync.status()).recoveryAttempt?.deviceId, bId);
    });

    test(
      'a veto and a new kit come as one call, and the old words stop working',
      () async {
        await open();
        expect((await a.sync.status()).recoveryAttempt?.deviceId, bId);
        final replaced = await a.sync.vetoRecoveryAndReplaceKit(bId);
        await a.sync.confirmRecoveryKit();
        expect(replaced.wordsText, isNot(kit.wordsText));
        expect(await a.sync.checkRecoveryWords(replaced.wordsText), isTrue);
        expect(await a.sync.checkRecoveryWords(kit.wordsText), isFalse);
        await expectLater(
          b.sync.recover(poolId: kit.poolId, words: kit.wordsText),
          throwsA(isA<WrongRecoveryWordsException>()),
        );
      },
    );

    test('a recovery that completes before the minimum wait is refused, by '
        'the recovering device and by a member', () async {
      server.recoveryWait = Duration.zero;
      await open();
      await expectLater(
        b.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.wordsText,
          adapter: b.adapter,
        ),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        a.sync.sync(a.adapter),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('recover refuses a kit package the server altered under the words'
        ' id', () async {
      final pool = server.pools.values.single;
      final id = pool.kits.keys.single;
      final altered = Uint8List.fromList(pool.kits[id]!)..last ^= 1;
      pool.kits[id] = altered;
      await expectLater(
        b.sync.recover(poolId: kit.poolId, words: kit.wordsText),
        throwsA(isA<WrongRecoveryWordsException>()),
      );
    });

    test('checking kit words sends nothing', () async {
      var sent = 0;
      server.intercept = (_) {
        sent++;
        return null;
      };
      expect(await a.sync.checkRecoveryWords(kit.wordsText), isTrue);
      expect(
        await a.sync.checkRecoveryWords(
          '${List.filled(23, 'abandon').join(' ')} art',
        ),
        isFalse,
      );
      expect(sent, 0);
    });

    test('a rotation while the kit is spent wraps for no kit', () async {
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      await open();
      await a.sync.vetoRecovery(bId);
      await a.sync.removeDevice(c.sync.device.id);
      final pool = server.pools[a.sync.pool!.poolId]!;
      expect(pool.epoch, 2);
      expect(
        pool.wraps.where((w) => w.epoch == 2).map((w) => w.recipient),
        isNot(contains('recovery')),
      );
    });

    test('a recovered device with no kit rotates before it confirms', () async {
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      await open();
      server.advanceClock(const Duration(hours: 73));
      await b.sync.completeRecovery(
        poolId: kit.poolId,
        words: kit.wordsText,
        adapter: b.adapter,
      );
      expect(await b.sync.pendingRecoveryKit(), isNotNull);
      await b.sync.removeDevice(c.sync.device.id);
      final pool = server.pools[a.sync.pool!.poolId]!;
      expect(pool.epoch, 2);
    });

    test('only the owner makes a kit, even after a veto spends it', () async {
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      await expectLater(
        c.sync.newRecoveryKit(),
        throwsA(isA<KodsyncException>()),
      );
      expect(await c.sync.pendingRecoveryKit(), isNull);
      await open();
      await a.sync.vetoRecovery(bId);
      await expectLater(
        c.sync.newRecoveryKit(),
        throwsA(isA<KodsyncException>()),
      );
      expect(await c.sync.pendingRecoveryKit(), isNull);
      final replaced = await a.sync.newRecoveryKit();
      await a.sync.confirmRecoveryKit();
      expect(await a.sync.checkRecoveryWords(replaced.wordsText), isTrue);
    });

    test(
      'recovery refuses a re-sealed package the chain does not name',
      () async {
        final pool = server.pools.values.single;
        final id = pool.kits.keys.single;
        final entropy = await decodeBip39(kit.wordsText);
        final opened = await openKitPackage(
          entropy: entropy,
          package: pool.kits[id]!,
        );
        pool.kits[id] = await sealKitPackage(
          entropy: entropy,
          signSeed: opened.sign.seed,
          kemSeed: opened.kem.seed,
          random: Random(7),
        );
        await open();
        server.advanceClock(const Duration(hours: 73));
        await expectLater(
          b.sync.completeRecovery(
            poolId: kit.poolId,
            words: kit.wordsText,
            adapter: b.adapter,
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test(
      'recovery refuses kit wraps that skip an epoch below the current one',
      () async {
        final pool = server.pools.values.single;
        final first = pool.wraps.singleWhere(
          (w) => w.recipient == 'recovery' && w.epoch == 1,
        );
        for (final name in ['C', 'D']) {
          final m = await TestDevice.create(env, name);
          await m.joinThrough(a);
          await a.sync.sync(a.adapter);
          await a.sync.removeDevice(m.sync.device.id);
        }
        expect(a.sync.pool!.currentEpoch, 3);
        // The server drops the kit's old wraps once members ack them. The
        // hostile server here keeps epoch 1 back and withholds epoch 2.
        pool.wraps.add(first);
        pool.wraps.removeWhere(
          (w) => w.recipient == 'recovery' && w.epoch == 2,
        );
        await open();
        server.advanceClock(const Duration(hours: 73));
        await expectLater(
          b.sync.completeRecovery(
            poolId: kit.poolId,
            words: kit.wordsText,
            adapter: b.adapter,
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );
  });

  group('the recovery kit age', () {
    test('status flags a kit older than a year, and a new kit clears it', () async {
      var now = DateTime.now().toUtc();
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A', clock: () => now);
      await a.sync.createPool();
      expect((await a.sync.status()).recoveryKitOld, isFalse);

      now = now.add(kRecoveryKitMaxAge + const Duration(hours: 1));
      expect((await a.sync.status()).recoveryKitOld, isTrue);

      // The fake server stamps receipt times from the real clock, so a kit made
      // now is fresh only when this device's clock is back at the real time.
      now = DateTime.now().toUtc();
      await a.sync.newRecoveryKit();
      await a.sync.confirmRecoveryKit();
      expect((await a.sync.status()).recoveryKitOld, isFalse);
    });
  });
}
