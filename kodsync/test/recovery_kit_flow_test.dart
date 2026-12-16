import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/kit.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

void main() {
  group('recovery kit flows on a hosted pool', () {
    late FakeServer server;
    late TestDevice a;
    late TestDevice b;
    late RecoveryKit first;

    setUp(() async {
      server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      first = await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
      server.recoveryWait = const Duration(hours: 72);
    });

    test(
      'the first kit recovers the pool, and words that name no kit fail',
      () async {
        final attempt = await b.sync.recover(
          poolId: first.poolId,
          words: first.wordsText,
        );
        expect(attempt.deviceId, b.sync.device.id);

        final other = await encodeBip39(
          randomBytes(Random(7), kRecoveryEntropyBytes),
        );
        await expectLater(
          b.sync.recover(poolId: first.poolId, words: other.join(' ')),
          throwsA(isA<WrongRecoveryWordsException>()),
        );
        expect(await a.sync.checkRecoveryWords(other.join(' ')), isFalse);
      },
    );

    test('the old words recover until the new kit is confirmed', () async {
      final next = await a.sync.newRecoveryKit();
      expect(next.wordsText, isNot(first.wordsText));

      expect(await a.sync.checkRecoveryWords(first.wordsText), isTrue);
      expect(await a.sync.checkRecoveryWords(next.wordsText), isFalse);
      final attempt = await b.sync.recover(
        poolId: first.poolId,
        words: first.wordsText,
      );
      expect(attempt.deviceId, b.sync.device.id);
    });

    test(
      'after confirm the old words fail and the new words recover',
      () async {
        final next = await a.sync.newRecoveryKit();
        await a.sync.confirmRecoveryKit();

        expect(await a.sync.checkRecoveryWords(first.wordsText), isFalse);
        expect(await a.sync.checkRecoveryWords(next.wordsText), isTrue);
        await expectLater(
          b.sync.recover(poolId: first.poolId, words: first.wordsText),
          throwsA(isA<WrongRecoveryWordsException>()),
        );
        final attempt = await b.sync.recover(
          poolId: first.poolId,
          words: next.wordsText,
        );
        expect(attempt.deviceId, b.sync.device.id);
      },
    );

    test('an unconfirmed kit is dropped by the next newRecoveryKit', () async {
      final unconfirmed = await a.sync.newRecoveryKit();
      final replacement = await a.sync.newRecoveryKit();
      expect(replacement.wordsText, isNot(unconfirmed.wordsText));
      await a.sync.confirmRecoveryKit();

      expect(await a.sync.checkRecoveryWords(unconfirmed.wordsText), isFalse);
      expect(await a.sync.checkRecoveryWords(replacement.wordsText), isTrue);
    });

    test("the server indexes the package of the chain's current kit", () async {
      final poolId = a.sync.pool!.poolId;
      final next = await a.sync.newRecoveryKit();
      final firstId = b64u(await kitIdOf(await decodeBip39(first.wordsText)));
      final nextId = b64u(await kitIdOf(await decodeBip39(next.wordsText)));
      expect(server.pools[poolId]!.kits.keys, [firstId]);

      await a.sync.confirmRecoveryKit();
      expect(server.pools[poolId]!.kits.keys, [nextId]);

      final api = SyncApi(
        Uri.parse('https://sync.test'),
        client: server.client,
      );
      expect(await api.getKit(unb64u(nextId)), isNotEmpty);
      await expectLater(
        api.getKit(unb64u(firstId)),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'kit_not_found',
          ),
        ),
      );
    });
  });
}
