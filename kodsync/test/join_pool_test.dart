import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// Polling loops yield to the event loop so the two devices interleave.
Future<void> _yield(Duration _) => Future<void>.delayed(Duration.zero);

void main() {
  late Env env;
  late TestDevice a;
  late TestDevice b;
  setUp(() async {
    env = Env(Uri.parse('https://sync.test'), FakeServer().client);
    a = await TestDevice.create(env, 'A', sleep: _yield);
    await a.sync.createPool();
    b = await TestDevice.create(env, 'B', sleep: _yield);
  });

  /// Runs joinPool on B with A scanning the QR. [confirm] is the person's
  /// answer on A to whether A's digits match the ones B shows.
  Future<({PoolMembership? joined, bool? added, String qr})> pair({
    required bool Function(String member, String joiner) confirm,
  }) async {
    String? qr;
    Future<bool>? added;
    String? onB;
    var done = false;
    try {
      final joined = await b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) {
          qr = text;
          added = a.sync.addDevice(
            text,
            confirmDigits: (d) async {
              while (onB == null) {
                await _yield(Duration.zero);
              }
              return confirm(d, onB!);
            },
            cancelled: () => done,
          );
          added!.whenComplete(() => done = true).ignore();
        },
        confirmDigits: (d) {
          onB = d;
          return true;
        },
        cancelled: () => done,
      );
      return (joined: joined, added: await added, qr: qr!);
    } catch (_) {
      // A's wait for the join never ends once B has given up.
      done = true;
      await added?.catchError((_) => false);
      rethrow;
    }
  }

  test('joinPool and addDevice pair two devices', () async {
    final r = await pair(confirm: (member, joiner) => member == joiner);
    expect(r.joined, isNotNull);
    expect(r.joined!.poolId, a.sync.pool!.poolId);
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    expect(r.added, isTrue);
  });

  test('digits the person refuses send nothing and join nothing', () async {
    final r = await pair(confirm: (_, _) => false);
    expect(r.added, isFalse);
    expect(r.joined, isNull);
    expect(b.sync.pool, isNull);
    final c = await TestDevice.create(env, 'C');
    await c.sync.createPool();
    await expectLater(
      c.sync.readOffer(r.qr),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test(
    'an error while showing the digits cancels the offer and is rethrown',
    () async {
      late String qr;
      var done = false;
      await expectLater(
        b.sync.joinPool(
          adapter: b.adapter,
          showQr: (text) {
            qr = text;
            a.sync
                .addDevice(
                  text,
                  confirmDigits: (_) => true,
                  cancelled: () => done,
                )
                .ignore();
          },
          confirmDigits: (_) => throw StateError('screen closed'),
        ),
        throwsA(isA<StateError>()),
      );
      done = true;
      final c = await TestDevice.create(env, 'C');
      await c.sync.createPool();
      await expectLater(
        c.sync.readOffer(qr),
        throwsA(isA<OfferExpiredException>()),
      );
    },
  );

  test('an error from showQr cancels the offer', () async {
    late String qr;
    await expectLater(
      b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) {
          qr = text;
          throw StateError('no display');
        },
        confirmDigits: (_) => true,
      ),
      throwsA(isA<StateError>()),
    );
    await expectLater(
      a.sync.addDevice(qr, confirmDigits: (_) => true),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test('a cancel while waiting cancels the offer and returns null', () async {
    late String qr;
    final joined = await b.sync.joinPool(
      adapter: b.adapter,
      showQr: (text) => qr = text,
      confirmDigits: (_) => fail('no member answered, so no digits are shown'),
      cancelled: () => true,
    );
    expect(joined, isNull);
    await expectLater(
      a.sync.addDevice(qr, confirmDigits: (_) => true),
      throwsA(isA<OfferExpiredException>()),
    );
  });
}
