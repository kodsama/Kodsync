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

  /// Runs joinPool on B with A scanning the QR. [digitsFor] maps the digits A
  /// shows to what the person types on B.
  Future<({PoolMembership? joined, bool? added, String qr})> pair({
    String? Function(String shown)? digitsFor,
    Future<String?> Function()? askDigits,
  }) async {
    String? qr;
    Future<bool>? added;
    String? shown;
    var done = false;
    try {
      final joined = await b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) {
          qr = text;
          added = a.sync.addDevice(
            text,
            showDigits: (d) => shown = d,
            cancelled: () => done,
          );
        },
        askDigits:
            askDigits ??
            () async {
              while (shown == null) {
                await _yield(Duration.zero);
              }
              return digitsFor!(shown!);
            },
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
    final r = await pair(digitsFor: (shown) => shown);
    expect(r.joined, isNotNull);
    expect(r.joined!.poolId, a.sync.pool!.poolId);
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    expect(r.added, isTrue);
  });

  test('wrong digits throw and leave the device out of the pool', () async {
    await expectLater(
      pair(digitsFor: (_) => '000 000'),
      throwsA(isA<DigitsMismatchException>()),
    );
    expect(b.sync.pool, isNull);
  });

  test('askDigits returning null cancels the offer', () async {
    String? qr;
    final joined = await b.sync.joinPool(
      adapter: b.adapter,
      showQr: (text) {
        qr = text;
        a.sync.addDevice(text, cancelled: () => true).ignore();
      },
      askDigits: () async => null,
    );
    expect(joined, isNull);
    expect(b.sync.pool, isNull);
    final c = await TestDevice.create(env, 'C');
    await c.sync.createPool();
    await expectLater(
      c.sync.readOffer(qr!),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test('an error while asking cancels the offer and is rethrown', () async {
    late String qr;
    await expectLater(
      b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) {
          qr = text;
          a.sync.addDevice(text, cancelled: () => true).ignore();
        },
        askDigits: () async => throw StateError('screen closed'),
      ),
      throwsA(isA<StateError>()),
    );
    final c = await TestDevice.create(env, 'C');
    await c.sync.createPool();
    await expectLater(
      c.sync.readOffer(qr),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test('an error from showQr cancels the offer', () async {
    late String qr;
    await expectLater(
      b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) {
          qr = text;
          throw StateError('no display');
        },
        askDigits: () async => '000 000',
      ),
      throwsA(isA<StateError>()),
    );
    await expectLater(
      a.sync.addDevice(qr),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test('a cancel while waiting cancels the offer and returns null', () async {
    late String qr;
    final joined = await b.sync.joinPool(
      adapter: b.adapter,
      showQr: (text) => qr = text,
      askDigits: () async => fail('no welcome came, so no digits are asked'),
      cancelled: () => true,
    );
    expect(joined, isNull);
    await expectLater(
      a.sync.addDevice(qr),
      throwsA(isA<OfferExpiredException>()),
    );
  });
}
