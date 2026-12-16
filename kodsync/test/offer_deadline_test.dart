import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// A clock the test moves forward only through [sleep], so a loop that never
/// ends shows up as a guard failure instead of a hung test.
class _FakeTime {
  DateTime now = DateTime.now().toUtc();
  int sleeps = 0;

  DateTime clock() => now;

  Future<void> sleep(Duration d) async {
    if (++sleeps > 1000) throw StateError('poll loop has no local deadline');
    now = now.add(d);
  }
}

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  test('waitForWelcome gives up after the offer lifetime even when the server never answers', () async {
    final time = _FakeTime();
    final joiner = await TestDevice.create(
      env,
      'J',
      sleep: time.sleep,
      clock: time.clock,
    );
    final offer = await joiner.sync.openOffer(adapter: joiner.adapter);

    final welcome = await joiner.sync.waitForWelcome(offer);

    expect(welcome, isNull);
    expect(time.sleeps, greaterThan(0), reason: 'the offer was polled');
  });

  test(
    'confirmationDigits stops at the offer lifetime when no reveal comes',
    () async {
      final time = _FakeTime();
      final member = await TestDevice.create(
        env,
        'M',
        sleep: time.sleep,
        clock: time.clock,
      );
      await member.sync.createPool();
      final joiner = await TestDevice.create(env, 'J');
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      final preview = await member.sync.readOffer(offer.qrText);
      final approval = await member.sync.approveOffer(preview);

      await expectLater(
        member.sync.confirmationDigits(approval),
        throwsA(isA<OfferExpiredException>()),
      );
    },
  );
}
