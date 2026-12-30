import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/admit.dart';

Future<void> _pair(TestDevice member, TestDevice joiner) async {
  final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
  final approval = await member.sync.approveOffer(
    await member.sync.readOffer(offer.qrText),
  );
  final (welcome, digits) = await admitOffer(
    member.sync,
    approval,
    joiner.sync,
    offer,
  );
  await joiner.sync.acceptWelcome(
    welcome!,
    digits: digits,
    adapter: joiner.adapter,
  );
}

void main() {
  late FakeServer server;
  late Env env;
  late TestDevice a;
  late TestDevice owner;
  late TestDevice b;

  /// B belongs to a pool owned by [owner], and is then offered to A's pool.
  setUp(() async {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
    a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    owner = await TestDevice.create(env, 'O');
    await owner.sync.createPool();
    b = await TestDevice.create(env, 'B');
    await _pair(owner, b);
  });

  test(
    'an old pool that already dropped the device does not block the join',
    () async {
      await owner.sync.removeDevice(b.sync.device.id);
      final oldPoolId = b.sync.pool!.poolId;

      await _pair(a, b);

      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
      expect(b.sync.pool!.poolId, isNot(oldPoolId));
    },
  );

  test('a join that replaces the pool keeps nothing the old pool kept beside '
      'its body', () async {
    for (final name in ['invite-seen', 'recover-seen']) {
      await b.secrets.write(
        'kodsync.notes.$name',
        Uint8List.fromList([1, 2, 3]),
      );
    }
    await _pair(a, b);
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    expect(await b.secrets.read('kodsync.notes.recover-seen'), isNull);
    final seen = await b.secrets.read('kodsync.notes.invite-seen');
    expect(seen, isNot([1, 2, 3]));
  });

  test('a failed leave keeps the old pool', () async {
    final oldPoolId = b.sync.pool!.poolId;
    // The old pool's server takes nothing, so the removal never reaches it.
    server.intercept = (r) =>
        r.method == 'PUT' &&
            r.url.path.startsWith('/v1/pools/$oldPoolId/files/feeds/')
        ? http.Response('', 503)
        : null;

    await expectLater(_pair(a, b), throwsA(isA<Exception>()));

    expect(b.sync.pool!.poolId, oldPoolId);
  });

  test('a failed leave leaves the welcome usable for a retry', () async {
    final oldPoolId = b.sync.pool!.poolId;
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final approval = await a.sync.approveOffer(
      await a.sync.readOffer(offer.qrText),
    );
    final (welcome, digits) = await admitOffer(a.sync, approval, b.sync, offer);
    server.intercept = (r) =>
        r.method == 'PUT' &&
            r.url.path.startsWith('/v1/pools/$oldPoolId/files/feeds/')
        ? http.Response('', 503)
        : null;

    await expectLater(
      b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter),
      throwsA(isA<Exception>()),
    );
    expect(b.sync.pool!.poolId, oldPoolId);

    server.intercept = null;
    await b.sync.acceptWelcome(welcome, digits: digits, adapter: b.adapter);
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
  });
}
