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

  test(
    'a failed leave keeps the old pool and drops the new admission',
    () async {
      final oldPoolId = b.sync.pool!.poolId;
      server.intercept = (r) =>
          r.method == 'GET' && r.url.path == '/v1/pools/$oldPoolId'
          ? http.Response('', 500)
          : null;

      await expectLater(_pair(a, b), throwsA(isA<Exception>()));

      expect(b.sync.pool!.poolId, oldPoolId);
      final newPool = server.pools[a.sync.pool!.poolId]!;
      expect(newPool.devices[b.sync.device.id]?.status, 'removed');
    },
  );

  test(
    'a leave still removes the device when its name record is refused',
    () async {
      final poolId = b.sync.pool!.poolId;
      server.intercept = (r) =>
          r.method == 'POST' && r.url.path == '/v1/pools/$poolId/records'
          ? http.Response('', 500)
          : null;

      await b.sync.leavePool(adapter: b.adapter);

      expect(b.sync.pool, isNull);
      expect(
        server.pools[poolId]!.devices[b.sync.device.id]?.status,
        'removed',
      );
    },
  );

  test('removing a device survives a refused tombstone for its name', () async {
    final poolId = owner.sync.pool!.poolId;
    var refused = 0;
    server.intercept = (r) {
      if (refused > 0 ||
          r.method != 'POST' ||
          r.url.path != '/v1/pools/$poolId/records') {
        return null;
      }
      refused++;
      return http.Response('', 500);
    };

    await owner.sync.removeDevice(b.sync.device.id);

    expect(refused, 1);
    expect(server.pools[poolId]!.devices[b.sync.device.id]?.status, 'removed');
  });
}
