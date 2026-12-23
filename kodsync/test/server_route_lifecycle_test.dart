import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show FakePool, FakeServer;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/scenarios.dart';

/// A pool whose only route is a server: leaving and deleting must reach it.
void main() {
  late FakeServer fake;
  late Env env;

  setUp(() {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
  });

  Future<TestDevice> serverPool(String name) async {
    final d = await TestDevice.create(env, name);
    await d.sync.createPool(routes: const [PoolRoute.server()]);
    d.adapter.put('notes', 'n1', 'x', modifiedMs: 1);
    await d.sync.sync(d.adapter);
    return d;
  }

  FakePool poolOf(TestDevice d) =>
      fake.pools[normalizePoolId(d.sync.pool!.poolId)]!;

  List<String> files(FakePool pool) => pool.files.keys.toList()..sort();

  void serverDown() =>
      fake.intercept = (_) => throw const SocketException('down');

  test('a leave puts the removal on the server', () async {
    final a = await serverPool('A');
    final pool = poolOf(a);
    final before = files(pool).length;
    await a.sync.leavePool(adapter: a.adapter);
    expect(a.sync.pool, isNull);
    expect(files(pool), hasLength(before + 1), reason: 'the removal segment');
  });

  test('a leave the server does not take throws and keeps the pool', () async {
    final a = await serverPool('A');
    serverDown();
    await expectLater(
      a.sync.leavePool(adapter: a.adapter),
      throwsA(isA<RouteUnavailableException>()),
    );
    expect(a.sync.pool, isNotNull);
    expect(a.adapter.wipes, 0);
  });

  test('the last device leaving with deletePoolIfLast deletes the pool on '
      'the server', () async {
    final a = await serverPool('A');
    final pool = poolOf(a);
    await a.sync.leavePool(adapter: a.adapter, deletePoolIfLast: true);
    expect(a.sync.pool, isNull);
    expect(files(pool), hasLength(1), reason: 'the tombstone alone stays');
  });

  test('a delete leaves the tombstone alone on the server', () async {
    final a = await serverPool('A');
    final pool = poolOf(a);
    await a.sync.deletePool();
    expect(a.sync.pool, isNull);
    expect(files(pool), hasLength(1));
  });

  test('a delete with the server down throws and keeps the pool', () async {
    final a = await serverPool('A');
    final pool = poolOf(a);
    final before = files(pool);
    serverDown();
    await expectLater(
      a.sync.deletePool(),
      throwsA(isA<RouteUnavailableException>()),
    );
    expect(a.sync.pool, isNotNull);
    fake.intercept = null;
    expect(files(pool), before);
  });

  test('a join with deleteOldPoolIfLast deletes the pool this device was '
      'last in', () async {
    final a = await serverPool('A');
    final b = await serverPool('B');
    final old = poolOf(b);
    await b.joinThrough(a, deleteOldPoolIfLast: true);
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    expect(files(old), hasLength(1), reason: 'the tombstone alone stays');
  });

  test('a join without deleteOldPoolIfLast only leaves the old pool', () async {
    final a = await serverPool('A');
    final b = await serverPool('B');
    final old = poolOf(b);
    final before = files(old).length;
    await b.joinThrough(a);
    expect(files(old), hasLength(before + 1), reason: 'the removal segment');
  });

  test('a server that moved is re-pointed, and a member that reached the '
      'pool only through it makes the same move', () async {
    final a = await serverPool('A');
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    final old = PoolRoute.server(Uri.parse('https://sync.test'));
    final moved = PoolRoute.server(Uri.parse('https://moved.test'));
    // The old address answers no more; the same server answers at the new one.
    fake.intercept = (r) =>
        r.url.host == 'sync.test' ? throw const SocketException('moved') : null;

    await a.sync.moveRoute(old, moved);
    expect(a.sync.pool!.routes, [moved]);
    a.adapter.put('notes', 'n2', 'after the move', modifiedMs: 2);
    await a.sync.sync(a.adapter);

    await b.sync.moveRoute(old, moved);
    await b.sync.sync(b.adapter);
    expect(b.adapter.text('notes', 'n2'), 'after the move');
    expect(b.sync.pool!.routes, [moved]);
  });

  test('a move from a route the pool does not have is refused', () async {
    final a = await serverPool('A');
    await expectLater(
      a.sync.moveRoute(
        PoolRoute.server(Uri.parse('https://other.test')),
        PoolRoute.server(Uri.parse('https://moved.test')),
      ),
      throwsArgumentError,
    );
  });

  test('a move to a server that cannot be reached changes nothing', () async {
    final a = await serverPool('A');
    final old = PoolRoute.server(Uri.parse('https://sync.test'));
    fake.intercept = (r) => r.url.host == 'gone.test'
        ? throw const SocketException('unreachable')
        : null;
    await expectLater(
      a.sync.moveRoute(old, PoolRoute.server(Uri.parse('https://gone.test'))),
      throwsA(anything),
    );
    expect(a.sync.pool!.routes, [old]);
    a.adapter.put('notes', 'n2', 'still on the old server', modifiedMs: 2);
    await a.sync.sync(a.adapter);
  });

  test('a welcome is not acted on before the digits are accepted: the new '
      'device signs in to none of its routes', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool(
      routes: const [PoolRoute.peers(), PoolRoute.server()],
    );
    final b = await TestDevice.create(env, 'B', peerHosts: const ['127.0.0.1']);
    var signIns = 0;
    fake.intercept = (r) {
      if (r.url.path == '/v1/sessions' && r.body.contains(b.sync.device.id)) {
        signIns++;
      }
      return null;
    };
    final offer = await b.sync.openOffer(adapter: b.adapter, viaServer: false);
    final approval = await a.sync.approveOffer(
      await a.sync.readOffer(offer.qrText),
    );
    final (welcome, digits) = await admitOffer(a.sync, approval, b.sync, offer);
    expect(welcome, isNotNull);
    expect(signIns, 0, reason: 'nothing the welcome names was contacted');

    await b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter);
    expect(signIns, greaterThan(0));
  });

  test('a server that refuses a sync for now keeps its code and details in '
      'the route outcome', () async {
    final a = await serverPool('A');
    fake.intercept = (r) => r.url.path.contains('/files')
        ? http.Response(
            jsonEncode({
              'error': {'code': 'rate_limited', 'message': 'slow down'},
            }),
            429,
            headers: {'content-type': 'application/json', 'retry-after': '7'},
          )
        : null;
    a.adapter.put('notes', 'n2', 'y', modifiedMs: 2);
    final report = await a.sync.sync(a.adapter);
    final error = report.routes.single.error;
    expect(
      error,
      isA<RouteUnavailableException>()
          .having((e) => e.code, 'code', 'rate_limited')
          .having(
            (e) => (e.cause! as SyncApiException).details['retryAfter'],
            'retryAfter',
            7,
          ),
    );
  });
}
