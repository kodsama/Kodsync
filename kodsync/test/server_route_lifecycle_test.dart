import 'dart:io';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show FakePool, FakeServer;
import 'package:test/test.dart';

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
}
