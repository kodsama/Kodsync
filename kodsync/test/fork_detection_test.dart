import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  FakePool poolOf(TestDevice d) => server.pools[d.sync.pool!.poolId]!;

  /// Writes a record sealed under [writer]'s pool keys, naming [head] as the
  /// writer's chain head. The server stores it as an honest copy would be: the
  /// fork is in the head the writer names, not in the seal.
  Future<String> plant(
    TestDevice writer, {
    required String localId,
    required ChainHead head,
  }) async {
    final pool = poolOf(writer);
    final stored = (await storedPool(writer.secrets))!;
    final keys = PoolKeys(
      app: 'notes',
      poolId: pool.id,
      naming: unb64u(stored['naming']! as String),
      epochs: {
        for (final e in (stored['epochs']! as Map<String, Object?>).entries)
          int.parse(e.key): unb64u(e.value! as String),
      },
    );
    final id = await keys.recordId('notes', localId);
    final data = await sealRecordData(
      keys: keys,
      collection: 'notes',
      localId: localId,
      body: Uint8List.fromList(utf8.encode('planted')),
      modifiedMs: 1,
      schema: 1,
      writerDeviceId: 'device-elsewhere',
      writerHead: head,
      random: Random(7),
    );
    pool.seq++;
    pool.records[id] = FakeRec(1, pool.seq, false, b64u(data));
    return id;
  }

  test(
    'a record written on another chain is reported and not applied',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final otherHash = Uint8List.fromList(List.filled(kChainHashBytes, 9));
      final id = await plant(
        a,
        localId: 'forged',
        head: ChainHead(0, otherHash),
      );

      final report = await a.sync.sync(a.adapter);

      expect(report.forks, hasLength(1));
      final fork = report.forks.single;
      expect(fork.recordId, id);
      expect(fork.writerDeviceId, 'device-elsewhere');
      expect(fork.writerSeq, 0);
      expect(fork.writerHash, otherHash);
      expect(fork.ourHash, isNot(otherHash));
      expect(fork.ourHash, isNotNull);
      expect(a.adapter.text('notes', 'forged'), isNull);
    },
  );

  test('a head the chain does not reach is reported after a fetch', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    await plant(
      a,
      localId: 'beyond',
      head: ChainHead(99, Uint8List(kChainHashBytes)),
    );

    final report = await a.sync.sync(a.adapter);

    expect(report.forks, hasLength(1));
    expect(report.forks.single.writerSeq, 99);
    expect(report.forks.single.ourHash, isNull);
    expect(a.adapter.text('notes', 'beyond'), isNull);
  });

  test('a recorded fork is still reported by status after a restart', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    await plant(
      a,
      localId: 'kept',
      head: ChainHead(0, Uint8List.fromList(List.filled(kChainHashBytes, 3))),
    );
    await a.sync.sync(a.adapter);

    final again = await a.restart(env);
    final status = await again.sync.status();

    expect(status.forks, hasLength(1));
    expect(status.forks.single.writerSeq, 0);
  });

  test('an honest writer ahead of a stale device is not a fork', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    // B stops syncing here, so the chain moves past what it holds.
    await a.sync.rotateDeviceKeys();
    await a.sync.sync(a.adapter);
    a.adapter.put('notes', 'honest', 'hi', modifiedMs: 2);
    await a.sync.sync(a.adapter);

    final report = await b.sync.sync(b.adapter);

    expect(report.forks, isEmpty);
    expect((await b.sync.status()).forks, isEmpty);
    expect(b.adapter.text('notes', 'honest'), 'hi');
  });

  /// Serves the chain with its newest entry held back on the first read, as a
  /// device would see it if the entry landed after that read. The entry comes
  /// back on the next read.
  Future<({TestDevice a, TestDevice b, String poolId})> stale() async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    // An owner entry changes neither the device list, the keys nor the epoch,
    // so holding it back leaves every other check unchanged.
    await a.sync.transferOwnership(b.sync.device.id);
    a.adapter.put('notes', 'fresh', 'hi', modifiedMs: 2);
    await a.sync.sync(a.adapter);
    return (a: a, b: b, poolId: a.sync.pool!.poolId);
  }

  void holdBackNewestChainEntry({required String poolId}) {
    FakeChainEntry? held;
    var pulled = false;
    server.intercept = (r) {
      if (r.method != 'GET') return null;
      final pool = server.pools[poolId]!;
      if (r.url.path.endsWith('/records')) {
        pulled = true;
      } else if (r.url.path.endsWith('/chain')) {
        // Held until the record pull starts, so the first read is stale and
        // the record is judged only after the refetch that follows it.
        if (!pulled && held == null) {
          held = pool.chain.removeLast();
        } else if (pulled && held != null) {
          pool.chain.add(held!);
          held = null;
        }
      }
      return null;
    };
  }

  test(
    'a record one entry past the first chain read is judged after a refetch',
    () async {
      final s = await stale();
      holdBackNewestChainEntry(poolId: s.poolId);

      final report = await s.b.sync.sync(s.b.adapter);

      expect(report.forks, isEmpty);
      expect(s.b.adapter.text('notes', 'fresh'), 'hi');
    },
  );
}
