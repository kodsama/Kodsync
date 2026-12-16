import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

void main() {
  late FakeServer server;
  late Env env;
  late TestDevice a;

  setUp(() async {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
    a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
  });

  FakePool pool() => server.pools[a.sync.pool!.poolId]!;

  Future<PoolKeys> keysOf() async {
    final stored = (await storedPool(a.secrets))!;
    return PoolKeys(
      app: 'notes',
      poolId: pool().id,
      naming: unb64u(stored['naming']! as String),
      epochs: {
        for (final e in (stored['epochs']! as Map<String, Object?>).entries)
          int.parse(e.key): unb64u(e.value! as String),
      },
    );
  }

  Future<int> revOf(String localId) async =>
      pool().records[await (await keysOf()).recordId('notes', localId)]!.rev;

  /// Replaces the library record [collection]/[localId] with one sealed under
  /// the pool's keys and the verified head, one rev above what the server
  /// holds. A null [body] is a deletion.
  Future<void> replaceReserved(
    String collection,
    String localId,
    String? body,
  ) async {
    final keys = await keysOf();
    final id = await keys.recordId(collection, localId);
    final last = pool().chain.last;
    final data = await sealRecordData(
      keys: keys,
      collection: collection,
      localId: localId,
      body: body == null ? null : Uint8List.fromList(utf8.encode(body)),
      modifiedMs: 1,
      schema: 0,
      writerDeviceId: a.sync.device.id,
      writerHead: ChainHead(last.seq, last.hash),
      random: Random(8),
    );
    pool().seq++;
    pool().records[id] = FakeRec(
      (pool().records[id]?.rev ?? 0) + 1,
      pool().seq,
      body == null,
      b64u(data),
    );
  }

  /// Puts a record at [localId]'s server id as rev 1, sealed under the pool's
  /// keys and naming [head] as its writer's chain head.
  Future<void> plant(String localId, ChainHead head) async {
    final keys = await keysOf();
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
    pool().seq++;
    pool().records[await keys.recordId('notes', localId)] = FakeRec(
      1,
      pool().seq,
      false,
      b64u(data),
    );
  }

  test(
    'a conflict naming no stored record is pushed again from rev 0',
    () async {
      a.adapter.put('notes', 'n1', 'first', modifiedMs: 10);
      await a.sync.sync(a.adapter);
      pool().records.clear();
      a.adapter.put('notes', 'n1', 'second', modifiedMs: 20);

      final report = await a.sync.sync(a.adapter);

      expect(report.conflicts, 1);
      expect(pool().records, hasLength(1));
      expect(pool().records.values.single.rev, 1);
      expect(await a.adapter.pendingChanges(limit: 10), isEmpty);
    },
  );

  test(
    'a conflicting copy nobody can read is replaced by the local one',
    () async {
      a.adapter.put('notes', 'n1', 'mine', modifiedMs: 10);
      final keys = await keysOf();
      pool().seq++;
      pool().records[await keys.recordId('notes', 'n1')] = FakeRec(
        1,
        pool().seq,
        false,
        b64u(Uint8List.fromList(List.filled(200, 5))),
      );

      final report = await a.sync.sync(a.adapter);

      expect(report.conflicts, 1);
      expect((await revOf('n1')), 2);
      expect(a.adapter.text('notes', 'n1'), 'mine');
      expect(await a.adapter.pendingChanges(limit: 10), isEmpty);
    },
  );

  test(
    'a conflicting copy from another chain is reported and replaced',
    () async {
      a.adapter.put('notes', 'n1', 'mine', modifiedMs: 10);
      await plant(
        'n1',
        ChainHead(0, Uint8List.fromList(List.filled(kChainHashBytes, 9))),
      );

      final report = await a.sync.sync(a.adapter);

      expect(report.forks, hasLength(1));
      expect(report.forks.single.writerDeviceId, 'device-elsewhere');
      expect((await revOf('n1')), 2);
      expect(a.adapter.text('notes', 'n1'), 'mine');
      expect((await a.sync.status()).forks, hasLength(1));
    },
  );

  test('a pool of more than one page of unreadable records syncs', () async {
    for (var i = 0; i < 501; i++) {
      pool().seq++;
      pool().records['junk$i'] = FakeRec(
        1,
        pool().seq,
        false,
        b64u(Uint8List.fromList(List.filled(200, i & 0xff))),
      );
    }

    final first = await a.sync.sync(a.adapter);
    final second = await a.sync.sync(a.adapter);

    expect(first.unreadable, 501);
    expect(second.unreadable, 0);
  });

  test('a member record that does not parse is counted unreadable', () async {
    await replaceReserved(kMemberCollection, a.sync.device.id, '[1]');

    final report = await a.sync.sync(a.adapter);

    expect(report.unreadable, 1);
  });

  test('a deleted kit record clears the remembered kit', () async {
    await a.sync.newRecoveryKit();
    await a.sync.confirmRecoveryKit();
    expect((await storedPool(a.secrets))!['recovery'], isNotNull);
    await replaceReserved(kRecoveryCollection, kRecoveryId, null);

    await a.sync.sync(a.adapter);

    expect((await storedPool(a.secrets))!['recovery'], isNull);
  });

  test('a kit record that does not parse clears the remembered kit', () async {
    await a.sync.newRecoveryKit();
    await a.sync.confirmRecoveryKit();
    await replaceReserved(kRecoveryCollection, kRecoveryId, 'not json');

    final report = await a.sync.sync(a.adapter);

    expect(report.unreadable, 1);
    expect((await storedPool(a.secrets))!['recovery'], isNull);
  });
}
