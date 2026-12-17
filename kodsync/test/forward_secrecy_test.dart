import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// The pool keys a device keeps in its secret store, as they stand now.
Future<PoolKeys> _keysOf(TestDevice d, String poolId) async {
  final j = (await storedPool(d.secrets))!;
  return PoolKeys(
    app: 'notes',
    poolId: poolId,
    naming: unb64u(j['naming']! as String),
    epochs: {
      for (final e in (j['epochs']! as Map<String, Object?>).entries)
        int.parse(e.key): unb64u(e.value! as String),
    },
    auths: {
      for (final e in (j['auths']! as Map<String, Object?>).entries)
        int.parse(e.key): unb64u(e.value! as String),
    },
  );
}

int _epochOf(String data) =>
    ByteData.sublistView(unb64u(data), 2, 6).getUint32(0);

/// Two devices on one pool, the second joined through the first. The first
/// writes one record. Returns the server's record data as it stood before any
/// rotation, and the second device's keys then.
class _Pool {
  _Pool(this.server, this.a, this.b, this.poolId);

  final FakeServer server;
  final TestDevice a;
  final TestDevice b;
  final String poolId;

  FakePool get pool => server.pools[poolId]!;

  Map<String, String> records() => {
    for (final e in pool.records.entries) e.key: e.value.data,
  };
}

Future<_Pool> _twoDevices(FakeServer server, Env env) async {
  final a = await TestDevice.create(env, 'A');
  await a.sync.createPool();
  final poolId = a.sync.pool!.poolId;
  a.adapter.put('notes', 'n1', 'secret one', modifiedMs: 1);
  await a.sync.sync(a.adapter);
  final b = await TestDevice.create(env, 'B');
  await b.joinThrough(a);
  await b.sync.sync(b.adapter);
  return _Pool(server, a, b, poolId);
}

var _removed = 0;

/// Makes a rotation due the way the app does: [a] removes a third device while
/// the server refuses the rotation, so the next sync of [a] runs it.
Future<void> _dueRotation(FakeServer server, Env env, TestDevice a) async {
  final c = await TestDevice.create(env, 'R${++_removed}');
  await c.joinThrough(a);
  await removeWithRotationRefused(server, a, c);
}

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  test('re-sealing moves every record to the new epoch and the old key goes at the floor rise', () async {
    final p = await _twoDevices(server, env);
    final captured = p.records();
    final before = await _keysOf(p.b, p.poolId);
    expect(before.epochs.keys, [1]);

    await _dueRotation(server, env, p.a);
    final rotated = await p.a.sync.sync(p.a.adapter);
    expect(rotated.rotated, isTrue);
    await p.b.sync.sync(p.b.adapter);
    expect(p.pool.floor, 2, reason: 'every active device has acknowledged 2');

    // B's floor read came before its ack, so the drop waits for its next sync.
    expect((await _keysOf(p.b, p.poolId)).epochs.keys, [1, 2]);
    await p.b.sync.sync(p.b.adapter);
    expect((await _keysOf(p.b, p.poolId)).epochs.keys, [2]);

    for (final data in p.records().values) {
      expect(_epochOf(data), 2, reason: 'no record is left under epoch 1');
    }
    // The third device's member record and its tombstone came after the capture.
    expect(
      p.records().keys,
      containsAll(captured.keys),
      reason: 're-sealing keeps every record id',
    );
  });

  test(
    'a high-sensitivity record keeps its padding bucket through rotation',
    () async {
      final p = await _twoDevices(server, env);
      p.a.adapter.put(
        'notes',
        'location',
        'home',
        modifiedMs: 2,
        sensitivity: Sensitivity.high,
      );
      await p.a.sync.sync(p.a.adapter);
      final captured = p.records();
      final sizes = {
        for (final e in captured.entries) e.key: unb64u(e.value).length,
      };
      // A high record sealed from 4096 bytes: its clear header, the padded
      // plaintext and the seal overhead fall in this range.
      expect(
        sizes.values,
        contains(
          predicate<int>(
            (n) => n >= kHeaderBytes + 4096 && n <= kRecordOverhead + 4096,
          ),
        ),
      );

      await _dueRotation(server, env, p.a);
      await p.a.sync.sync(p.a.adapter);
      for (final e in captured.entries) {
        final data = unb64u(p.pool.records[e.key]!.data);
        expect(_epochOf(p.pool.records[e.key]!.data), 2);
        expect(
          data.length,
          sizes[e.key],
          reason: 'record ${e.key} changed size',
        );
      }
    },
  );

  test('a recovery record with another wrap key is refused before a rotation wraps for it', () async {
    final p = await _twoDevices(server, env);
    final keys = await _keysOf(p.a, p.poolId);
    final recordId = await keys.recordId(kRecoveryCollection, kRecoveryId);
    final stored = p.pool.records[recordId]!;
    final current = await openRecordData(
      keys: keys,
      recordId: recordId,
      data: unb64u(stored.data),
    );
    // Same kit keys, so only the wrap key differs: the public check passes and
    // only the chain's commitment can refuse it.
    final swapped =
        jsonDecode(utf8.decode(current.body)) as Map<String, Object?>;
    swapped['wrapKey'] = b64u(Uint8List.fromList(List.filled(64, 9)));
    final sealed = await sealRecordData(
      keys: keys,
      collection: kRecoveryCollection,
      localId: kRecoveryId,
      body: utf8.encode(jsonEncode(swapped)),
      modifiedMs: current.modifiedMs + 1,
      schema: current.schema,
      writerDeviceId: current.writerDeviceId,
      writerHead: current.writerHead,
      random: Random(3),
    );
    p.pool.records[recordId] = FakeRec(
      stored.rev + 1,
      stored.seq + 1000,
      false,
      b64u(sealed),
    );

    await _dueRotation(server, env, p.a);
    await expectLater(
      p.a.sync.sync(p.a.adapter),
      throwsA(isA<IntegrityException>()),
    );
    expect(
      _epochOf(p.pool.records[recordId]!.data),
      1,
      reason: 'nothing was wrapped for the swapped key',
    );
  });

  test('a device that later leaks its keys cannot open records captured before the rotation', () async {
    final p = await _twoDevices(server, env);
    final captured = p.records();
    final beforeKeys = await _keysOf(p.b, p.poolId);
    final ownedId = await beforeKeys.recordId('notes', 'n1');
    final oldBlob = captured[ownedId]!;

    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);
    await p.b.sync.sync(p.b.adapter);
    await p.b.sync.sync(p.b.adapter);
    final leaked = await _keysOf(p.b, p.poolId);

    final opened = await openRecordData(
      keys: beforeKeys,
      recordId: ownedId,
      data: unb64u(oldBlob),
    );
    expect(opened.localId, 'n1', reason: 'the old keys open the old record');
    await expectLater(
      openRecordData(keys: leaked, recordId: ownedId, data: unb64u(oldBlob)),
      throwsA(isA<IntegrityException>()),
    );
  });

  test('record ids do not change when the epoch-1 key is gone', () async {
    final p = await _twoDevices(server, env);
    final beforeKeys = await _keysOf(p.b, p.poolId);
    final id = await beforeKeys.recordId('notes', 'n1');

    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);
    await p.b.sync.sync(p.b.adapter);
    await p.b.sync.sync(p.b.adapter);
    final leaked = await _keysOf(p.b, p.poolId);
    expect(leaked.epochs.containsKey(1), isFalse);
    expect(await leaked.recordId('notes', 'n1'), id);
    // The id is HMAC under the naming key, computed here without PoolKeys so a
    // change to PoolKeys.recordId cannot hide behind itself.
    final mac = hmacSha512(leaked.naming, cat([lpStr('notes'), lpStr('n1')]));
    expect(id, b64u(mac.sublist(0, 16)));
    expect(await leaked.keyword(), await beforeKeys.keyword());
  });

  test('a recovery kit made between an ack and the floor rise opens every live record', () async {
    final p = await _twoDevices(server, env);
    final c = await TestDevice.create(env, 'C');
    await c.joinThrough(p.a);
    await c.sync.sync(c.adapter);

    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);
    await p.b.sync.sync(p.b.adapter);
    expect(p.pool.floor, 1, reason: 'C has not acknowledged yet');
    expect((await _keysOf(p.a, p.poolId)).epochs.keys, [1, 2]);

    final kit = await p.a.sync.newRecoveryKit();
    await p.a.sync.confirmRecoveryKit();

    final d = await TestDevice.create(env, 'D');
    await recoverPool(
      d.sync,
      poolId: p.poolId,
      words: kit.words.join(' '),
      adapter: d.adapter,
    );
    await d.sync.sync(d.adapter);
    expect(
      String.fromCharCodes(d.adapter.rows['notes/n1']!.body!),
      'secret one',
    );
  });

  test('after the floor rises, a recovered device trusts the first epoch it receives by its chain commitment', () async {
    final p = await _twoDevices(server, env);
    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);
    await p.b.sync.sync(p.b.adapter);
    await p.b.sync.sync(p.b.adapter);
    await p.a.sync.sync(p.a.adapter);
    expect(p.pool.floor, 2);
    expect((await _keysOf(p.a, p.poolId)).epochs.keys, [2]);

    final kit = await p.a.sync.newRecoveryKit();
    await p.a.sync.confirmRecoveryKit();
    final d = await TestDevice.create(env, 'D');
    await recoverPool(
      d.sync,
      poolId: p.poolId,
      words: kit.words.join(' '),
      adapter: d.adapter,
    );
    await d.sync.sync(d.adapter);
    expect((await _keysOf(d, p.poolId)).epochs.keys, [2]);
    expect(
      String.fromCharCodes(d.adapter.rows['notes/n1']!.body!),
      'secret one',
    );
  });

  test('with the floor below the current epoch, a device keeps every key from the floor up and the kit opens every record', () async {
    final p = await _twoDevices(server, env);
    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);
    await p.b.sync.sync(p.b.adapter);
    expect(p.pool.floor, 2);

    // A rotates again before B has acknowledged epoch 3, so the floor (2) is
    // below the current epoch (3). A must keep epoch 2 for the kit.
    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);
    expect(p.pool.epoch, 3);
    expect(p.pool.floor, 2);
    expect((await _keysOf(p.a, p.poolId)).epochs.keys, [2, 3]);

    final kit = await p.a.sync.newRecoveryKit();
    await p.a.sync.confirmRecoveryKit();
    final d = await TestDevice.create(env, 'D');
    await recoverPool(
      d.sync,
      poolId: p.poolId,
      words: kit.words.join(' '),
      adapter: d.adapter,
    );
    await d.sync.sync(d.adapter);
    expect(
      String.fromCharCodes(d.adapter.rows['notes/n1']!.body!),
      'secret one',
    );
  });

  test('an ack refused mid pass is retried after a rotation, and every record ends under the new epoch', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final poolId = a.sync.pool!.poolId;
    final pool = server.pools[poolId]!;
    a.adapter.put('notes', 'n1', 'one', modifiedMs: 1);
    await a.sync.sync(a.adapter);

    a.adapter.put('notes', 'n2', 'two', modifiedMs: 2);
    await _dueRotation(server, env, a);
    // The server refuses every acknowledgement of epoch 2, as if a rotation had
    // landed while this device was re-sealing. Set after the joiner's own ack.
    server.intercept = (r) => r.url.path.endsWith('/epochs/2/ack')
        ? http.Response(
            jsonEncode({
              'error': {'code': 'epoch_conflict', 'message': 'x'},
            }),
            409,
            headers: {'content-type': 'application/json'},
          )
        : null;
    await a.sync.sync(a.adapter);
    expect(pool.epoch, 2);
    expect(pool.floor, 1, reason: 'the ack was refused');

    // A later sync reads n2 under epoch 2 with the pass already past it.
    await a.sync.sync(a.adapter);
    expect(pool.floor, 1);

    server.intercept = null;
    await _dueRotation(server, env, a);
    await a.sync.sync(a.adapter);
    expect(pool.epoch, 3);
    expect(pool.floor, 3, reason: 'the pass restarted and acknowledged 3');
    for (final data in pool.records.values.map((r) => r.data)) {
      expect(_epochOf(data), 3, reason: 'nothing is left under epoch 2');
    }
    expect(String.fromCharCodes(a.adapter.rows['notes/n2']!.body!), 'two');
  });

  test('a server head below the rev this device stored is not re-sealed under the new epoch', () async {
    final p = await _twoDevices(server, env);
    final oldData = p.records();
    final keys = await _keysOf(p.a, p.poolId);
    final id = await keys.recordId('notes', 'n1');
    p.a.adapter.put('notes', 'n1', 'two', modifiedMs: 2);
    await p.a.sync.sync(p.a.adapter);
    expect(p.pool.records[id]!.rev, 2);

    // The server presents the epoch 1 copy from before the edit as its head.
    p.pool.records[id]!
      ..rev = 1
      ..data = oldData[id]!;
    await _dueRotation(server, env, p.a);
    await p.a.sync.sync(p.a.adapter);

    expect(p.pool.records[id]!.rev, 1, reason: 'nothing was published');
    expect(p.pool.records[id]!.data, oldData[id]);
    expect(String.fromCharCodes(p.a.adapter.rows['notes/n1']!.body!), 'two');
  });

  test(
    'wraps of one pool that carry different naming keys are refused',
    () async {
      final p = await _twoDevices(server, env);
      await _dueRotation(server, env, p.a);
      await p.a.sync.sync(p.a.adapter);

      final keys = await _keysOf(p.a, p.poolId);
      final forged = await wrapEpochKey(
        app: 'notes',
        poolId: p.poolId,
        recipient: p.b.sync.device.id,
        recipientPub: p.b.sync.device.boxPub,
        chain: keys.key(1),
        epochKey: EpochKey(
          epoch: 2,
          key: keys.key(2),
          auth: keys.authOf(2),
          naming: Uint8List(64)..fillRange(0, 64, 7),
        ),
        random: Random(1),
      );
      p.pool.wraps.removeWhere(
        (w) => w.recipient == p.b.sync.device.id && w.epoch == 2,
      );
      p.pool.wraps.add((
        recipient: p.b.sync.device.id,
        epoch: 2,
        blob: b64u(forged),
      ));

      await expectLater(
        p.b.sync.sync(p.b.adapter),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('naming'),
          ),
        ),
      );
    },
  );
}
