import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

Uint8List _bytes(String s) => Uint8List.fromList(utf8.encode(s));

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  test('a device key from an earlier release is a typed refusal', () async {
    final secrets = MemorySecretStore();
    await secrets.write(
      'kodsync.notes.device',
      _bytes('{"id":"old","signSeed":"AAAA","boxSeed":"AAAA"}'),
    );
    await expectLater(
      TestDevice.create(env, 'A', secrets: secrets),
      throwsA(
        isA<UnreadableStateException>().having(
          (e) => e.code,
          'code',
          'unreadable_state',
        ),
      ),
    );
  });

  test(
    'a device key whose seeds have the wrong length is a typed refusal',
    () async {
      final secrets = MemorySecretStore();
      await secrets.write(
        'kodsync.notes.device',
        _bytes('{"id":"short","signSeed":"AAAA","kemSeed":"AAAA"}'),
      );
      await expectLater(
        TestDevice.create(env, 'A', secrets: secrets),
        throwsA(isA<UnreadableStateException>()),
      );
    },
  );

  test('a pool body of the wrong shape is a typed refusal', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    await a.secrets.write('kodsync.notes.pool', _bytes('{"slot":"a"}'));
    await a.secrets.write('kodsync.notes.pool.a', _bytes('{"poolId":7}'));
    await expectLater(a.restart(env), throwsA(isA<UnreadableStateException>()));
  });

  test(
    'resetDevice clears an unreadable store, and open starts fresh',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final oldId = a.sync.device.id;
      await a.secrets.write('kodsync.notes.device', _bytes('not json'));
      final again = Kodsync(
        config: SyncConfig(
          appId: 'notes',
          server: env.server,
          client: 'notes/2.3.1',
          platform: 'test',
          deviceName: 'A',
        ),
        secrets: a.secrets,
        httpClient: env.client,
      );
      await expectLater(again.open(), throwsA(isA<UnreadableStateException>()));
      expect(() => again.pool, throwsStateError);

      await again.resetDevice();
      await again.open();

      expect(again.device.id, isNot(oldId));
      expect(again.pool, isNull);
      for (final name in [
        'kodsync.notes.pool',
        'kodsync.notes.pool.a',
        'kodsync.notes.pool.b',
      ]) {
        expect(await a.secrets.read(name), isNull, reason: name);
      }
    },
  );

  test('a reset waits for a pool write in flight, which cannot then restore '
      'the pool', () async {
    final store = _HeldWrites();
    final a = await TestDevice.create(env, 'A', secrets: store);
    store.hold();
    final created = a.sync.createPool();
    await store.entered;
    final reset = a.sync.resetDevice();
    store.release();
    await created;
    await reset;

    await a.sync.open();
    expect(a.sync.pool, isNull);
  });

  test('a reset cut short keeps the identity and the pool together', () async {
    final store = _FailingDelete('kodsync.notes.pool');
    final a = await TestDevice.create(env, 'A', secrets: store);
    await a.sync.createPool();
    final id = a.sync.device.id;
    final poolId = a.sync.pool!.poolId;

    await expectLater(a.sync.resetDevice(), throwsStateError);

    // The pool goes first, so a reset that stops there leaves the old
    // identity and its pool, never the pool under a fresh identity.
    store.failing = null;
    final again = await a.restart(env);
    expect(again.sync.device.id, id);
    expect(again.sync.pool?.poolId, poolId);
  });
}

/// A secret store whose writes wait once [hold] is called, as a slow disk
/// does. [entered] completes when the first held write arrives.
class _HeldWrites extends MemorySecretStore {
  Completer<void>? _gate;
  final Completer<void> _arrived = Completer<void>();

  Future<void> get entered => _arrived.future;

  void hold() => _gate = Completer<void>();

  void release() {
    _gate?.complete();
    _gate = null;
  }

  @override
  Future<void> write(String key, Uint8List value) async {
    final gate = _gate;
    if (gate != null && key.startsWith('kodsync.notes.pool')) {
      if (!_arrived.isCompleted) _arrived.complete();
      await gate.future;
    }
    return super.write(key, value);
  }
}

/// A secret store whose delete of one key fails, as storage that errors part
/// way through a reset.
class _FailingDelete extends MemorySecretStore {
  _FailingDelete(this.failing);

  String? failing;

  @override
  Future<void> delete(String key) async {
    if (key == failing) throw StateError('the store refused the delete');
    return super.delete(key);
  }
}
