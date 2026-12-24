import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/scenarios.dart';

/// Secrets that record each delete, and whose deletes can be made to fail.
class _DeleteRecorder extends MemorySecretStore {
  final List<String> deleted = [];
  bool failDeletes = false;

  @override
  Future<void> delete(String key) async {
    if (failDeletes) throw StateError('the secret store is locked');
    deleted.add(key);
    await super.delete(key);
  }
}

void main() {
  group('a pool whose only server is gone', () {
    late FakeServer server;
    late Env env;
    late TestDevice a;
    late String poolId;

    setUp(() async {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      poolId = a.sync.pool!.poolId;
      a.adapter.put('notes', 'n1', 'kept', modifiedMs: 1);
      server.intercept = (_) => http.Response('', 503);
    });

    test('leavePool cannot get out, forgetPool can', () async {
      await expectLater(
        a.sync.leavePool(adapter: a.adapter),
        throwsA(isA<Exception>()),
      );
      expect(a.sync.pool, isNotNull);

      await a.sync.forgetPool(adapter: a.adapter);

      expect(a.sync.pool, isNull);
      expect(a.adapter.wipes, 0);
      // Nothing reached the server: it still lists the device.
      expect(server.pools[poolId]!.devices[a.sync.device.id]?.status, 'active');
      final restarted = await a.restart(env);
      expect(restarted.sync.pool, isNull);
    });

    test('wipeLocalData wipes the app data', () async {
      await a.sync.forgetPool(adapter: a.adapter, wipeLocalData: true);
      expect(a.adapter.wipes, 1);
    });

    test('a device in no pool is told so', () async {
      await a.sync.forgetPool(adapter: a.adapter);
      await expectLater(
        a.sync.forgetPool(adapter: a.adapter),
        throwsA(isA<NotInPoolException>()),
      );
    });
  });

  group('forgetting a pool on this device', () {
    late FakeServer server;
    late Env env;

    setUp(() {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
    });

    test(
      'clears the folder marker and the recovery marks with the pool',
      () async {
        final secrets = _DeleteRecorder();
        final a = await TestDevice.create(env, 'A', secrets: secrets);
        await a.sync.createPool();

        await a.sync.forgetPool(adapter: a.adapter);

        expect(
          secrets.deleted,
          containsAll([
            'kodsync.notes.folder-publish',
            'kodsync.notes.recover-seen',
          ]),
        );
      },
    );

    test('drops the pool from memory before a failing delete', () async {
      final secrets = _DeleteRecorder();
      final a = await TestDevice.create(env, 'A', secrets: secrets);
      await a.sync.createPool();
      secrets.failDeletes = true;

      await expectLater(
        a.sync.forgetPool(adapter: a.adapter),
        throwsA(isA<StateError>()),
      );
      expect(a.sync.pool, isNull);
    });
  });

  test(
    'a folder member forgets the pool without writing to the folder',
    () async {
      final g = await folderGroup(2);
      final before = Map.of(g.folder.files);

      await g.devices[1].forgetPool(adapter: g.adapters[1]);

      await expectLater(
        g.devices[1].status(),
        throwsA(isA<NotInPoolException>()),
      );
      expect(g.folder.files.keys, unorderedEquals(before.keys));
    },
  );
}
