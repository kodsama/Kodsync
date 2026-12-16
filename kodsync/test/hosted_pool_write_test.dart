import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// A keychain-like store: each write takes a turn before it lands.
class _SlowSecrets implements SecretStore {
  final MemorySecretStore inner = MemorySecretStore();

  @override
  Future<Uint8List?> read(String key) => inner.read(key);

  @override
  Future<void> write(String key, Uint8List value) async {
    await Future<void>.delayed(const Duration(milliseconds: 5));
    await inner.write(key, value);
  }

  @override
  Future<void> delete(String key) => inner.delete(key);
}

void main() {
  test(
    'overlapping syncs leave a stored pool that still has its body',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final secrets = _SlowSecrets();
      final a = await TestDevice.create(env, 'A', secrets: secrets);
      await a.sync.createPool();

      await Future.wait([a.sync.sync(a.adapter), a.sync.sync(a.adapter)]);

      final again = await a.restart(env);
      expect(again.sync.pool, isNotNull);
      expect(again.sync.pool!.poolId, a.sync.pool!.poolId);
    },
  );
}
