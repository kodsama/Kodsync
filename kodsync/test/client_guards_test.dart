import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';

Future<TestDevice> _hostedDevice() async {
  final env = Env(Uri.parse('https://sync.test'), FakeServer().client);
  final d = await TestDevice.create(env, 'A');
  await d.sync.createPool();
  return d;
}

void main() {
  group('createPool and openOffer argument guards', () {
    late TestDevice d;
    setUp(() async {
      final env = Env(Uri.parse('https://sync.test'), FakeServer().client);
      d = await TestDevice.create(
        env,
        'A',
        openFolder: openTestFolder(MemoryFeedArchive()),
      );
    });

    test('a folder pool refuses a server or an entitlement', () async {
      await expectLater(
        d.sync.createPool(
          mode: PoolMode.folder,
          folder: folderDescriptor(MemoryFolderStore()),
          server: Uri.parse('https://other.test'),
        ),
        throwsArgumentError,
      );
      await expectLater(
        d.sync.createPool(
          mode: PoolMode.folder,
          folder: folderDescriptor(MemoryFolderStore()),
          entitlement: (id, origin) async => 'x',
        ),
        throwsArgumentError,
      );
      expect(d.sync.pool, isNull);
    });

    test('a folder pool needs a folder, a hosted pool refuses one', () async {
      await expectLater(
        d.sync.createPool(mode: PoolMode.folder),
        throwsArgumentError,
      );
      await expectLater(
        d.sync.createPool(folder: folderDescriptor(MemoryFolderStore())),
        throwsArgumentError,
      );
      expect(d.sync.pool, isNull);
    });

    test('a device that was never opened refuses to create a pool', () async {
      final sync = Kodsync(
        config: SyncConfig(
          appId: 'notes',
          server: Uri.parse('https://sync.test'),
          client: 'notes/1',
          platform: 'test',
          deviceName: 'x',
        ),
        secrets: MemorySecretStore(),
        state: MemorySyncStateStore(),
        httpClient: FakeServer().client,
      );
      await expectLater(sync.createPool(), throwsStateError);
    });
  });

  group('hosted pool guards', () {
    test('an owner cannot transfer to or remove itself', () async {
      final d = await _hostedDevice();
      await expectLater(
        d.sync.transferOwnership(d.sync.device.id),
        throwsArgumentError,
      );
      await expectLater(
        d.sync.removeDevice(d.sync.device.id),
        throwsArgumentError,
      );
    });

    test('confirming a recovery kit that was never made is refused', () async {
      final d = await _hostedDevice();
      await expectLater(d.sync.confirmRecoveryKit(), throwsStateError);
    });

    test('a blob stream whose length does not match is refused', () async {
      final d = await _hostedDevice();
      Stream<List<int>> bytes(int n) => Stream.value(Uint8List(n));
      await expectLater(
        d.sync.putBlobStream(bytes(10), length: 5),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            contains('more than 5'),
          ),
        ),
      );
      await expectLater(
        d.sync.putBlobStream(bytes(3), length: 5),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            contains('3 bytes, not 5'),
          ),
        ),
      );
    });
  });

  group('folder pool guards', () {
    test('a folder owner cannot transfer to or remove itself', () async {
      final g = await folderGroup(1);
      await expectLater(
        g.owner.transferOwnership(g.owner.device.id),
        throwsArgumentError,
      );
      await expectLater(
        g.owner.removeDevice(g.owner.device.id),
        throwsArgumentError,
      );
    });

    test('a blob id that is not one folder entry never names a path', () async {
      final g = await folderGroup(1);
      await expectLater(
        g.owner.deleteBlobId('../feeds'),
        throwsA(isA<IntegrityException>()),
      );
      expect(g.folder.files.keys.any((p) => p.startsWith('feeds/')), isTrue);
    });
  });

  group('recovery and offer argument guards', () {
    late TestDevice a;
    late TestDevice b;
    late RecoveryKit kit;
    setUp(() async {
      final env = Env(Uri.parse('https://sync.test'), FakeServer().client);
      a = await TestDevice.create(env, 'A');
      kit = await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
    });

    test('a peer recovery needs the device folder', () async {
      Matcher needsFolder() => throwsA(isA<FolderRequiredException>());
      await expectLater(
        b.sync.recover(poolId: kit.poolId, words: kit.wordsText, peer: true),
        needsFolder(),
      );
      await expectLater(
        b.sync.completeRecovery(
          poolId: kit.poolId,
          words: kit.wordsText,
          adapter: b.adapter,
          peer: true,
        ),
        needsFolder(),
      );
    });

    test('words that are not a recovery kit are refused', () async {
      await expectLater(
        b.sync.recover(poolId: kit.poolId, words: 'not a recovery kit'),
        throwsA(isA<InvalidCodeException>()),
      );
    });

    test('a record in a reserved collection is refused at sync', () async {
      a.adapter.put('_ks.mine', 'x', 'v', modifiedMs: 1);
      await expectLater(a.sync.sync(a.adapter), throwsArgumentError);
    });
  });

  group('calls before open()', () {
    late Kodsync sync;
    setUp(() {
      sync = Kodsync(
        config: SyncConfig(
          appId: 'notes',
          server: Uri.parse('https://sync.test'),
          client: 'notes/2.3.1',
          platform: 'test',
          deviceName: 'A',
          openSslLibssl: openSslLibPath('ssl'),
          openSslLibcrypto: openSslLibPath('crypto'),
        ),
        secrets: MemorySecretStore(),
        state: MemorySyncStateStore(),
        httpClient: FakeServer().client,
      );
    });

    test('every public member throws StateError until open() runs', () async {
      expect(() => sync.device, throwsStateError);
      expect(() => sync.pool, throwsStateError);
      await expectLater(sync.createPool(), throwsStateError);
      await expectLater(sync.status(), throwsStateError);
    });
  });

  test(
    'a folder pool reopened without its folder fails open() with a typed error',
    () async {
      final env = Env(Uri.parse('https://sync.test'), FakeServer().client);
      final d = await TestDevice.create(
        env,
        'A',
        openFolder: openTestFolder(MemoryFeedArchive()),
        deviceFolder: replicaOf(),
      );
      await d.sync.createPool(
        mode: PoolMode.folder,
        folder: folderDescriptor(MemoryFolderStore()),
      );
      final restarted = Kodsync(
        config: SyncConfig(
          appId: 'notes',
          server: env.server,
          client: 'notes/2.3.1',
          platform: 'test',
          deviceName: 'A',
          openSslLibssl: openSslLibPath('ssl'),
          openSslLibcrypto: openSslLibPath('crypto'),
        ),
        secrets: d.secrets,
        state: d.state,
        httpClient: env.client,
      );
      await expectLater(
        restarted.open(),
        throwsA(isA<FolderRequiredException>()),
      );
    },
  );
}
