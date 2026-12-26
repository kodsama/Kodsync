import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// A folder store that refuses the first segment written to it, as a folder
/// that drops the connection mid-write would.
class _RefusesFirstSegment implements FolderStore {
  _RefusesFirstSegment(this._inner);

  final FolderStore _inner;
  bool _armed = true;

  @override
  Future<List<String>> list(String dir) => _inner.list(dir);

  @override
  Future<Uint8List?> read(String path) => _inner.read(path);

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (_armed && path.contains('feeds/')) {
      _armed = false;
      throw const RouteUnavailableException('the folder dropped the write');
    }
    return _inner.writeOnce(path, bytes);
  }

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
}

http.Client _unreachable() =>
    MockClient((_) async => throw http.ClientException('no route to host'));

void main() {
  group('creating a pool', () {
    test('a failed first segment leaves no pool and a retry works', () async {
      final store = _RefusesFirstSegment(MemoryFolderStore());
      final device = folderDevice(
        'maker',
        3,
        deviceFolder: FolderMode(store: store, archive: MemoryFeedArchive()),
      );
      await device.open();
      await expectLater(
        device.createPool(routes: const [PoolRoute.peers()]),
        throwsA(isA<RouteUnavailableException>()),
      );
      expect(device.pool, isNull);

      final kit = await device.createPool(routes: const [PoolRoute.peers()]);
      expect(device.pool?.keyword, kit.keyword);
    });

    test('a server that cannot be reached is a route down', () async {
      final device = folderDevice('maker', 4, httpClient: _unreachable());
      await device.open();
      await expectLater(
        device.createPool(),
        throwsA(isA<RouteUnavailableException>()),
      );
      expect(device.pool, isNull);
    });
  });

  group('closing the instance', () {
    test('ends a changes stream at its next poll', () async {
      final g = await folderGroup(1);
      final drained = g.owner
          .changes(pollEvery: const Duration(milliseconds: 100))
          .drain<void>();
      await g.owner.close();
      await drained.timeout(const Duration(seconds: 10));
    });

    test('stops the peer server listening', () async {
      final device = folderDevice(
        'peer',
        5,
        httpClient: _unreachable(),
        peerHosts: const ['127.0.0.1'],
      );
      await device.open();
      await device.createPool(routes: const [PoolRoute.peers()]);
      final server = await device.servePeers(
        adapter: MemoryAdapter(),
        host: '127.0.0.1',
      );
      final port = int.parse(server.endpoint.split(':').last);
      await device.close();
      await expectLater(
        Socket.connect('127.0.0.1', port),
        throwsA(isA<SocketException>()),
      );
    });

    test('a serve that starts as the instance closes is refused', () async {
      final device = folderDevice(
        'peer',
        7,
        httpClient: _unreachable(),
        peerHosts: const ['127.0.0.1'],
      );
      await device.open();
      await device.createPool(routes: const [PoolRoute.peers()]);
      final starting = device.servePeers(
        adapter: MemoryAdapter(),
        host: '127.0.0.1',
      );
      await device.close();
      await expectLater(starting, throwsA(isA<KodsyncException>()));
    });

    test('an offer after close is refused', () async {
      final device = folderDevice(
        'newcomer',
        8,
        httpClient: _unreachable(),
        peerHosts: const ['127.0.0.1'],
      );
      await device.open();
      await device.close();
      await expectLater(
        device.openOffer(adapter: MemoryAdapter(), viaServer: false),
        throwsA(isA<KodsyncException>()),
      );
    });

    test('forgetting the pool closes the peer server', () async {
      final device = folderDevice(
        'peer',
        9,
        httpClient: _unreachable(),
        peerHosts: const ['127.0.0.1'],
      );
      await device.open();
      await device.createPool(routes: const [PoolRoute.peers()]);
      final server = await device.servePeers(
        adapter: MemoryAdapter(),
        host: '127.0.0.1',
      );
      await device.deletePool();
      await server.sessions.drain<void>().timeout(const Duration(seconds: 10));
    });

    test('an offer that starts as the instance closes is refused', () async {
      final hostsAsked = Completer<void>();
      final release = Completer<void>();
      final newcomer = Kodsync(
        config: SyncConfig(
          appId: 'notes',
          server: Uri.parse('https://sync.test'),
          client: 'notes/1',
          platform: 'test',
          deviceName: 'newcomer',
        ),
        secrets: MemorySecretStore(),
        deviceFolder: FolderMode(
          store: MemoryFolderStore(),
          archive: MemoryFeedArchive(),
        ),
        httpClient: _unreachable(),
        // Held while the offer listens, so the close lands mid-start.
        peerHosts: () async {
          hostsAsked.complete();
          await release.future;
          return const ['127.0.0.1'];
        },
      );
      await newcomer.open();
      final starting = newcomer.openOffer(
        adapter: MemoryAdapter(),
        viaServer: false,
      );
      await hostsAsked.future;
      await newcomer.close();
      release.complete();
      await expectLater(starting, throwsA(isA<KodsyncException>()));
    });

    test('changes refuses a poll interval under the floor', () {
      final device = folderDevice('poller', 10, httpClient: _unreachable());
      expect(
        () => device.changes(pollEvery: Duration.zero),
        throwsArgumentError,
      );
    });

    test('closes the listener of an offer this device made', () async {
      final newcomer = folderDevice(
        'newcomer',
        6,
        httpClient: _unreachable(),
        peerHosts: const ['127.0.0.1'],
      );
      await newcomer.open();
      final offer = await newcomer.openOffer(
        adapter: MemoryAdapter(),
        viaServer: false,
      );
      final port = int.parse(
        parseQrText(
          offer.qrText,
          expectedApp: 'notes',
        ).endpoints.single.split(':').last,
      );
      await newcomer.close();
      await expectLater(
        Socket.connect('127.0.0.1', port),
        throwsA(isA<SocketException>()),
      );
    });
  });

  group('a wipe marked before the pool is forgotten', () {
    test('a leave cut short by a failed wipe is finished by sync', () async {
      final g = await folderGroup(2);
      final leaving = g.devices[1];
      final failing = _FailingWipe();
      await expectLater(leaving.leavePool(adapter: failing), throwsStateError);
      expect(
        leaving.pool?.poolId,
        g.owner.pool?.poolId,
        reason: 'kept until wiped',
      );

      final retry = MemoryAdapter();
      await expectLater(
        leaving.sync(retry),
        throwsA(isA<DeviceRemovedException>()),
      );
      expect(retry.wipes, 1);
      expect(leaving.pool, isNull);
    });
  });

  group('recovery words', () {
    test('a word the list lacks is not named in the error', () async {
      const bad = 'zzqxv';
      final words = [for (var i = 0; i < 23; i++) 'abandon', bad].join(' ');
      await expectLater(
        decodeBip39(words),
        throwsA(
          isA<FormatException>().having(
            (e) => e.toString(),
            'text',
            isNot(contains(bad)),
          ),
        ),
      );
    });
  });

  group('the state of an orphaned pool body', () {
    test('a body with no pointer is dropped when the device opens', () async {
      final secrets = MemorySecretStore();
      final device = folderDevice('solo', 7, secrets: secrets);
      await device.open();
      await secrets.write(
        'kodsync.$folderTestApp.pool.a',
        Uint8List.fromList([1, 2, 3]),
      );

      final reopened = folderDevice('solo', 7, secrets: secrets);
      await reopened.open();
      expect(await secrets.read('kodsync.$folderTestApp.pool.a'), isNull);
      expect(reopened.pool, isNull);
    });
  });
}

/// An app whose wipe fails, as a locked app store would.
class _FailingWipe extends MemoryAdapter {
  @override
  Future<void> wipe() async {
    throw StateError('the app store is locked');
  }
}
