import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/testing.dart';
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';

/// A device-local folder for a peer pool, in a fresh temp directory.
FolderMode _peerFolder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-peer-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

Uint8List _genesis() => ChainPayload.genesis(
  kitPackage: Uint8List(366),
  deviceId: 'dev-a',
  signPub: Uint8List(kSignPubBytes),
  boxPub: Uint8List(kKemPubBytes),
  kitSignPub: Uint8List(kSignPubBytes),
  kitId: Uint8List(32),
  kitBoxPub: Uint8List(kKemPubBytes),
  kitWrapCommit: Uint8List(kChainHashBytes),
);

void main() {
  group('the genesis payload', () {
    test('ends after the kit wrap commit: a trailing clock key is refused', () {
      expect(ChainBody.parse(ChainKind.genesis, _genesis()).deviceId, 'dev-a');
      expect(
        () => ChainBody.parse(
          ChainKind.genesis,
          cat([_genesis(), lp(Uint8List(kSignPubBytes))]),
        ),
        throwsA(isA<FormatException>()),
      );
    });
  });

  group('a peer pool', () {
    late FakeServer fake;
    late Env env;
    setUp(() async {
      fake = FakeServer();
      env = Env(Uri.parse('https://sync.test'), fake.client);
    });

    test('is created with no server reachable', () async {
      final down = Env(
        Uri.parse('https://sync.test'),
        MockClient((_) async => throw const SocketException('no route')),
      );
      final a = await TestDevice.create(
        down,
        'A',
        sleep: (_) async {},
        deviceFolder: _peerFolder(),
      );
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      expect(a.sync.pool, isNotNull);
    });

    test('two serve calls at once leave one listener', () async {
      final a = await TestDevice.create(
        env,
        'A',
        sleep: (_) async {},
        deviceFolder: _peerFolder(),
      );
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      Future<Object> serve() => a.sync
          .servePeers(adapter: a.adapter, host: '127.0.0.1', port: 0)
          .then<Object>((s) => s, onError: (Object e) => e);
      final results = await Future.wait([serve(), serve()]);
      final servers = results.whereType<PeerServer>().toList();
      expect(servers, hasLength(1));
      expect(results.whereType<KodsyncException>(), hasLength(1));
      await servers.single.close();
    });

    test('is never registered on the server', () async {
      final a = await TestDevice.create(
        env,
        'A',
        sleep: (_) async {},
        deviceFolder: _peerFolder(),
      );
      await a.sync.createPool(routes: const [PoolRoute.peers()]);
      expect(fake.pools, isEmpty);
      expect(fake.offers, isEmpty);
    });
  });
}
