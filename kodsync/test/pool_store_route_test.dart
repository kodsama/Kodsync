import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/feed_writer.dart' show segmentPath;
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/pool_store.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';

/// A route whose store lets a transport failure out, as a store that does not
/// map it would.
class _Unreachable extends MemoryFolderStore {
  _Unreachable(this.error);

  final Object error;

  @override
  Future<List<String>> list(String dir) async => throw error;

  @override
  Future<Uint8List?> read(String path) async => throw error;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async => throw error;
}

/// A route that refuses one file, which the engine judges alone.
class _Refusing extends MemoryFolderStore {
  @override
  Future<Uint8List?> read(String path) async =>
      throw const FolderLimitException('the feed is over its cap');
}

/// A route that cannot take a delete.
class _NoDelete extends MemoryFolderStore {
  @override
  Future<void> delete(String path) async =>
      throw const RouteUnavailableException('the route is down');
}

void main() {
  final honest = Uint8List.fromList([1, 2, 3]);
  final junk = Uint8List.fromList([9, 9, 9]);

  test('copies keeps the honest copy the replica and another route hold '
      'beside a junk copy on one route, for the verifier to choose', () async {
    final replica = MemoryFolderStore();
    await replica.writeOnce('feeds/dev/0.seg', honest);
    final junkRoute = MemoryFolderStore();
    await junkRoute.writeOnce('feeds/dev/0.seg', junk);
    final honestRoute = MemoryFolderStore();
    await honestRoute.writeOnce('feeds/dev/0.seg', honest);
    final store = PoolStore(replica, [
      OpenRoute(const PoolRoute.peers(), junkRoute),
      OpenRoute(const PoolRoute.peers(), honestRoute),
    ]);

    expect(await store.copies('feeds/dev/0.seg'), [honest, junk]);
  });

  test('copies offers every route\'s distinct copy to a verifier when the '
      'replica lacks the file', () async {
    final junkRoute = MemoryFolderStore();
    await junkRoute.writeOnce('wraps/1/x.wrap', junk);
    final honestRoute = MemoryFolderStore();
    await honestRoute.writeOnce('wraps/1/x.wrap', honest);
    final store = PoolStore(MemoryFolderStore(), [
      OpenRoute(const PoolRoute.peers(), junkRoute),
      OpenRoute(const PoolRoute.peers(), honestRoute),
    ]);

    expect(await store.copies('wraps/1/x.wrap'), [junk, honest]);
    expect(await store.copies('wraps/1/absent.wrap'), isEmpty);
  });

  test('copiesOf reads the one copy of any other store', () async {
    final folder = MemoryFolderStore();
    expect(await copiesOf(folder, 'x'), isEmpty);
    await folder.writeOnce('x', honest);
    expect(await copiesOf(folder, 'x'), [honest]);
  });

  test('a delete no route took throws outside a sync, and the replica still '
      'forgets the file', () async {
    final replica = MemoryFolderStore();
    await replica.writeOnce('wraps/1/x.wrap', honest);
    final store = PoolStore(replica, [
      OpenRoute(const PoolRoute.peers(), _NoDelete()),
    ]);

    await expectLater(
      store.delete('wraps/1/x.wrap'),
      throwsA(isA<RouteUnavailableException>()),
    );
    expect(await replica.read('wraps/1/x.wrap'), isNull);
  });

  test('a delete no route took is not thrown during a sync for a feed file, '
      'which the next sync settles', () async {
    final store = PoolStore(MemoryFolderStore(), [
      OpenRoute(const PoolRoute.peers(), _NoDelete()),
    ])..syncing = true;
    await store.writeOnce('feeds/dev/0.seg', honest);

    await expectLater(store.delete('feeds/dev/0.seg'), completes);
  });

  test('a delete one route took needs nothing more', () async {
    final store = PoolStore(MemoryFolderStore(), [
      OpenRoute(const PoolRoute.peers(), _NoDelete()),
      OpenRoute(const PoolRoute.peers(), MemoryFolderStore()),
    ]);
    await expectLater(store.delete('wraps/1/x.wrap'), completes);
  });

  test(
    'deleting the blobs directory clears the replica\'s chunks too',
    () async {
      final replica = MemoryFolderStore();
      await replica.writeOnce('blobs/b1/0.chunk', honest);
      final store = PoolStore(replica, [
        OpenRoute(const PoolRoute.peers(), MemoryFolderStore()),
      ]);

      await store.delete('blobs');
      expect(await replica.list('blobs'), isEmpty);
    },
  );

  for (final error in [
    const PeerUnreachableException('no address for share.test'),
    const TlsFailure('the handshake was refused'),
  ]) {
    test('$error marks its route down, and the sync goes on through the '
        'other', () async {
      final other = MemoryFolderStore();
      await other.writeOnce('feeds/dev/0.seg', Uint8List(1));
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(const PoolRoute.peers(), _Unreachable(error)),
        OpenRoute(const PoolRoute.peers(), other),
      ])..syncing = true;

      expect(await store.list('feeds/dev'), ['0.seg']);
      expect(store.routes.first.up, isFalse);
      expect(store.routes.first.error, same(error));
      expect(store.routes.last.up, isTrue);
    });

    test('$error in a catch-up marks the route down, not the feed', () async {
      final replica = MemoryFolderStore();
      await replica.writeOnce('feeds/dev/0.seg', Uint8List(1));
      final store = PoolStore(replica, [
        OpenRoute(const PoolRoute.peers(), _Unreachable(error)),
      ])..syncing = true;

      await store.catchUp(MemoryFeedArchive());
      expect(store.routes.single.up, isFalse);
    });

    test(
      '$error in a catch-up of the wraps marks the route down too',
      () async {
        final replica = MemoryFolderStore();
        await replica.writeOnce('wraps/1/x.wrap', Uint8List(1));
        final store = PoolStore(replica, [
          OpenRoute(const PoolRoute.peers(), _Unreachable(error)),
        ])..syncing = true;

        await store.catchUp(MemoryFeedArchive());
        expect(store.routes.single.up, isFalse);
      },
    );
  }

  test(
    'a refusal of one file reaches the engine and leaves the route up',
    () async {
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(const PoolRoute.peers(), _Refusing()),
      ])..syncing = true;

      await expectLater(
        store.read('feeds/dev/0.seg'),
        throwsA(isA<FolderLimitException>()),
      );
      expect(store.routes.single.up, isTrue);
    },
  );

  test(
    'catchUp refills a route that lacks an early segment of this device',
    () async {
      const device = 'AAAAAAAAAAAAAAAAAAAAAA';
      final replica = MemoryFolderStore();
      for (var seq = 0; seq <= 2; seq++) {
        replica.files[segmentPath(device, seq)] = Uint8List.fromList([seq]);
      }
      // The route holds 1 and 2 but lost 0: its floor is 1, and a writer's
      // segments below a route's floor are skipped, but this device's own are not.
      final route = MemoryFolderStore()
        ..files[segmentPath(device, 1)] = Uint8List.fromList([1])
        ..files[segmentPath(device, 2)] = Uint8List.fromList([2]);
      final store = PoolStore(replica, [
        OpenRoute(const PoolRoute.peers(), route),
      ]);

      await store.catchUp(MemoryFeedArchive(), self: device);
      expect(route.files[segmentPath(device, 0)], Uint8List.fromList([0]));
    },
  );
}
