import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/pool_store.dart';
import 'package:test/test.dart';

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

void main() {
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

      await store.catchUp();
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

        await store.catchUp();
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
}
