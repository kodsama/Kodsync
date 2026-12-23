import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/pool_store.dart';
import 'package:test/test.dart';

/// A route that cannot be reached.
class _Down extends MemoryFolderStore {
  @override
  Future<bool> writeOnce(String path, Uint8List data) async =>
      throw const RouteUnavailableException('the route is down');
}

/// A store that stamps every file with one fixed time.
class _Clocked extends MemoryFolderStore {
  _Clocked(this.ms);

  final int ms;

  @override
  Future<int?> modifiedMs(String path) async =>
      files.containsKey(path) ? ms : null;
}

void main() {
  test('a file only the replica holds has no time while the pool has a '
      'route', () async {
    final replica = _Clocked(1);
    final route = _Clocked(2);
    final store = PoolStore(replica, [
      OpenRoute(const PoolRoute.peers(), route),
    ]);
    await replica.writeOnce('recover/x.start', Uint8List(1));
    expect(await store.modifiedMs('recover/x.start'), isNull);
    await route.writeOnce('recover/x.start', Uint8List(1));
    expect(await store.modifiedMs('recover/x.start'), 2);
  });

  test('a pool with no route reads the replica', () async {
    final replica = _Clocked(1);
    await replica.writeOnce('recover/x.start', Uint8List(1));
    expect(await PoolStore(replica, []).modifiedMs('recover/x.start'), 1);
  });

  test('a write every route failed throws the route failure for a call '
      'that needs one route', () async {
    final store = PoolStore(MemoryFolderStore(), [
      OpenRoute(const PoolRoute.peers(), _Down()),
    ])..syncing = true;
    await store.writeOnce('feeds/d/0.seg', Uint8List(1));
    expect(store.requireOneRoute, throwsA(isA<RouteUnavailableException>()));
  });

  test('a write one route took needs nothing more', () async {
    final store = PoolStore(MemoryFolderStore(), [
      OpenRoute(const PoolRoute.peers(), _Down()),
      OpenRoute(const PoolRoute.peers(), MemoryFolderStore()),
    ])..syncing = true;
    await store.writeOnce('feeds/d/0.seg', Uint8List(1));
    expect(store.requireOneRoute, returnsNormally);
  });
}
