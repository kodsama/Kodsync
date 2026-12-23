import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/pool_store.dart';
import 'package:test/test.dart';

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
}
