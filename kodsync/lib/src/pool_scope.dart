import 'dart:typed_data';

import 'feed_archive.dart';
import 'folder_store.dart';
import 'models.dart';

/// [folder] as one pool sees it. An app gives one archive, and one device
/// folder, for every pool it is ever in. A device that leaves a pool and joins
/// another keeps its id, so the old pool's record of its own feed would read
/// as a rollback of the new one. Each pool therefore keeps its own part: the
/// archive by pool, and the replica in the device folder too. A shared folder
/// belongs to its pool already and is never prefixed: other devices read it.
FolderMode scopeToPool(
  FolderMode folder,
  String poolId, {
  required bool replica,
}) => FolderMode(
  store: replica ? _PoolStore(folder.store, 'pools/$poolId/') : folder.store,
  archive: _PoolArchive(folder.archive, poolId),
  limits: folder.limits,
);

/// Pool ids have a fixed length, so the prefix never runs into the device id.
class _PoolArchive implements FeedArchive {
  _PoolArchive(this._inner, this._poolId);

  final FeedArchive _inner;
  final String _poolId;

  String _key(String deviceId) => '${_poolId}_$deviceId';

  @override
  Future<int?> highestSeq(String deviceId) => _inner.highestSeq(_key(deviceId));

  @override
  Future<Uint8List?> segment(String deviceId, int seq) =>
      _inner.segment(_key(deviceId), seq);

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) =>
      _inner.store(_key(deviceId), seq, raw);
}

class _PoolStore implements FolderStore {
  _PoolStore(this._inner, this._prefix);

  final FolderStore _inner;
  final String _prefix;

  @override
  Future<List<String>> list(String dir) => _inner.list('$_prefix$dir');

  @override
  Future<Uint8List?> read(String path) => _inner.read('$_prefix$path');

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) =>
      _inner.writeOnce('$_prefix$path', bytes);

  @override
  Future<void> delete(String path) => _inner.delete('$_prefix$path');

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs('$_prefix$path');
}
