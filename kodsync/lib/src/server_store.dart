import 'dart:typed_data';

import 'api.dart';
import 'errors.dart';
import 'folder_store.dart';

/// A pool's files on a Kodsync server, as one route of the pool. The server
/// stores what members write and checks only who writes; every byte read
/// back is judged by the feed engine, as a folder's are.
///
/// A server that cannot be reached, fails, does not know the pool or no
/// longer lets this device in is a [RouteUnavailableException]: the sync
/// goes on through the pool's other routes and its replica. A refusal of
/// one file, such as a segment its device did not sign, stays a
/// [SyncApiException] and refuses that file alone.
class ServerStore implements FolderStore {
  ServerStore(this._api, this._poolId, this._session);

  final SyncApi _api;
  final String _poolId;

  /// Opens a session for this device on the server.
  final Future<String> Function() _session;
  String? _token;

  Future<T> _authed<T>(Future<T> Function(String token) call) async {
    try {
      try {
        return await call(_token ??= await _session());
      } on SyncApiException catch (e) {
        if (e.code != 'token_invalid') rethrow;
        _token = await _session();
        return await call(_token!);
      }
    } on SyncApiException catch (e) {
      if (const {400, 403, 409, 413}.contains(e.status)) rethrow;
      throw RouteUnavailableException('the server refused: ${e.message}');
    } on KodsyncException {
      rethrow;
    } on Object catch (e) {
      throw RouteUnavailableException('the server could not be reached: $e');
    }
  }

  @override
  Future<List<String>> list(String dir) =>
      _authed((t) => _api.listFiles(_poolId, dir, t));

  @override
  Future<Uint8List?> read(String path) async =>
      (await _authed((t) => _api.getFile(_poolId, path, t)))?.bytes;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) =>
      _authed((t) => _api.putFile(_poolId, path, bytes, t));

  @override
  Future<void> delete(String path) =>
      _authed((t) => _api.deleteFile(_poolId, path, t));

  /// The server's own write time: the clock a recovery wait trusts.
  @override
  Future<int?> modifiedMs(String path) async =>
      (await _authed((t) => _api.getFile(_poolId, path, t)))?.writtenMs;
}
