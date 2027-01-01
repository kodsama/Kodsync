import 'dart:typed_data';

import 'api.dart';
import 'codec.dart';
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
///
/// An offer's files, `offers/<id>.<name>`, go to the server's offer mailbox,
/// where a device that is in no pool yet reads and writes them: a member
/// pairs through the server as it pairs through a shared folder.
class ServerStore implements FolderStore {
  ServerStore(this._api, this._poolId, this._session)
    : _mailbox = ServerMailbox(_api);

  final SyncApi _api;
  final String _poolId;

  /// Opens a session for this device on the server.
  final Future<String> Function() _session;
  final ServerMailbox _mailbox;
  String? _token;

  static bool _offer(String path) => path.startsWith('offers/');

  /// Signs in again on the next call: after a recovery completes, the device
  /// signs in as itself instead of as the kit.
  void renewSession() => _token = null;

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
      if (e.code == 'device_removed') {
        throw RemovalClaim(_removalEntry(e.details['removal']));
      }
      if (const {400, 403, 409, 413}.contains(e.status)) rethrow;
      throw RouteUnavailableException(
        'the server refused: ${e.message}',
        code: e.code,
        cause: e,
      );
    } on Object catch (e) {
      if (e is KodsyncException && !isRouteFailure(e)) rethrow;
      throw RouteUnavailableException(
        'the server could not be reached: $e',
        cause: e,
      );
    }
  }

  @override
  Future<List<String>> list(String dir) async {
    if (dir == 'offers') return const [];
    checkFolderPath(dir);
    final List<String> names;
    try {
      names = await _authed((t) => _api.listFiles(_poolId, dir, t));
    } on SyncApiException catch (e) {
      // The server's cap on one listing refuses that feed alone, as a
      // listing over this store's own cap does, not the whole route.
      if (e.code != 'listing_too_large') rethrow;
      throw FolderLimitException(
        '${shown(dir)} lists more than the server returns',
      );
    }
    if (names.length > kMaxListingEntries) {
      throw FolderLimitException(
        '${shown(dir)} lists more than $kMaxListingEntries names',
      );
    }
    return names.where(isSafeEntryName).toList();
  }

  @override
  Future<Uint8List?> read(String path) async => _offer(_checked(path))
      ? _mailbox.read(path)
      : (await _authed((t) => _api.getFile(_poolId, path, t)))?.bytes;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async =>
      _offer(_checked(path))
      ? _mailbox.writeOnce(path, bytes)
      : _authed((t) => _api.putFile(_poolId, path, bytes, t));

  @override
  Future<void> delete(String path) async => _offer(_checked(path))
      ? _mailbox.delete(path)
      : _authed((t) => _api.deleteFile(_poolId, path, t));

  /// The server's own write time: the clock a recovery wait trusts.
  @override
  Future<int?> modifiedMs(String path) async => _offer(_checked(path))
      ? null
      : (await _authed((t) => _api.getFile(_poolId, path, t)))?.writtenMs;
}

/// [path] once [checkFolderPath] passes it, as every other store checks its
/// paths: a `..` segment would reach the URL as a dot segment.
String _checked(String path) {
  checkFolderPath(path);
  return path;
}

/// The removal a server names, decoded. A malformed one proves nothing, as an
/// absent one does, so the caller keeps the pool's keys for either. A decode
/// error here would escape sync() as a raw FormatException instead.
Uint8List? _removalEntry(Object? text) {
  if (text is! String) return null;
  try {
    return unb64u(text);
  } on FormatException {
    return null;
  }
}

/// A server says this device was removed from the pool. [entry] is the
/// removal it holds, which the device checks against the chain it verified
/// before it drops the pool: a server alone cannot remove a device.
class RemovalClaim extends KodsyncException {
  const RemovalClaim(this.entry)
    : super('the server says this device was removed', code: 'device_removed');

  final Uint8List? entry;
}

/// An offer's files on a server's offer mailbox, for a device in no pool:
/// `offers/<id>.hello`, `.answer`, `.reveal` and `.welcome`, each written
/// once and sealed under the offer secret. Only the device holding [owner]
/// writes the hello and removes the offer; a delete of any other file does
/// nothing, as the server drops the whole offer when it ends.
class ServerMailbox implements FolderStore {
  ServerMailbox(this._api, [this._owner]);

  final SyncApi _api;
  final String? _owner;

  static (String, String) _split(String path) {
    final name = path.startsWith('offers/')
        ? path.substring('offers/'.length)
        : '';
    final dot = name.lastIndexOf('.');
    if (dot < 1) {
      throw ArgumentError.value(path, 'path', 'not an offer file');
    }
    return (name.substring(0, dot), name.substring(dot + 1));
  }

  Future<T> _reach<T>(Future<T> Function() call) async {
    try {
      return await call();
    } on SyncApiException catch (e) {
      if (e.code == 'offer_gone') throw const OfferExpiredException();
      if (const {400, 409, 413}.contains(e.status)) rethrow;
      throw RouteUnavailableException(
        'the server refused: ${e.message}',
        code: e.code,
        cause: e,
      );
    } on Object catch (e) {
      if (e is KodsyncException && !isRouteFailure(e)) rethrow;
      throw RouteUnavailableException(
        'the server could not be reached: $e',
        cause: e,
      );
    }
  }

  @override
  Future<List<String>> list(String dir) async => const [];

  @override
  Future<Uint8List?> read(String path) {
    final (id, name) = _split(path);
    return _reach(() => _api.getOfferFile(id, name));
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) {
    final (id, name) = _split(path);
    return _reach(
      () => _api.putOfferFile(
        id,
        name,
        bytes,
        owner: name == 'hello' ? _owner : null,
      ),
    );
  }

  @override
  Future<void> delete(String path) async {
    final (id, name) = _split(path);
    final owner = _owner;
    if (name != 'hello' || owner == null) return;
    await _reach(() => _api.deleteOffer(id, owner));
  }

  @override
  Future<int?> modifiedMs(String path) async => null;
}
