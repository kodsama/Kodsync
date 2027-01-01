import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'codec.dart';
import 'errors.dart';
import 'feed.dart' show kFeedMaxBytes;
import 'members.dart' show isValidDeviceId;
import 'tls/openssl.dart' show TlsFailure, TlsIntegrityFailure;

/// A folder the person controls, as the feeds see it: relative paths with `/`
/// separators, files written once and never overwritten. A store makes no
/// promise beyond that: it may reorder, delay or hide what other devices
/// wrote, and the feed checks in `feed_state.dart` judge what it returns.
/// Reads what a folder holds, for a reader that needs nothing more.
abstract interface class FolderReader {
  /// The bytes at [path], or null when there is no file there.
  Future<Uint8List?> read(String path);
}

abstract interface class FolderStore implements FolderReader {
  /// The names one level below [dir], files and folders alike. Empty when
  /// [dir] does not exist.
  Future<List<String>> list(String dir);

  @override
  Future<Uint8List?> read(String path);

  /// Creates [path] with [bytes] only when nothing is there. Returns false
  /// when the path already exists, and leaves it as it was.
  Future<bool> writeOnce(String path, Uint8List bytes);

  /// Removes the file or folder at [path], a folder with everything in it.
  /// Removing a missing path does nothing.
  Future<void> delete(String path);

  /// When the file at [path] was last written, in milliseconds since the
  /// epoch, as the folder's provider keeps it, or null when there is no file.
  /// The recovery clock reads it (`folder_clock.dart`).
  Future<int?> modifiedMs(String path);
}

/// A folder held in memory, with the write-once rule: a name that exists
/// refuses a second write. A recovery snapshot waits in one until its responder
/// is checked. A memory folder has no provider clock, so it keeps no times.
class MemoryFolderStore implements FolderStore {
  /// Every file held, by path. Tests change it directly to stand in for another
  /// device's writes.
  final Map<String, Uint8List> files = {};

  @override
  Future<List<String>> list(String dir) async {
    final prefix = '$dir/';
    return {
      for (final p in files.keys)
        if (p.startsWith(prefix)) p.substring(prefix.length).split('/').first,
    }.toList()..sort();
  }

  @override
  Future<Uint8List?> read(String path) async => files[path];

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (files.containsKey(path)) return false;
    files[path] = Uint8List.fromList(bytes);
    return true;
  }

  // Removes a folder with everything in it.
  @override
  Future<void> delete(String path) async =>
      files.removeWhere((k, _) => k == path || k.startsWith('$path/'));

  @override
  Future<int?> modifiedMs(String path) async => null;
}

/// Characters no segment of a folder path or entry name may hold: a separator,
/// a backslash, and control characters. Dart cuts a path at NUL and some
/// providers at newline, so a segment that holds one names another file. The
/// wildcards and quotes Win32 refuses in a name are here too, so a folder
/// shared with Windows holds the same names on every OS.
final RegExp _unsafeNameChars = RegExp(r'[/\\\x00-\x1f\x7f*?"<>|]');

/// Device names Win32 opens instead of files, in any folder, with or without an
/// extension. The superscript digits are the forms Win32 also reserves, and
/// `CONIN$` and `CONOUT$` are the console handles.
final RegExp _windowsReservedName = RegExp(
  r'^(con|conin\$|conout\$|prn|aux|nul|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3]) *(\..*)?$',
  caseSensitive: false,
);

/// Whether [part] is one segment a folder can hold on every OS. Win32 trims
/// trailing dots and spaces from a name, so `.. ` or `wraps.` reaches `..` and
/// its parent there, and a colon opens an alternate stream or a drive. A name
/// that is safe on one OS must not escape on another, since folders are shared.
bool _isPortableSegment(String part) =>
    part.isNotEmpty &&
    part != '.' &&
    part != '..' &&
    !part.contains(_unsafeNameChars) &&
    !part.contains(':') &&
    !part.endsWith('.') &&
    !part.endsWith(' ') &&
    !_windowsReservedName.hasMatch(part);

/// Throws [KodsyncException] for a path that could leave the folder or name
/// nothing: an empty path, or a segment [_isPortableSegment] refuses.
void checkFolderPath(String path) {
  if (path.isEmpty) throw KodsyncException('not a folder path: ${shown(path)}');
  for (final part in path.split('/')) {
    if (!_isPortableSegment(part)) {
      throw KodsyncException('not a folder path: ${shown(path)}');
    }
  }
}

/// Limits on what one sync reads from a folder. Any member or the provider can
/// write without bound, so a read is capped before its bytes are buffered. A
/// feed over a cap is refused for that sync; the rest of the folder still reads.
const int kMaxFileBytes = kFeedMaxBytes;
const int kMaxListingBytes = 16 * 1024 * 1024;

/// Names one listing may hold. A directory has no byte count to cap, so its
/// listing is capped by entries.
const int kMaxListingEntries = 100000;

/// The read caps a folder route applies to each sync. Injected through
/// [FolderMode] so tests can reach a cap with small numbers.
class FolderLimits {
  const FolderLimits({
    this.filesPerFeed = 10000,
    this.filesPerSync = 100000,
    this.bytesPerSync = 512 * 1024 * 1024,
  });

  final int filesPerFeed;
  final int filesPerSync;
  final int bytesPerSync;
}

/// Raised by a store when a body or a listing is over its cap. A caller refuses
/// the feed it was reading, not the sync; a top-level listing over its cap takes
/// its route down, as [RouteUnavailableException] does.
class FolderLimitException extends KodsyncException {
  const FolderLimitException(super.message);
}

/// Raised by a store whose listing cannot be read as names. Like
/// [FolderLimitException], it refuses the feed being listed, and a top-level
/// listing that raises it takes its route down.
class MalformedListingException extends KodsyncException {
  const MalformedListingException(super.message);
}

/// Raised by a store that could not be reached or refused the request as a
/// whole, such as an HTTP error from its provider. A sync then skips that
/// route and goes on through the others; a refusal of one file or of a feed's
/// listing is a plain [KodsyncException] and refuses only that feed. A refusal
/// of the top-level `feeds` listing is the route's, as if it were unreachable.
///
/// [code] and [cause] keep what the provider said: a server's `rate_limited`,
/// `server_busy` or `quota_exceeded`, with its `SyncApiException` and so its
/// `retryAfter` or `limit` details.
///
/// The library's own stores throw this for a failure to reach the route, as
/// [reachRoute] and [isRouteFailure] describe.
class RouteUnavailableException extends KodsyncException {
  const RouteUnavailableException(super.message, {super.code, this.cause});

  /// The provider's own error, when it gave one.
  final Object? cause;
}

/// Whether [e] is the route failing to answer, rather than a refusal of what it
/// holds: a socket, HTTP client, TLS or peer-session connection failure, or a
/// timeout. Such a failure arrives as several classes, so a store maps all of
/// them to one [RouteUnavailableException].
///
/// An integrity signal is not a route failure, so it reaches the caller: a TLS
/// pin or certificate mismatch, and a peer that breaks the protocol. A peer
/// that broke the protocol is a [PeerException] that is not a
/// [PeerUnreachableException].
bool isRouteFailure(Object e) =>
    e is SocketException ||
    e is http.ClientException ||
    (e is TlsFailure && e is! TlsIntegrityFailure) ||
    e is PeerUnreachableException ||
    e is TimeoutException;

/// Runs [call], which reaches a route, and throws a failure to reach it as a
/// [RouteUnavailableException] that keeps the failure as its cause. Any other
/// error passes unchanged, so a refusal of one file or listing still refuses
/// only that feed.
Future<T> reachRoute<T>(String what, Future<T> Function() call) async {
  try {
    return await call();
  } on Object catch (e) {
    if (!isRouteFailure(e)) rethrow;
    throw RouteUnavailableException('$what could not be reached: $e', cause: e);
  }
}

/// Buffers [body], refusing before the first byte past [limit] is kept.
Future<Uint8List> readCapped(
  Stream<List<int>> body,
  int limit,
  String what,
) async {
  final out = BytesBuilder(copy: false);
  await for (final chunk in body) {
    if (out.length + chunk.length > limit) {
      throw FolderLimitException('$what is over $limit bytes');
    }
    out.add(chunk);
  }
  return out.takeBytes();
}

/// Whether [name] can be one entry of a folder. A listing may hold names that
/// decode to a path (`..%2F..%2Fx`) or carry control characters; those are not
/// entries and must not reach a path.
bool isSafeEntryName(String name) => _isPortableSegment(name);

/// Whether [name] is one entry of `feeds/`: a safe name that is also a device
/// id. Archives key their files by device id, so any other name is refused
/// before it reaches one.
bool isFolderDeviceName(String name) =>
    isSafeEntryName(name) && isValidDeviceId(name);

/// The names one level below [dir] that a reader may follow. A name that is not
/// one entry on every OS is dropped: the feeds refuse it as malformed, and no
/// store can open a directory of that name. Null when the store refuses to list
/// [dir], as it does for a link or a listing over its cap; the caller decides
/// what that means. A route failure is the route's, so it passes through.
Future<List<String>?> listReadable(FolderStore store, String dir) async {
  final List<String> names;
  try {
    names = await store.list(dir);
  } on RouteUnavailableException {
    rethrow;
  } on KodsyncException {
    return null;
  }
  return names.where(isSafeEntryName).toList();
}

/// Every file under [dir], found by listing: a path with no children is a file.
/// A folder the store refuses to list is left out, as a reader leaves out a
/// feed it refuses.
///
/// The walk goes at most [kWalkDepth] levels below [dir], as deep as a pool's
/// files sit, and lists at most [maxPaths] paths before it throws
/// [FolderLimitException]. A route answers every listing, so one that names a
/// child in every folder would otherwise keep the walk going without end.
Future<List<String>> filesUnder(
  FolderStore store,
  String dir, {
  int maxPaths = kMaxListingEntries,
}) async {
  final out = <String>[];
  var listed = 0;
  Future<void> walk(String dir, int depth) async {
    for (final name in await listReadable(store, dir) ?? const <String>[]) {
      if (++listed > maxPaths) {
        throw FolderLimitException(
          '${shown(dir)} holds more than $maxPaths paths',
        );
      }
      final path = '$dir/$name';
      final children = await listReadable(store, path);
      if (children == null) continue;
      if (children.isEmpty) {
        out.add(path);
      } else if (depth > 1) {
        await walk(path, depth - 1);
      }
    }
  }

  await walk(dir, kWalkDepth);
  return out;
}

/// How deep a pool's files sit below their root: `wraps/<epoch>/<auth>/<file>`.
const int kWalkDepth = 3;
