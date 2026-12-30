import 'dart:typed_data';

import 'codec.dart' show constantTimeEquals;
import 'errors.dart';
import 'feed_archive.dart';
import 'feed_writer.dart' show segmentPath, segmentSeqOf, snapshotStart;
import 'folder_store.dart';
import 'models.dart';
import 'server_store.dart';

/// Whether [e] is a route's refusal: an answer of the server, a protocol it
/// does not speak, or its claim that this device was removed. During a sync
/// each is that route's alone, so one hostile route cannot stop the sync over
/// the others. The sync judges a removal claim once it ends.
bool isRouteRefusal(Object e) =>
    e is RemovalClaim ||
    e is IncompatibleProtocolException ||
    e is SyncApiException;

/// One route of a pool, opened for this session: where the pool's files live
/// off the device. [error] is the first failure seen on it since [reset].
/// During a sync a route that failed is skipped for the rest of the sync, so
/// a dead server costs one timeout, not one per file.
class OpenRoute {
  OpenRoute(this.route, this.store);

  final PoolRoute route;
  final FolderStore store;
  Object? error;
  StackTrace? _stack;
  bool _down = false;

  bool get up => !_down;

  void reset() {
    error = null;
    _stack = null;
    _down = false;
  }
}

/// A pool's files as the feed engine sees them: the device's replica, kept
/// in step with every route the pool has.
///
/// - Feeds, wraps and recovery files are read from the first route that has
///   them, and from the replica when none does: with a route reachable the
///   engine judges what the route shows, and the replica carries the pool when
///   every route is down. A verifier takes
///   [copies] instead, every distinct copy, so junk on one route cannot stand
///   in for an honest copy another store holds. Feed segments reach the
///   replica only once verified ([fillFrom]); a route can withhold, never
///   plant.
/// - Every write goes to the replica and to each route that is up. Outside a
///   sync, a write or delete no route took throws, so the call can be tried
///   again; the replica keeps it either way.
/// - Offers, clock probes and blobs live on the routes alone: they belong to
///   one route's pairing or clock, or are too large to copy to every device.
///   A pool with no store route (peers only) keeps them in the replica, and
///   a chunk fetched from a member goes there too.
/// - A route that fails is marked down for the rest of the sync, and the
///   replica carries on: a sync with every route down still commits locally.
class PoolStore implements FolderStore {
  PoolStore(this.replica, this.routes, {this.unopened = const {}});

  final FolderStore replica;
  final List<OpenRoute> routes;

  /// Store routes this device could not open, each with the error that stopped
  /// it. They take no part in the sync, which reports each one as a skipped
  /// route.
  final Map<PoolRoute, Object> unopened;

  Iterable<OpenRoute> get _up => routes.where((r) => r.up);

  /// True during a sync: a route that fails is then skipped until it ends,
  /// and its failures are reported, not thrown.
  bool syncing = false;

  void reset() {
    for (final r in routes) {
      r.reset();
    }
  }

  static bool _onReplica(String path) =>
      path.startsWith('feeds/') ||
      path.startsWith('wraps/') ||
      path.startsWith('recover/') ||
      path == 'feeds' ||
      path == 'wraps' ||
      path == 'recover';

  bool _local(String path) => routes.isEmpty || _onReplica(path);

  /// [root] marks a listing of a top-level directory, which names every feed or
  /// file of its kind. A refusal of such a listing is the route's failure, since
  /// no single feed is at fault.
  Future<T?> _on<T>(
    OpenRoute r,
    Future<T> Function(FolderStore s) call, {
    bool root = false,
  }) async {
    try {
      return await call(r.store);
    } on RouteUnavailableException catch (e, st) {
      return _down(r, e, st);
    } on KodsyncException catch (e, st) {
      // A refusal of one file or listing goes to the engine, which refuses
      // that feed alone, as with one folder. A transport failure that a store
      // let through still means the route is down.
      if (isRouteFailure(e) ||
          (root && _refusedListing(e)) ||
          (syncing && isRouteRefusal(e))) {
        return _down(r, e, st);
      }
      rethrow;
    } on Object catch (e, st) {
      return _down(r, e, st);
    }
  }

  // Only a listing the store refused takes the route down: a sign-in answer
  // such as a removal or a protocol refusal still reaches the caller.
  static bool _refusedListing(Object e) =>
      e is FolderLimitException || e is MalformedListingException;

  T? _down<T>(OpenRoute r, Object e, StackTrace st) {
    if (r.error == null) {
      r.error = e;
      r._stack = st;
    }
    if (syncing) r._down = true;
    return null;
  }

  @override
  Future<List<String>> list(String dir) async {
    final names = <String>{if (_local(dir)) ...await replica.list(dir)};
    final root = !dir.contains('/');
    for (final r in _up.toList()) {
      names.addAll(await _on(r, (s) => s.list(dir), root: root) ?? const []);
    }
    return names.toList()..sort();
  }

  /// What the folder shows: the first route that has [path], then the replica.
  /// A caller that checks what a route holds (a write's read-back) needs this
  /// order. A caller that verifies bytes takes [copies] instead.
  @override
  Future<Uint8List?> read(String path) async {
    for (final r in _up.toList()) {
      final bytes = await _on(r, (s) => s.read(path));
      if (bytes != null) return bytes;
    }
    return _local(path) ? replica.read(path) : null;
  }

  /// Every distinct copy of [path] the pool holds: the replica's first, then
  /// each route that is up, in turn. A verifier keeps the copy it accepts, so
  /// junk on one route cannot shadow the honest copy another store holds.
  Future<List<Uint8List>> copies(String path) async {
    final out = <Uint8List>[];
    void add(Uint8List? bytes) {
      if (bytes == null) return;
      if (out.any((o) => constantTimeEquals(o, bytes))) return;
      out.add(bytes);
    }

    if (_local(path)) add(await replica.read(path));
    for (final r in _up.toList()) {
      final bytes = await _on(r, (s) => s.read(path));
      add(bytes);
    }
    return out;
  }

  /// False when any store already held [path]: the caller compares bytes,
  /// as it would with one folder.
  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    var wrote = true;
    if (_local(path)) wrote = await replica.writeOnce(path, bytes);
    OpenRoute? failed;
    var took = false;
    for (final r in _up.toList()) {
      // This call's own failure, not one an earlier call left on the route.
      if (!syncing) r.reset();
      final ok = await _on(r, (s) => s.writeOnce(path, bytes));
      if (ok == null) {
        failed ??= r;
        continue;
      }
      took = true;
      if (!ok) wrote = false;
    }
    final f = failed;
    if (f != null && !took && (!syncing || !_local(path))) {
      Error.throwWithStackTrace(f.error!, f._stack!);
    }
    return wrote;
  }

  /// The replica always forgets [path], since it may hold a copy of any path
  /// (a blob chunk a member sent). Routes that fail are reported as in
  /// [writeOnce].
  @override
  Future<void> delete(String path) async {
    await replica.delete(path);
    OpenRoute? failed;
    var took = false;
    for (final r in _up.toList()) {
      if (!syncing) r.reset();
      final ok = await _on(r, (s) async {
        await s.delete(path);
        return true;
      });
      if (ok == null) {
        failed ??= r;
      } else {
        took = true;
      }
    }
    final f = failed;
    if (f != null && !took && (!syncing || !_local(path))) {
      Error.throwWithStackTrace(f.error!, f._stack!);
    }
  }

  /// A route's time: the provider's clock is the one a recovery wait trusts,
  /// never this device's. A file no route holds has no time, even when the
  /// replica has it, since the replica's time is whatever this device's clock
  /// said. A pool with no route has only the replica.
  @override
  Future<int?> modifiedMs(String path) async {
    for (final r in _up.toList()) {
      final ms = await _on(r, (s) => s.modifiedMs(path));
      if (ms != null) return ms;
    }
    return routes.isEmpty ? replica.modifiedMs(path) : null;
  }

  /// Throws the first route's failure when every route failed since its
  /// [reset]: for a call that needs one route to hold its write. With
  /// [refusals], only when that failure is a refusal ([isRouteRefusal]): a
  /// sync reports routes it could not reach, and throws what refused it.
  void requireOneRoute({bool refusals = false}) {
    if (routes.isEmpty || routes.any((r) => r.error == null)) return;
    final r = routes.first;
    if (refusals && !isRouteRefusal(r.error!)) return;
    Error.throwWithStackTrace(r.error!, r._stack!);
  }

  /// Signs in again to each server route on its next call.
  void renewSessions() {
    for (final r in routes) {
      if (r.store case final ServerStore s) s.renewSession();
    }
  }

  /// Whether some route measures time for a recovery wait. A pool with
  /// peers alone has none, and needs a member's countersign instead.
  bool get hasClock => routes.isNotEmpty;

  /// Copies into the replica every segment the archive verified that the
  /// replica lacks, from the device's newest snapshot up to [seen] per device,
  /// so the next sync reads them with every route down. Segments below the
  /// snapshot were compacted by their writer and are not copied back.
  Future<void> fillFrom(FeedArchive archive, Map<String, int> seen) async {
    if (routes.isEmpty) return;
    for (final MapEntry(key: device, value: high) in seen.entries) {
      final have = {
        for (final n in await replica.list('feeds/$device')) segmentSeqOf(n),
      };
      final start = await snapshotStart(archive, device);
      for (var seq = start; seq <= high; seq++) {
        if (have.contains(seq)) continue;
        final raw = await archive.segment(device, seq);
        if (raw != null) await replica.writeOnce(segmentPath(device, seq), raw);
      }
    }
  }

  /// Pushes to each route that is up what the replica holds and it lacks:
  /// segments, and the wraps and recovery files this device wrote. A writer's
  /// segment goes only from its newest snapshot on, and only above the lowest
  /// seq the route holds of that writer, so a feed its writer compacted is not
  /// brought back to a route, even one the replica still has the files for; a
  /// route that holds nothing of a writer gets the rest of the feed. This is
  /// how a route that was down, or one added later, catches up.
  Future<void> catchUp(
    FeedArchive archive, {
    bool strict = false,
    String? self,
  }) async {
    for (final r in _up.toList()) {
      // A strict catch-up reports what this call met, not an earlier failure.
      if (strict) r.reset();
      final before = r.error;
      await _on(r, (s) async {
        for (final device in await replica.list('feeds')) {
          try {
            await _catchUpFeed(s, device, archive, self: device == self);
          } on KodsyncException catch (e) {
            // A feed the route refuses to list is refused by the engine too;
            // the route's other feeds still catch up.
            if (e is RouteUnavailableException || isRouteFailure(e)) rethrow;
          }
        }
        for (final root in const ['wraps', 'recover']) {
          try {
            await _copyTree(replica, s, root);
          } on KodsyncException catch (e) {
            if (e is RouteUnavailableException || isRouteFailure(e)) rethrow;
          }
        }
      });
      if (strict && before == null && r.error != null) {
        Error.throwWithStackTrace(r.error!, r._stack!);
      }
    }
  }

  /// Pushes one writer's missing segments to [route]. For this device's own
  /// feed it then checks the route shows them: a provider that takes a
  /// segment and hides it would read as a rollback on every other device.
  ///
  /// Below the route's floor a writer's segments are skipped, since a feed its
  /// writer compacted must not come back. This device's own segments from its
  /// snapshot on are never compacted away by another writer, so a route that
  /// lacks one of them, below its floor or not, is refilled.
  Future<void> _catchUpFeed(
    FolderStore route,
    String device,
    FeedArchive archive, {
    required bool self,
  }) async {
    final start = await snapshotStart(archive, device);
    final ours = _seqs(await replica.list('feeds/$device'))
        .where((seq) => seq >= start);
    final theirs = _seqs(await route.list('feeds/$device'));
    final floor = theirs.isEmpty ? -1 : theirs.reduce(_min);
    final pushed = <int>[];
    for (final seq in ours) {
      if (theirs.contains(seq) || (!self && seq <= floor)) continue;
      final raw = await replica.read(segmentPath(device, seq));
      if (raw == null) continue;
      await route.writeOnce(segmentPath(device, seq), raw);
      pushed.add(seq);
    }
    if (!self || pushed.isEmpty) return;
    final shown = _seqs(await route.list('feeds/$device'));
    for (final seq in pushed) {
      if (!shown.contains(seq)) {
        throw RouteUnavailableException(
          'the route took segment $seq of this device and does not show it',
        );
      }
    }
  }

  static int _min(int a, int b) => a < b ? a : b;

  static Set<int> _seqs(List<String> names) => {
    for (final n in names)
      if (segmentSeqOf(n) case final int seq) seq,
  };

  /// Copies each file under [dir] in [from] that [to] lacks.
  static Future<void> _copyTree(
    FolderStore from,
    FolderStore to,
    String dir,
  ) async {
    final there = (await to.list(dir)).toSet();
    for (final name in await from.list(dir)) {
      final path = '$dir/$name';
      final bytes = await from.read(path);
      if (bytes != null) {
        if (!there.contains(name)) await to.writeOnce(path, bytes);
      } else {
        await _copyTree(from, to, path);
      }
    }
  }
}

/// Every distinct copy of [path] [store] holds, for a verifier. Only a
/// [PoolStore] has more than one; any other store has the copy it reads.
Future<List<Uint8List>> copiesOf(FolderReader store, String path) async {
  if (store is PoolStore) return store.copies(path);
  final bytes = await store.read(path);
  return [?bytes];
}
