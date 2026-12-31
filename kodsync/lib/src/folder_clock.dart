import 'dart:math';
import 'dart:typed_data';

import 'chain_state.dart' show kRecoveryMinWait;
import 'codec.dart';
import 'crypto.dart';
import 'feed_epochs.dart';
import 'feed_state.dart';
import 'feed_writer.dart' show segmentPath, segmentSeqOf;
import 'folder_store.dart';
import 'pool_store.dart';

/// Where the recover-start entry with [startHash] is anchored in a folder. The
/// file's modification time is the provider's, which the recovery clock reads.
String recoverStartPath(Uint8List startHash) =>
    'recover/${b64u(startHash)}.start';

/// Where the recover-complete entry with [completeHash] is anchored in a folder.
String recoverCompletePath(Uint8List completeHash) =>
    'recover/${b64u(completeHash)}.complete';

/// Anchors a recover-start entry in the folder, once. Its file time is when the
/// recovery became visible to the provider, so a recovering device cannot make
/// the wait start earlier than that.
Future<void> publishRecoverStart(FolderStore store, Uint8List entry) async {
  final startHash = await sha512(entry);
  await store.writeOnce(recoverStartPath(startHash), entry);
}

/// The stores whose clocks a recovery decision reads: each route of a pool, or
/// [store] alone. Each provider dates files as it likes, so the decision holds
/// only when every route agrees: one route cannot shorten the wait or hide a
/// member's write on its own. A pool with no route reads its replica. Null
/// while a route of the pool could not be opened: that route cannot be read,
/// so it holds the wait and contests the recovery, as a route that fails does.
List<FolderStore>? _clockStores(FolderStore store) => store is! PoolStore
    ? [store]
    : store.unopened.isNotEmpty
    ? null
    : store.routes.isEmpty
    ? [store]
    : [for (final r in store.routes) r.store];

/// The no-member recovery clock. On each route the wait runs from that route's
/// time for the start anchor to its time for a probe written now, so the
/// recovering device's own clock is never read. It has passed only when it
/// has on every route; a route that cannot be read, or that lacks the start,
/// holds it. On a local folder the store is this device's file system: the
/// clock is the device's own, and the limit is stated in `docs/security.md`.
RecoveryElapsed folderRecoveryClock({
  required FolderStore store,
  required Random random,
  Duration wait = kRecoveryMinWait,
}) => (startHash) async {
  final stores = _clockStores(store);
  if (stores == null) return false;
  for (final s in stores) {
    try {
      if (!await _elapsedOn(s, startHash, random, wait)) return false;
    } on Object {
      return false;
    }
  }
  return true;
};

Future<bool> _elapsedOn(
  FolderStore store,
  Uint8List startHash,
  Random random,
  Duration wait,
) async {
  final startMs = await store.modifiedMs(recoverStartPath(startHash));
  if (startMs == null) return false;
  final probe =
      'clock/${b64u(List.generate(16, (_) => random.nextInt(256)))}.probe';
  if (!await store.writeOnce(probe, Uint8List(0))) return false;
  try {
    final nowMs = await store.modifiedMs(probe);
    if (nowMs == null) return false;
    return recoveryWaitElapsed(firstSeenMs: startMs, nowMs: nowMs, wait: wait);
  } finally {
    await store.delete(probe);
  }
}

/// Whether another device wrote past a recovery's start before the recovery
/// completed with the entry hashed [completeHash], by the store's clock. Then a
/// member was there to countersign or veto it, and the clock alone does not
/// complete it. The recovering device's own writes do not count, nor writes
/// after that completion. A start the store does not hold counts as written
/// past. Each route is read on its own clock, and any one that shows such a
/// write, or cannot be read, contests the recovery.
///
/// A completion counts as contested too when the store does not hold it, or
/// holds it less than [kRecoveryMinWait] after the start. The clock then
/// completes nothing on its own, and the contest window ends at the same
/// instant the wait is measured to, so a completion written at once cannot end
/// the window early.
///
/// [completeHash] names an entry the chain accepted, so the file read is the
/// one the chain took. A file that holds no accepted entry is never read.
RecoveryContested folderWritesAfterStart(FolderStore store) =>
    (startHash, deviceId, completeHash) async {
      final stores = _clockStores(store);
      if (stores == null) return true;
      for (final s in stores) {
        try {
          if (await _contestedOn(s, startHash, deviceId, completeHash)) {
            return true;
          }
        } on Object {
          return true;
        }
      }
      return false;
    };

Future<bool> _contestedOn(
  FolderStore store,
  Uint8List startHash,
  String deviceId,
  Uint8List completeHash,
) async {
  final startMs = await store.modifiedMs(recoverStartPath(startHash));
  if (startMs == null) return true;
  final endMs = await store.modifiedMs(recoverCompletePath(completeHash));
  if (endMs == null || endMs - startMs < kRecoveryMinWait.inMilliseconds) {
    return true;
  }
  for (final device in await store.list('feeds')) {
    if (device == deviceId || !isFolderDeviceName(device)) continue;
    final names = await listReadable(store, 'feeds/$device');
    // A feed the store refuses may hold a write the wait must see, so the
    // contest stands until the feed can be read.
    if (names == null) return true;
    // Every segment is read, not only the newest: a provider may keep the
    // time of a segment that was re-stored after the start, which is not
    // in seq order.
    for (final name in names) {
      final seq = segmentSeqOf(name);
      if (seq == null) continue;
      final t = await store.modifiedMs(segmentPath(device, seq));
      if (t != null && t > startMs && t <= endMs) {
        return true;
      }
    }
  }
  return false;
}
