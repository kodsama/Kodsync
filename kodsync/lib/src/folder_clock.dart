import 'dart:math';
import 'dart:typed_data';

import 'chain.dart';
import 'codec.dart';
import 'crypto.dart';
import 'feed_epochs.dart';
import 'feed_state.dart';
import 'feed_writer.dart' show segmentSeqOf;
import 'folder_store.dart';

/// Where the recover-start entry with [startHash] is anchored in a folder. The
/// file's modification time is the provider's, which the recovery clock reads.
String recoverStartPath(Uint8List startHash) =>
    'recover/${b64u(startHash)}.start';

/// Anchors a recover-start entry in the folder, once. Its file time is when the
/// recovery became visible to the provider, so a recovering device cannot make
/// the wait start earlier than that.
Future<void> publishRecoverStart(FolderStore store, Uint8List entry) async {
  final startHash = await sha512(entry);
  await store.writeOnce(recoverStartPath(startHash), entry);
}

/// The no-member recovery clock. The wait runs from the store's time for the
/// start anchor to the store's time for a probe written now, so the
/// recovering device's own clock is never read. On a local folder the store
/// is this device's file system: the clock is the device's own, and the
/// limit is stated in `docs/security.md`.
RecoveryElapsed folderRecoveryClock({
  required FolderStore store,
  required Random random,
  Duration wait = kRecoveryWait,
}) => (startHash) async {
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
};

/// Whether another device wrote past a recovery's start before it completed,
/// by the store's clock: then a member was there to countersign or veto it,
/// and the clock alone does not complete it. The recovering device's own
/// writes do not count, nor writes after its completion. A start the store
/// does not hold counts as written past.
RecoveryContested folderWritesAfterStart(FolderStore store) =>
    (startHash, deviceId) async {
      final startMs = await store.modifiedMs(recoverStartPath(startHash));
      if (startMs == null) return true;
      final endMs = await _completedAt(store, deviceId);
      for (final device in await store.list('feeds')) {
        if (device == deviceId) continue;
        final seqs = [
          for (final name in await store.list('feeds/$device'))
            if (segmentSeqOf(name) case final int seq) seq,
        ]..sort();
        Future<int?> at(int i) =>
            store.modifiedMs('feeds/$device/${seqs[i]}.seg');
        // Segments of one feed are stored in seq order, so the first one
        // stored after the start is found by halving.
        var lo = 0;
        var hi = seqs.length;
        while (lo < hi) {
          final mid = (lo + hi) ~/ 2;
          final t = await at(mid);
          if (t != null && t > startMs) {
            hi = mid;
          } else {
            lo = mid + 1;
          }
        }
        if (lo == seqs.length) continue;
        final t = await at(lo);
        if (t != null && (endMs == null || t <= endMs)) return true;
      }
      return false;
    };

/// The store's time for the completion of [deviceId]'s recovery, or null.
Future<int?> _completedAt(FolderStore store, String deviceId) async {
  for (final name in await store.list('recover')) {
    if (!name.endsWith('.complete')) continue;
    final path = 'recover/$name';
    final raw = await store.read(path);
    if (raw == null) continue;
    try {
      final entry = ChainEntry.parse(raw);
      if (entry.kind == ChainKind.recoverComplete &&
          ChainBody.parse(entry.kind, entry.payload).deviceId == deviceId) {
        return await store.modifiedMs(path);
      }
    } on FormatException {
      continue;
    }
  }
  return null;
}
