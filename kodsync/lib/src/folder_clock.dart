import 'dart:math';
import 'dart:typed_data';

import 'codec.dart';
import 'crypto.dart';
import 'feed_epochs.dart';
import 'feed_state.dart';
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

/// The no-member recovery clock for folder pools. The wait runs from the
/// provider's time for the start anchor to the provider's time for a probe
/// written now, so the recovering device's own clock is never read. On a local
/// folder the provider is this device's file system: the clock is the device's
/// own, and the limit is stated in `docs/security.md`.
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
