import 'dart:typed_data';

/// Drives record padding: `high` hides sizes better, at a size cost.
enum Sensitivity {
  /// Pads to a bucket with at most about 12% overhead.
  normal,

  /// Pads to a power of two from 4 KiB, which reveals less and costs more.
  high,
}

/// A local change the adapter hands to the sync.
class OutgoingChange {
  OutgoingChange({
    required this.collection,
    required this.id,
    required this.body,
    required this.modifiedMs,
    this.schema = 0,
    this.sensitivity = Sensitivity.normal,
  });

  /// The app's name for the table or kind of record. Names starting `_ks.` are
  /// reserved.
  final String collection;

  /// The record's id within [collection].
  final String id;

  /// Null deletes the record.
  final Uint8List? body;

  /// When the row was last edited, in milliseconds since the Unix epoch by
  /// this device's clock. It decides [lastWriterWins], so keep it monotonic
  /// per row.
  final int modifiedMs;

  /// The app's version of the body format, so another device can read an
  /// older or newer body.
  final int schema;

  /// How hard the sync hides the size of the body.
  final Sensitivity sensitivity;

  /// A copy with a new [body] and [modifiedMs], for a merge.
  OutgoingChange withBody(Uint8List? body, int modifiedMs) => OutgoingChange(
    collection: collection,
    id: id,
    body: body,
    modifiedMs: modifiedMs,
    schema: schema,
    sensitivity: sensitivity,
  );
}

/// A change another device made, for [SyncAdapter.applyRemote].
class IncomingChange {
  IncomingChange({
    required this.collection,
    required this.id,
    required this.body,
    required this.deleted,
    required this.modifiedMs,
    required this.schema,
    required this.writerDeviceId,
  });

  /// The collection, as in [OutgoingChange.collection].
  final String collection;

  /// The record's id within [collection].
  final String id;

  /// The new body; null when [deleted].
  final Uint8List? body;

  /// True when the writer deleted the record.
  final bool deleted;

  /// The writer's [OutgoingChange.modifiedMs], by the writer's clock.
  final int modifiedMs;

  /// The writer's [OutgoingChange.schema].
  final int schema;

  /// The id of the device that wrote the change.
  final String writerDeviceId;
}

/// How to settle a pulled change that meets a pending local change.
sealed class ConflictChoice {
  const ConflictChoice();
}

/// Push the local value over the remote one.
class KeepLocal extends ConflictChoice {
  const KeepLocal();
}

/// Take the remote value; the local change is dropped.
class KeepRemote extends ConflictChoice {
  const KeepRemote();
}

/// Store [body] locally and push it over the remote value.
class Merged extends ConflictChoice {
  const Merged(this.body);

  final Uint8List body;
}

/// Newer `modifiedMs` wins; a tie goes to the larger device id. The local
/// device id is not part of [OutgoingChange], so pass [localDeviceId] to
/// break ties; without it a tie keeps the remote value, which every device
/// reaches the same way only when all of them pass it.
ConflictChoice lastWriterWins(
  OutgoingChange local,
  IncomingChange remote, {
  String? localDeviceId,
}) {
  if (local.modifiedMs != remote.modifiedMs) {
    return local.modifiedMs > remote.modifiedMs
        ? const KeepLocal()
        : const KeepRemote();
  }
  if (localDeviceId != null &&
      localDeviceId.compareTo(remote.writerDeviceId) > 0) {
    return const KeepLocal();
  }
  return const KeepRemote();
}

/// The app's side of sync. Collections starting with `_ks.` never reach it.
abstract interface class SyncAdapter {
  /// Changes not yet pushed, at most [limit].
  Future<List<OutgoingChange>> pendingChanges({required int limit});

  /// Called after the server accepted [changes]. Clear their dirty marks, but
  /// only for records not edited since.
  Future<void> markPushed(List<OutgoingChange> changes);

  /// Store remote changes and clear any pending local change to the same
  /// records.
  Future<void> applyRemote(List<IncomingChange> changes);

  /// Decides between the pending [local] change and the pulled [remote] one.
  /// [lastWriterWins] is a fair default.
  Future<ConflictChoice> resolve(OutgoingChange local, IncomingChange remote);

  /// Whether the row has a local change not pushed yet. A pulled change to
  /// such a row is held back and settled through [resolve] on the next push,
  /// so an edit made during a sync is never overwritten unseen.
  Future<bool> hasPendingChange(String collection, String id);

  /// Whether the app holds any synced rows. Joining another pool erases them,
  /// so the new device warns the person when this is true.
  Future<bool> hasData();

  /// Delete every synced record. Called when joining another pool.
  Future<void> wipe();
}
