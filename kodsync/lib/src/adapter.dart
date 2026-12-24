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
    this.writerDeviceId,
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

  /// The device that wrote this version. Null for a pending local edit, which
  /// this device wrote. The library sets it when [SyncAdapter.resolve] is
  /// asked about two versions that are both in the folder, so each side names
  /// its own writer.
  final String? writerDeviceId;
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
    this.settles,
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

  /// Set when this change settles a conflict with a local edit: the
  /// `modifiedMs` of the [OutgoingChange] that [SyncAdapter.resolve] was asked
  /// about. [SyncAdapter.applyRemote] writes over a dirty row only when the
  /// row still carries this `modifiedMs`; a later edit has another and is
  /// kept. Null for a plain pull.
  final int? settles;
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

/// Newer `modifiedMs` wins; a tie goes to the larger writer device id. The
/// writer of [local] is [OutgoingChange.writerDeviceId]. The library names the
/// writer of a pending edit in every [SyncAdapter.resolve] call, so
/// [localDeviceId] only matters for a call made outside resolve, where a null
/// writer would otherwise tie with nothing. Every device reaches the same
/// answer, since the writers name themselves rather than the device that
/// resolves. A tie between two versions by one writer keeps the remote value;
/// the library presents the versions in id order, so that is the same on every
/// device.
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
  final localWriter = local.writerDeviceId ?? localDeviceId;
  if (localWriter != null && localWriter.compareTo(remote.writerDeviceId) > 0) {
    return const KeepLocal();
  }
  return const KeepRemote();
}

/// The app's side of sync. Collections starting with `_ks.` never reach it.
abstract interface class SyncAdapter {
  /// Changes not yet pushed, at most [limit], in a stable order. Rows the
  /// library reported as too large stay pending and come first, so it asks for
  /// more rows than it has seen to reach the valid ones behind them.
  Future<List<OutgoingChange>> pendingChanges({required int limit});

  /// Called after the server accepted [changes]. Clear their dirty marks, but
  /// only for records not edited since.
  Future<void> markPushed(List<OutgoingChange> changes);

  /// Stores remote changes, and clears the dirty mark of each row it writes.
  ///
  /// A row with a local change not yet pushed is left untouched, so an edit
  /// made during a sync is never overwritten. The one exception is a change
  /// whose [IncomingChange.settles] equals the row's current `modifiedMs`: the
  /// library settled exactly that edit through [resolve], which chose the
  /// remote value or a merge. Check the row and write it in one step, such as
  /// one database transaction, so an edit made between the check and the write
  /// is kept. A row left untouched keeps its dirty mark, and the next sync
  /// resolves it.
  Future<void> applyRemote(List<IncomingChange> changes);

  /// Decides between the pending [local] change and the pulled [remote] one.
  /// [lastWriterWins] is a fair default.
  Future<ConflictChoice> resolve(OutgoingChange local, IncomingChange remote);

  /// Whether the row has a local change not pushed yet. A pulled change to
  /// such a row is not applied, and the next push settles it through
  /// [resolve]. The library asks before [applyRemote] and again after it: a
  /// row still pending after the write keeps its old base, so the next sync
  /// resolves it.
  Future<bool> hasPendingChange(String collection, String id);

  /// Whether the app holds any synced rows. Joining another pool erases them,
  /// so the new device warns the person when this is true.
  Future<bool> hasData();

  /// Delete every synced record. Called when joining another pool.
  Future<void> wipe();
}
