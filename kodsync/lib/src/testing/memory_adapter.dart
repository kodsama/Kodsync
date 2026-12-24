import 'dart:typed_data';

import '../adapter.dart';

/// One row of a [MemoryAdapter]. `body` is null for a local delete that is
/// not pushed yet.
class MemoryRow {
  MemoryRow(
    this.body,
    this.modifiedMs, {
    this.dirty = false,
    this.schema = 1,
    this.sensitivity = Sensitivity.normal,
  });

  Uint8List? body;
  int modifiedMs;
  bool dirty;
  int schema;
  Sensitivity sensitivity;
}

/// A [SyncAdapter] over a Map, for tests of an app that uses Kodsync. Rows are
/// keyed `collection/id`. [put] and [remove] stand in for a person editing and
/// mark the row dirty. [applyRemote] replaces a dirty row only when
/// [pendingChanges] last handed out that same edit, so a conflict the library
/// is settling goes through, and any edit made since is kept.
/// A local delete keeps a dirty row with a null body until it is pushed.
/// Conflicts go to [resolver], or to [lastWriterWins] with [deviceId].
class MemoryAdapter implements SyncAdapter {
  MemoryAdapter({this.deviceId, this.resolver});

  /// Every row by `collection/id`, including dirty and pending deletes.
  final Map<String, MemoryRow> rows = {};
  String? deviceId;
  ConflictChoice Function(OutgoingChange, IncomingChange)? resolver;

  /// How many times [wipe] ran.
  int wipes = 0;

  /// Runs after each [markPushed], as a person editing mid-sync would.
  void Function()? onMarkPushed;

  /// The modifiedMs of each row the last [pendingChanges] call returned.
  final Map<String, int> _handedOut = {};

  /// The row key for [collection] and [id].
  static String key(String collection, String id) => '$collection/$id';

  /// Writes a dirty row, as the app does when the person edits.
  void put(
    String collection,
    String id,
    String text, {
    required int modifiedMs,
    Sensitivity sensitivity = Sensitivity.normal,
  }) {
    rows[key(collection, id)] = MemoryRow(
      Uint8List.fromList(text.codeUnits),
      modifiedMs,
      dirty: true,
      sensitivity: sensitivity,
    );
  }

  /// Marks the row deleted and dirty.
  void remove(String collection, String id, {required int modifiedMs}) {
    rows[key(collection, id)] = MemoryRow(null, modifiedMs, dirty: true);
  }

  /// The body of the row as text, or null when absent or deleted.
  String? text(String collection, String id) {
    final b = rows[key(collection, id)]?.body;
    return b == null ? null : String.fromCharCodes(b);
  }

  /// Keys of rows with a body.
  Set<String> get live => {
    for (final e in rows.entries)
      if (e.value.body != null) e.key,
  };

  @override
  Future<List<OutgoingChange>> pendingChanges({required int limit}) async {
    final out = [
      for (final e in rows.entries)
        if (e.value.dirty)
          OutgoingChange(
            collection: e.key.split('/').first,
            id: e.key.substring(e.key.indexOf('/') + 1),
            body: e.value.body,
            modifiedMs: e.value.modifiedMs,
            schema: e.value.schema,
            sensitivity: e.value.sensitivity,
          ),
    ].take(limit).toList();
    _handedOut
      ..clear()
      ..addAll({for (final c in out) key(c.collection, c.id): c.modifiedMs});
    return out;
  }

  @override
  Future<void> markPushed(List<OutgoingChange> changes) async {
    for (final c in changes) {
      final k = key(c.collection, c.id);
      final row = rows[k];
      if (row == null || row.modifiedMs != c.modifiedMs) continue;
      if (row.body == null) {
        rows.remove(k);
      } else {
        row.dirty = false;
      }
    }
    onMarkPushed?.call();
  }

  @override
  Future<bool> hasPendingChange(String collection, String id) async =>
      rows[key(collection, id)]?.dirty ?? false;

  @override
  Future<void> applyRemote(List<IncomingChange> changes) async {
    for (final c in changes) {
      final k = key(c.collection, c.id);
      final row = rows[k];
      if (row != null && row.dirty && _handedOut[k] != row.modifiedMs) continue;
      if (c.deleted) {
        rows.remove(k);
      } else {
        rows[k] = MemoryRow(c.body, c.modifiedMs, schema: c.schema);
      }
    }
  }

  @override
  Future<ConflictChoice> resolve(
    OutgoingChange local,
    IncomingChange remote,
  ) async =>
      resolver?.call(local, remote) ??
      lastWriterWins(local, remote, localDeviceId: deviceId);

  @override
  Future<bool> hasData() async => live.isNotEmpty;

  @override
  Future<void> wipe() async {
    wipes++;
    rows.clear();
  }
}
