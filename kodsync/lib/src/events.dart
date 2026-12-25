import 'models.dart';

/// What the live change stream reports. None of it is content: on any kind,
/// the app calls `sync`.
enum PoolChangeKind {
  /// Records were written to the pool.
  records,

  /// The pool's membership changed (a device joined, left or was removed, or
  /// the keys rotated).
  membership,

  /// Changes may have been missed: the stream just started, once.
  resync,
}

/// One notice from [Kodsync.changes].
final class PoolChange {
  const PoolChange(this.kind);

  final PoolChangeKind kind;

  @override
  String toString() => 'PoolChange(${kind.name})';
}

/// One inbound peer session that reached its exchange or failed, as
/// [PeerServer.sessions] reports it. A session that only serves a blob chunk,
/// the epoch wraps or a recovery snapshot reports nothing when it succeeds.
final class PeerSessionEvent {
  const PeerSessionEvent({
    this.deviceId,
    this.report,
    this.membershipChanged = false,
    this.error,
  });

  /// The member the handshake named, or null when it named none.
  final String? deviceId;

  /// What the exchange applied. Null when the session failed.
  final PeerSyncReport? report;

  /// Whether the exchange changed which devices are active in the pool.
  final bool membershipChanged;

  /// Why the session failed, or null when it did not. A [DeviceRemovedException]
  /// means this device was removed from the pool or the pool was deleted, and
  /// this device has forgotten it.
  final Object? error;
}
