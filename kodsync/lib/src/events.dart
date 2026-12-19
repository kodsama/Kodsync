/// What the live change stream reports. None of it is content: on any kind,
/// the app calls `sync`.
enum PoolChangeKind {
  /// Records were written to the pool.
  records,

  /// The pool's membership changed (a device joined, left or was removed, or
  /// the keys rotated).
  membership,

  /// Changes may have been missed: the stream just started. Also each poll
  /// tick that found nothing to name.
  resync,
}

/// One notice from [Kodsync.changes].
final class PoolChange {
  const PoolChange(this.kind);

  final PoolChangeKind kind;

  @override
  String toString() => 'PoolChange(${kind.name})';
}
