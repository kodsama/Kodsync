import 'dart:typed_data';

import 'errors.dart';

/// What a device has verified from the folder or from peers: per device feed,
/// each segment's bytes. The archive is the device's own memory of what it
/// has seen, which is what makes a rolled-back folder detectable.
abstract interface class FeedArchive {
  /// The highest seq archived for [deviceId], or null when there is none.
  Future<int?> highestSeq(String deviceId);

  /// The archived bytes of segment [seq] of [deviceId], or null.
  Future<Uint8List?> segment(String deviceId, int seq);

  /// Archives a verified segment. Storing the same bytes again does nothing;
  /// different bytes under an archived seq throw [IntegrityException], since
  /// that device signed two histories.
  Future<void> store(String deviceId, int seq, Uint8List raw);
}
