import 'dart:collection';
import 'dart:typed_data';

import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/feed_archive.dart';

/// An in-memory [FeedArchive] for tests.
class MemoryFeedArchive implements FeedArchive {
  final Map<String, SplayTreeMap<int, Uint8List>> _feeds = {};

  @override
  Future<int?> highestSeq(String deviceId) async {
    final feed = _feeds[deviceId];
    if (feed == null || feed.isEmpty) return null;
    return feed.lastKey();
  }

  @override
  Future<Uint8List?> segment(String deviceId, int seq) async =>
      _feeds[deviceId]?[seq];

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) async {
    final feed = _feeds.putIfAbsent(deviceId, SplayTreeMap.new);
    final old = feed[seq];
    if (old != null) {
      if (constantTimeEquals(old, raw)) return;
      throw IntegrityException('device $deviceId signed two segments $seq');
    }
    feed[seq] = Uint8List.fromList(raw);
  }
}
