import 'dart:math';
import 'dart:typed_data';

import 'chain.dart';
import 'codec.dart';
import 'config.dart';
import 'crypto.dart';
import 'errors.dart';
import 'folder_store.dart';
import 'feed.dart';
import 'feed_archive.dart';
import 'feed_state.dart';

/// The folder path of one of this device's segments. A name is never reused by
/// its writer, except to repair a torn write (see [FeedWriter.repair]).
String segmentPath(String deviceId, int seq) => 'feeds/$deviceId/$seq.seg';

/// The seq a segment file name holds, or null when the name is not one.
int? segmentSeqOf(String name) {
  if (!name.endsWith('.seg')) return null;
  return int.tryParse(name.substring(0, name.length - '.seg'.length));
}

/// The seq of the newest snapshot in [deviceId]'s archived feed, or 0 when
/// none. Segments below it may have been deleted by compaction, so nothing
/// below it is written back to a folder or copied to a route.
Future<int> snapshotStart(FeedArchive archive, String deviceId) async {
  final high = await archive.highestSeq(deviceId);
  if (high == null) return 0;
  for (var seq = high; seq > 0; seq--) {
    final segment = Segment.parse((await archive.segment(deviceId, seq))!);
    if (segment.entries.any((e) => e.kind == FeedKind.generation)) return seq;
  }
  return 0;
}

/// The mark a segment write leaves until the folder confirms it. A crash
/// between the publish and its read-back leaves the mark behind, and the next
/// sync repairs the feed.
class PublishMarker {
  PublishMarker(this._secrets, this._key);

  final SecretStore _secrets;
  final String _key;

  Future<bool> isSet() async => await _secrets.read(_key) != null;

  /// The seq the marker names, or null when no publish is unconfirmed.
  Future<int?> pendingSeq() async {
    final raw = await _secrets.read(_key);
    if (raw == null) return null;
    return ByteReader(raw).readU64();
  }

  /// Records the seq and hash of the segment about to be published.
  Future<void> set(int seq, Uint8List hash) =>
      _secrets.write(_key, cat([u64(seq), hash]));

  Future<void> clear() => _secrets.delete(_key);
}

/// Appends this device's segments. The archive is written before the folder,
/// so a segment the folder lost or tore is still in the archive, and
/// [repairIfDue] writes it again.
class FeedWriter {
  FeedWriter({
    required this.app,
    required this.poolId,
    required this.deviceId,
    required this.archive,
    required this.folder,
    required this.signer,
    required this.random,
    required this.marker,
  });

  final String app;
  final String poolId;
  final String deviceId;
  final FeedArchive archive;
  final FolderStore folder;
  final SignKey signer;
  final Random random;
  final PublishMarker marker;

  /// Builds the next segment from [entries], archives it, then writes it to the
  /// folder. Returns the bytes written.
  Future<Uint8List> append(List<FeedEntry> entries) async {
    // An earlier unconfirmed segment goes first, so the feed never has two
    // gaps in flight.
    await repairIfDue();
    final next = await nextPosition(archive, deviceId);
    final raw = await buildSegment(
      app: app,
      poolId: poolId,
      deviceId: deviceId,
      seq: next.seq,
      prev: next.prev,
      entries: entries,
      signer: signer,
      random: random,
    );
    await archive.store(deviceId, next.seq, raw);
    await marker.set(next.seq, await sha512(raw));
    await _publish(next.seq, raw);
    await marker.clear();
    return raw;
  }

  /// Repairs the feed only when it may be missing a segment: a publish is
  /// unconfirmed, or the folder lacks this device's newest archived segment.
  /// A clean feed costs one listing and no reads.
  Future<void> repairIfDue() async {
    if (!await marker.isSet() && !await _newestMissing()) return;
    await repair();
  }

  Future<bool> _newestMissing() async {
    final high = await archive.highestSeq(deviceId);
    if (high == null) return false;
    final names = await folder.list('feeds/$deviceId');
    return !names.contains('$high.seg');
  }

  /// Publishes what this device has verified, so the members can tell which
  /// segments of its feed they may compact away, and the chain head it has
  /// adopted, which is its ack.
  Future<Uint8List> publishSeen(ChainHead head, Map<String, int> seen) =>
      append([FeedEntry(FeedKind.seen, encodeSeenVector(head, seen))]);

  /// Compacts this device's feed by generation. Writes one snapshot segment
  /// that carries what still matters: the record versions this device heads,
  /// the own versions another device's counted version names as a parent,
  /// every chain and cut entry in its feed, its generation and its seen vector.
  /// Then it deletes the segments every other active member has verified.
  /// Nothing is deleted while a member has verified less. The archive keeps
  /// every segment, so rollback checks still hold.
  Future<void> compact({
    required FeedView view,
    required Set<String> activeMembers,
  }) async {
    final high = await archive.highestSeq(deviceId);
    if (high == null) return;
    final floor = _deletionFloor(view, activeMembers);
    // A snapshot that deletes nothing only adds a segment, so it waits until
    // every other active member has verified some of this feed. A view with no
    // head verified no member's feed, so the floor is null then too.
    final head = view.chain.head;
    if (floor == null || head == null) return;
    // Another member's head can stop counting (a rollback, a removal), and then
    // the version it superseded is the record's only head left.
    final named = {
      for (final e in view.namedParents.entries)
        if (e.key != deviceId) ...e.value,
    };
    final carried = <FeedEntry>[];
    final kept = <String>{};
    final keptRecords = <String>{};
    for (var seq = 0; seq <= high; seq++) {
      final segment = Segment.parse((await archive.segment(deviceId, seq))!);
      for (final e in segment.entries) {
        if (e.kind == FeedKind.record) {
          final id = b64u(await RecordVersion.parse(e.bytes).id());
          if (named.contains(id) && keptRecords.add(id)) carried.add(e);
          continue;
        }
        if (e.kind != FeedKind.chain && e.kind != FeedKind.cut) continue;
        if (kept.add(b64u(await sha512(e.bytes)))) carried.add(e);
      }
    }
    for (final heads in view.heads.values) {
      for (final node in heads) {
        if (node.deviceId != deviceId) continue;
        carried.add(FeedEntry(FeedKind.record, node.version.encode()));
      }
    }
    final generation = await _snapshotGeneration() + 1;
    carried
      ..add(FeedEntry(FeedKind.generation, encodeGeneration(generation)))
      ..add(FeedEntry(FeedKind.seen, encodeSeenVector(head, view.seen)));
    if (carried.length > kFeedMaxEntries) {
      throw SegmentTooLargeException(
        'the live state needs ${carried.length} entries; one snapshot holds $kFeedMaxEntries',
      );
    }
    await append(carried);
    await _deleteThrough(floor);
  }

  /// The highest seq whose segments may be deleted, or null while a member
  /// blocks it. Every active member that has verified a segment of this feed
  /// must claim the seq, and the floor never passes what this read verified of
  /// this feed. A claim cannot pass that bound: the read ignores a seen entry
  /// past the newest segment it holds (see [FeedView.seenBy]).
  int? _deletionFloor(FeedView view, Set<String> activeMembers) {
    final own = view.seen[deviceId];
    if (own == null) return null;
    var floor = own;
    for (final member in activeMembers) {
      if (member == deviceId) continue;
      // A member with no verified segment has read nothing yet. It reads the
      // snapshot when it arrives, so it cannot need what is deleted.
      if (!view.seen.containsKey(member)) continue;
      final verified = view.seenBy[member]?[deviceId];
      if (verified == null || verified < 0) return null;
      floor = min(floor, verified);
    }
    return floor;
  }

  /// Deletes this device's segments at or below [floor] that the folder still
  /// holds. The listing finds them, so a run starts where the last one stopped
  /// instead of walking every seq from 0.
  Future<void> _deleteThrough(int floor) async {
    final dir = 'feeds/$deviceId';
    for (final name in await folder.list(dir)) {
      final seq = segmentSeqOf(name);
      if (seq != null && seq <= floor) await folder.delete('$dir/$name');
    }
  }

  /// The generation of the newest snapshot in the archive, or 0.
  Future<int> _snapshotGeneration() async {
    final high = await archive.highestSeq(deviceId);
    if (high == null) return 0;
    for (var seq = high; seq >= 0; seq--) {
      final segment = Segment.parse((await archive.segment(deviceId, seq))!);
      for (final e in segment.entries) {
        if (e.kind == FeedKind.generation) return parseGeneration(e.bytes);
      }
    }
    return 0;
  }

  /// Makes every archived segment of this device present in the folder, from
  /// the newest snapshot on. A missing file is written; a torn one, which is a
  /// prefix of the archived bytes, is replaced. Other bytes at a segment path
  /// are never overwritten. At the unconfirmed seq they throw
  /// [IntegrityException]: this device cannot move past a seq it never got into
  /// the folder, since readers would take the gap for a cut. At an earlier seq
  /// the folder changed a segment that was confirmed, and readers keep the copy
  /// they read and report the change.
  ///
  /// Without [full], only the seqs the folder listing lacks are written, plus
  /// the unconfirmed seq, which may be torn. A full repair reads back and
  /// replaces every segment, so it also heals a torn or changed one that a
  /// listing cannot show.
  Future<void> repair({bool full = false}) async {
    final high = await archive.highestSeq(deviceId);
    if (high == null) return;
    final pending = await marker.pendingSeq();
    final listed = {
      for (final name in await folder.list('feeds/$deviceId'))
        if (segmentSeqOf(name) case final int seq) seq,
    };
    if (!full &&
        pending == null &&
        Iterable<int>.generate(high + 1).every(listed.contains)) {
      return;
    }
    for (var seq = await snapshotStart(archive, deviceId); seq <= high; seq++) {
      if (!full && seq != pending && listed.contains(seq)) continue;
      final raw = await archive.segment(deviceId, seq);
      if (raw == null) {
        throw IntegrityException('the archive lacks own segment $seq');
      }
      try {
        await _publish(seq, raw);
      } on IntegrityException {
        if (seq == pending) rethrow;
      }
    }
    if (pending != null) await marker.clear();
  }

  Future<void> _publish(int seq, Uint8List raw) async {
    final path = segmentPath(deviceId, seq);
    if (await folder.writeOnce(path, raw)) {
      // Some providers ignore If-None-Match and replace the file, then answer
      // the PUT as created. The write counts only if the folder holds these
      // bytes now.
      final stored = await folder.read(path);
      if (stored == null) {
        throw KodsyncException('the folder lost segment $seq after writing it');
      }
      if (!constantTimeEquals(stored, raw)) {
        throw IntegrityException(
          'the folder replaced segment $seq after writing it',
        );
      }
      return;
    }
    final have = await folder.read(path);
    if (have == null) {
      throw KodsyncException('the folder refused segment $seq and has none');
    }
    if (constantTimeEquals(have, raw)) return;
    // A torn write, or bytes this device never signed: anyone who can write
    // the folder could plant them, and leaving them would stop this feed for
    // good. Only a segment this device signed is kept, as readers judge two of
    // those at one seq.
    if ((have.length < raw.length && _isPrefix(have, raw)) ||
        !await _signedHere(have)) {
      await folder.delete(path);
      if (await folder.writeOnce(path, raw)) return;
      throw KodsyncException('the folder refused segment $seq again');
    }
    throw IntegrityException('the folder holds other bytes for segment $seq');
  }

  Future<bool> _signedHere(Uint8List bytes) async {
    try {
      final segment = Segment.parse(bytes);
      return segment.deviceId == deviceId &&
          await segment.verify(signer.publicKey);
    } on FormatException {
      return false;
    }
  }

  static bool _isPrefix(Uint8List short, Uint8List full) {
    for (var i = 0; i < short.length; i++) {
      if (short[i] != full[i]) return false;
    }
    return true;
  }
}
