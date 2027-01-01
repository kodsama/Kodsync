import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'adapter.dart';
import 'chain.dart';
import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'envelope.dart';
import 'errors.dart';
import 'members.dart' show isValidDeviceId;
import 'pool_keys.dart';

/// Signed device feeds, the data model of every pool. Layout and
/// rules: `docs/modes.md`.
const String kFeedMagic = 'KSFD';
const int kFeedVersion = kProtocolVersion;
const int kFeedMaxEntries = 1024;
const int kFeedMaxBytes = 8 * 1024 * 1024;
const int kFeedMaxParents = 64;
const int _recordIdBytes = 16;

/// The entry bytes a writer packs into one segment. The rest of the cap is the
/// signature, the CMS framing and the header, which a full budget never reaches.
const int kFeedEntryBudget = kFeedMaxBytes - 1024 * 1024;

enum FeedKind {
  record(1),
  chain(2),
  cut(3),

  /// What the writer has verified, per device feed. Read for compaction.
  seen(4),

  /// The compaction generation a snapshot segment starts.
  generation(5);

  const FeedKind(this.code);

  /// The frozen wire number.
  final int code;

  static FeedKind fromCode(int code) {
    for (final k in values) {
      if (k.code == code) return k;
    }
    throw FormatException('unknown feed entry kind $code');
  }
}

/// One entry as it sits in a segment: its kind and the bytes of its payload.
class FeedEntry {
  const FeedEntry(this.kind, this.bytes);

  final FeedKind kind;
  final Uint8List bytes;

  Uint8List encode() => cat([u8(kind.code), u32(bytes.length), bytes]);
}

/// One version of a record. Its id is SHA-512 of [encode], so a version can
/// be named by the versions it replaced without a server to number them.
class RecordVersion {
  RecordVersion({
    required this.recordId,
    required List<Uint8List> parents,
    required this.envelope,
  }) : parents = List.unmodifiable(parents) {
    if (_versionProblem(recordId, this.parents) case final error?) {
      throw ArgumentError.value(recordId, 'recordId', error);
    }
  }

  /// Refuses anything that is not exactly one version.
  factory RecordVersion.parse(Uint8List bytes) {
    final r = ByteReader(bytes);
    final recordId = r.readLpStr();
    final n = r.readU16();
    if (n > kFeedMaxParents) {
      throw const FormatException('too many parents');
    }
    final parents = [
      for (var i = 0; i < n; i++) Uint8List.fromList(r.take(64)),
    ];
    final envelope = Uint8List.fromList(r.take(r.readU32()));
    if (r.remaining != 0) {
      throw const FormatException('trailing bytes in a record version');
    }
    if (_versionProblem(recordId, parents) case final error?) {
      throw FormatException(error);
    }
    return RecordVersion(
      recordId: recordId,
      parents: parents,
      envelope: envelope,
    );
  }

  final String recordId;
  final List<Uint8List> parents;

  /// The sealed record: its clear header, then the sealed plaintext.
  final Uint8List envelope;

  Uint8List encode() => cat([
    lpStr(recordId),
    u16(parents.length),
    ...parents,
    u32(envelope.length),
    envelope,
  ]);

  Future<Uint8List> id() => sha512(encode());
}

/// Where a removed device's records stop counting. Carried in the same
/// segment as its remove entry, signed by whoever removed it.
class RemovalCut {
  const RemovalCut({required this.deviceId, required this.seq, this.hash});

  factory RemovalCut.parse(Uint8List bytes) {
    final r = ByteReader(bytes);
    final deviceId = r.readLpStr();
    final seq = r.readU64();
    final hash = r.remaining == kHashBytes
        ? Uint8List.fromList(r.take(kHashBytes))
        : null;
    if (r.remaining != 0) {
      throw const FormatException('trailing bytes in a removal cut');
    }
    return RemovalCut(deviceId: deviceId, seq: seq, hash: hash);
  }

  final String deviceId;

  /// The last segment seq of [deviceId] that counts.
  final int seq;

  /// SHA-512 of [deviceId]'s segment at [seq] as the remover verified it.
  /// Segments link by hash, so it fixes every segment up to the cut: a removed
  /// device that signs its old seqs again cannot pass its new records to a
  /// device that never read the first ones. Null in a device's cut of itself,
  /// which sits in the segment it would name, and in cuts written by 1.5.0 or
  /// older, which count only against the segment a reader archived before.
  final Uint8List? hash;

  Uint8List encode() => cat([lpStr(deviceId), u64(seq), ?hash]);
}

/// What a device had verified when it wrote a seen entry: the chain head it had
/// adopted, and the highest seq it held per device feed. The head is the
/// device's ack of the chain (see `FeedAck`).
typedef SeenVector = ({ChainHead head, Map<String, int> seen});

Uint8List encodeSeenVector(ChainHead head, Map<String, int> seen) {
  final keys = seen.keys.toList()..sort();
  return cat([
    u64(head.seq),
    head.hash,
    u32(keys.length),
    for (final k in keys) cat([lpStr(k), u64(seen[k]!)]),
  ]);
}

SeenVector parseSeenVector(Uint8List bytes) {
  final r = ByteReader(bytes);
  final head = ChainHead(
    r.readU64(),
    Uint8List.fromList(r.take(kChainHashBytes)),
  );
  final n = r.readU32();
  final seen = <String, int>{};
  for (var i = 0; i < n; i++) {
    final device = r.readLpStr();
    if (seen.containsKey(device)) {
      throw const FormatException('device repeated in a seen vector');
    }
    seen[device] = r.readU64();
  }
  if (r.remaining != 0) {
    throw const FormatException('trailing bytes in a seen vector');
  }
  return (head: head, seen: seen);
}

Uint8List encodeGeneration(int generation) => u64(generation);

int parseGeneration(Uint8List bytes) {
  final r = ByteReader(bytes);
  final g = r.readU64();
  if (r.remaining != 0) {
    throw const FormatException('trailing bytes in a generation');
  }
  return g;
}

/// A segment as stored, with its fields read out. [raw] is the exact P1 bytes
/// received: hashes and the signature never come from a re-encoding.
class Segment {
  Segment._({
    required this.raw,
    required this.app,
    required this.poolId,
    required this.deviceId,
    required this.seq,
    required this.prev,
    required this.entries,
  });

  final Uint8List raw;
  final String app;
  final String poolId;
  final String deviceId;
  final int seq;
  final Uint8List prev;
  final List<FeedEntry> entries;

  /// SHA-512 of the stored bytes. The next segment's `prev` names it.
  Future<Uint8List> hash() => sha512(raw);

  /// Structure only. Authority comes from [verify] and the chain.
  factory Segment.parse(Uint8List raw) {
    if (raw.length > kFeedMaxBytes) {
      throw const FormatException('segment too large');
    }
    final Uint8List body;
    try {
      body = cmsEContent(raw);
    } on IntegrityException {
      throw const FormatException('segment is not a signed object');
    }
    final r = ByteReader(body);
    if (utf8.decode(r.take(4)) != kFeedMagic) {
      throw const FormatException('not a feed segment');
    }
    if (r.readU8() != kFeedVersion) {
      throw const FormatException('unknown feed version');
    }
    final app = r.readLpStr();
    final poolId = r.readLpStr();
    final deviceId = r.readLpStr();
    // Checked here so a segment that names no device is refused as a format
    // error, not later as a KodsyncException from an archive keyed by device.
    if (!isValidDeviceId(deviceId)) {
      throw const FormatException('not a device id');
    }
    final seq = r.readU64();
    final prev = Uint8List.fromList(r.take(64));
    final count = r.readU32();
    if (count > kFeedMaxEntries) {
      throw const FormatException('too many entries');
    }
    final entries = <FeedEntry>[];
    for (var i = 0; i < count; i++) {
      final kind = FeedKind.fromCode(r.readU8());
      final bytes = Uint8List.fromList(r.take(r.readU32()));
      entries.add(FeedEntry(kind, bytes));
    }
    if (r.remaining != 0) {
      throw const FormatException('trailing bytes in a segment');
    }
    if (seq == 0 && !prev.every((b) => b == 0)) {
      throw const FormatException('segment 0 has a predecessor');
    }
    return Segment._(
      raw: Uint8List.fromList(raw),
      app: app,
      poolId: poolId,
      deviceId: deviceId,
      seq: seq,
      prev: prev,
      entries: entries,
    );
  }

  /// Checks the P1 signature with [signPub], the raw key the chain gives
  /// [deviceId]. A segment written into another device's feed fails here,
  /// because its signer is not the key of the device it names.
  Future<bool> verify(Uint8List signPub) async {
    if (signPub.length != kSignPubBytes) return false;
    try {
      await cmsVerify(raw, signPub);
      return true;
    } on IntegrityException {
      return false;
    }
  }
}

/// Builds and signs one segment. The caller stores it, in the archive and in
/// the folder, and never reuses its seq.
Future<Uint8List> buildSegment({
  required String app,
  required String poolId,
  required String deviceId,
  required int seq,
  required Uint8List prev,
  required List<FeedEntry> entries,
  required SignKey signer,
  required Random random,
}) async {
  if (entries.length > kFeedMaxEntries) {
    throw SegmentTooLargeException(
      'a segment holds $kFeedMaxEntries entries; these are ${entries.length}',
    );
  }
  final body = cat([
    utf8.encode(kFeedMagic),
    u8(kFeedVersion),
    lpStr(app),
    lpStr(poolId),
    lpStr(deviceId),
    u64(seq),
    prev,
    u32(entries.length),
    for (final e in entries) e.encode(),
  ]);
  final raw = await cmsSign(body, signer, random);
  if (raw.length > kFeedMaxBytes) {
    throw SegmentTooLargeException(
      'a segment is at most $kFeedMaxBytes bytes; this one is ${raw.length}',
    );
  }
  return raw;
}

/// The sealed record version an entry carries: the record sealed under the
/// pool's current epoch, plus the versions it
/// replaces. A tombstone is a version with a null [body].
Future<RecordVersion> sealRecordVersion({
  required PoolKeys keys,
  required String collection,
  required String localId,
  required Uint8List? body,
  required int modifiedMs,
  required int schema,
  required String writerDeviceId,
  required List<Uint8List> parents,
  required ChainHead writerHead,
  required Random random,
  Sensitivity sensitivity = Sensitivity.normal,
}) async {
  final envelope = await sealRecordData(
    keys: keys,
    collection: collection,
    localId: localId,
    body: body,
    modifiedMs: modifiedMs,
    schema: schema,
    writerDeviceId: writerDeviceId,
    writerHead: writerHead,
    random: random,
    sensitivity: sensitivity,
  );
  return RecordVersion(
    recordId: await keys.recordId(collection, localId),
    parents: parents,
    envelope: envelope,
  );
}

/// Why a version cannot be built from these fields, or null when it can.
String? _versionProblem(String recordId, List<Uint8List> parents) {
  if (unb64u(recordId).length != _recordIdBytes) {
    return 'not a record id';
  }
  if (parents.length > kFeedMaxParents) return 'too many parents';
  if (parents.any((p) => p.length != 64)) return 'a parent is not a SHA-512';
  return null;
}
