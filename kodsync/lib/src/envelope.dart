import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'adapter.dart';
import 'chain.dart';
import 'cms.dart';
import 'codec.dart';
import 'config.dart';
import 'errors.dart';
import 'padding.dart';
import 'pool_keys.dart';

/// Version, flags, epoch and the writer's verified chain head (seq and hash),
/// in clear. The nonces follow inside the sealed part, and the cipher
/// authenticates the whole header. The head records the chain the writer had
/// verified when it sealed the record; no read decides anything by it.
const int kHeaderBytes = 6 + 8 + kChainHashBytes;
const int kMaxInflated = 8 * 1024 * 1024;

/// The server's limit on one sealed record.
const int kRecordMaxBytes = 262144;

/// Every byte a record adds to its plaintext: the clear header and the seal.
const int kRecordOverhead = kHeaderBytes + kSymOverhead;

/// The largest padded plaintext that still seals under [kRecordMaxBytes].
const int kPlainMaxBytes = kRecordMaxBytes - kRecordOverhead;
const String _label = 'record';
const int _flagDeflate = 1;
const int _flagTombstone = 2;
// Set when the record was sealed as `Sensitivity.high`, so a re-seal keeps the
// power-of-two padding. Without it a rotation would drop the record to the
// normal buckets and reveal its length more precisely.
const int _flagHigh = 4;

final RegExp _collectionPattern = RegExp(r'^[a-z0-9._-]{1,64}$');

bool isReservedCollection(String collection) => collection.startsWith('_ks.');

void checkRecordName(String collection, String localId) {
  if (!_collectionPattern.hasMatch(collection)) {
    throw ArgumentError.value(collection, 'collection', 'invalid collection');
  }
  final n = utf8.encode(localId).length;
  if (n < 1 || n > 128) {
    throw ArgumentError.value(localId, 'id', 'must be 1 to 128 bytes');
  }
  // Another member writes the ids this device opens, and the app shows or
  // logs them: a control or bidi character could break a line or reorder
  // what a person reads.
  if (_idRefused.hasMatch(localId)) {
    throw ArgumentError.value(
      localId,
      'id',
      'must hold no control or bidi characters',
    );
  }
}

final RegExp _idRefused = RegExp(
  r'[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029'
  r'\u202a-\u202e\u2066-\u2069]',
);

/// Plain length after padding: the bucket [bucketLength] gives, capped at
/// [kPlainMaxBytes], so padding never turns a record that fits into one the
/// server refuses.
int paddedLength(int length, Sensitivity sensitivity) {
  if (length > kPlainMaxBytes) return length;
  return min(bucketLength(length, sensitivity), kPlainMaxBytes);
}

/// The seal's context: the pool, the record id and the clear header. Moving a
/// record to another id or pool, or editing its header, fails to open.
Uint8List _context({
  required PoolKeys keys,
  required String recordId,
  required Uint8List header,
}) => cat([lpStr(keys.app), lpStr(keys.poolId), lpStr(recordId), header]);

/// Seals one record under the pool's current epoch. [body] null makes a
/// tombstone. Compresses only when that is smaller.
Future<Uint8List> sealRecordData({
  required PoolKeys keys,
  required String collection,
  required String localId,
  required Uint8List? body,
  required int modifiedMs,
  required int schema,
  required String writerDeviceId,
  required ChainHead writerHead,
  required Random random,
  Sensitivity sensitivity = Sensitivity.normal,
  int? epoch,
}) async {
  checkRecordName(collection, localId);
  if (writerHead.seq < 0 || writerHead.hash.length != kChainHashBytes) {
    throw ArgumentError.value(writerHead, 'writerHead', 'not a chain head');
  }
  final e = epoch ?? keys.currentEpoch;
  var flags = 0;
  var content = body ?? Uint8List(0);
  if (body == null) {
    flags |= _flagTombstone;
  } else if (body.isNotEmpty) {
    final deflated = deflateRaw(body);
    if (deflated.length < body.length) {
      content = deflated;
      flags |= _flagDeflate;
    }
  }
  final unpadded = cat([
    lpStr(collection),
    lpStr(localId),
    u64(modifiedMs),
    lpStr(writerDeviceId),
    u16(schema),
    u32(content.length),
    content,
  ]);
  if (unpadded.length > kPlainMaxBytes) {
    throw RecordTooLargeException(collection, localId);
  }
  final plain = cat([
    unpadded,
    Uint8List(paddedLength(unpadded.length, sensitivity) - unpadded.length),
  ]);
  if (sensitivity == Sensitivity.high) flags |= _flagHigh;
  final header = cat([
    u8(kProtocolVersion),
    u8(flags),
    u32(e),
    u64(writerHead.seq),
    writerHead.hash,
  ]);
  final recordId = await keys.recordId(collection, localId);
  final sealed = await sealSym(
    key: await keys.recordKey(e),
    label: _label,
    context: _context(keys: keys, recordId: recordId, header: header),
    plain: plain,
    random: random,
  );
  return cat([header, sealed]);
}

class OpenedRecord {
  OpenedRecord({
    required this.collection,
    required this.localId,
    required this.body,
    required this.deleted,
    required this.modifiedMs,
    required this.schema,
    required this.writerDeviceId,
    required this.writerHead,
    required this.epoch,
    required this.sensitivity,
  });

  final String collection;
  final String localId;
  final Uint8List body;
  final bool deleted;
  final int modifiedMs;
  final int schema;
  final String writerDeviceId;
  final ChainHead writerHead;
  final int epoch;
  final Sensitivity sensitivity;
}

/// The epoch in the header of [data], or null when too short.
int? peekEpoch(Uint8List data) =>
    data.length < kHeaderBytes ? null : ByteData.sublistView(data).getUint32(2);

/// Opens [data] stored under [recordId]. Throws [IntegrityException] for any
/// failure: bad header, unknown epoch, seal, a record id that does not match
/// the opened collection and id, bad compression. With [orphan], the record
/// opens under that orphaned key of its epoch instead of the held one.
Future<OpenedRecord> openRecordData({
  required PoolKeys keys,
  required String recordId,
  required Uint8List data,
  int? orphan,
}) async {
  if (data.length < kRecordOverhead) {
    throw const IntegrityException('record too short');
  }
  if (data.length > kRecordMaxBytes) {
    throw const IntegrityException('record too large');
  }
  final header = Uint8List.sublistView(data, 0, kHeaderBytes);
  final version = header[0];
  if (version < kProtocolMin || version > kProtocolMax) {
    throw IntegrityException('unsupported record version $version');
  }
  final flags = header[1];
  if (flags & ~(_flagDeflate | _flagTombstone | _flagHigh) != 0) {
    throw const IntegrityException('unknown record flags');
  }
  final epoch = ByteData.sublistView(header).getUint32(2);
  if (orphan == null && !keys.epochs.containsKey(epoch)) {
    throw IntegrityException('no key for epoch $epoch');
  }
  final headerReader = ByteReader(header)..take(6);
  final int writerSeq;
  try {
    writerSeq = headerReader.readU64();
  } on FormatException {
    throw const IntegrityException('record names a chain head out of range');
  }
  final writerHead = ChainHead(
    writerSeq,
    Uint8List.fromList(headerReader.take(kChainHashBytes)),
  );
  final plain = await openSym(
    key: orphan == null
        ? await keys.recordKey(epoch)
        : await keys.orphanRecordKey(epoch, orphan),
    label: _label,
    context: _context(keys: keys, recordId: recordId, header: header),
    sealed: Uint8List.sublistView(data, kHeaderBytes),
    maxLength: kRecordMaxBytes,
  );
  try {
    final r = ByteReader(plain);
    final collection = r.readLpStr();
    final localId = r.readLpStr();
    final modifiedMs = r.readU64();
    final writer = r.readLpStr();
    final schema = r.readU16();
    final length = r.readU32();
    var body = r.take(length);
    checkRecordName(collection, localId);
    if (await keys.recordId(collection, localId) != recordId) {
      throw const IntegrityException('record id does not match its contents');
    }
    if (flags & _flagDeflate != 0) {
      body = inflateRaw(body, cap: kMaxInflated);
    }
    final deleted = flags & _flagTombstone != 0;
    if (deleted && body.isNotEmpty) {
      throw const IntegrityException('tombstone with a body');
    }
    return OpenedRecord(
      collection: collection,
      localId: localId,
      body: Uint8List.fromList(body),
      deleted: deleted,
      modifiedMs: modifiedMs,
      schema: schema,
      writerDeviceId: writer,
      writerHead: writerHead,
      epoch: epoch,
      sensitivity: flags & _flagHigh != 0
          ? Sensitivity.high
          : Sensitivity.normal,
    );
  } on FormatException {
    throw const IntegrityException('malformed record');
  } on ArgumentError {
    throw const IntegrityException('malformed record');
  }
}
