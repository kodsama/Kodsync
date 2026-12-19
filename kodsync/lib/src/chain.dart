import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'errors.dart';

/// The membership chain: one signed, hash-linked log per pool. Layout:
/// `docs/protocol.md`, "Membership chain". The server checks every entry it
/// stores; clients verify the chain they hold.
const int kChainVersion = kProtocolVersion;
const int kChainHashBytes = 64;

/// What a recovery kit's wrap key is bound to. The genesis and kit entries
/// carry it, so a sealed `_ks.recovery` record cannot swap in another key
/// without the chain noticing. Only the hash goes on the chain, never the key.
Future<Uint8List> kitWrapCommitment(Uint8List wrapKey) =>
    sha512(cat([versioned('kit-wrap'), wrapKey]));

/// The actor name of a recovery kit. It is not a device id.
const String kKitActor = 'recovery';

/// The device id a pool's recovery kit signs in to a server as, to read the
/// pool and write its recovery files before the recovering device is a
/// member. A device's own id is random and never this one.
const String kKitDevice = 'kodsyncRecoveryKitAAAA';

enum ChainKind {
  genesis(1),
  add(2),
  remove(3),
  rotate(4),
  kit(5),
  owner(6),
  recoverStart(7),
  recoverCancel(8),
  recoverComplete(9),
  rekey(10),
  upgrade(11),
  delete(12);

  const ChainKind(this.code);

  /// The frozen wire number.
  final int code;

  static ChainKind fromCode(int code) {
    for (final k in values) {
      if (k.code == code) return k;
    }
    throw FormatException('unknown chain entry type $code');
  }
}

/// The label every chain entry's signed content starts with.
final Uint8List _chainLabel = versioned('chain\n');

/// One parsed entry. [raw] is the exact P1 bytes received: hashes and
/// signatures never come from a re-encoding. The signed content names the app
/// and pool, so an entry cannot be moved to another pool's chain.
class ChainEntry {
  ChainEntry._({
    required this.raw,
    required this.app,
    required this.poolId,
    required this.seq,
    required this.prev,
    required this.kind,
    required this.actor,
    required this.payload,
  });

  final Uint8List raw;
  final String app;
  final String poolId;
  final int seq;
  final Uint8List prev;
  final ChainKind kind;
  final String actor;
  final Uint8List payload;

  /// Refuses anything that is not exactly one entry. Does not check the
  /// signature: [verify] does that once the actor's key is known.
  factory ChainEntry.parse(Uint8List raw) {
    final Uint8List content;
    try {
      content = cmsEContent(raw);
    } on IntegrityException {
      throw const FormatException('chain entry is not a signed object');
    }
    final r = ByteReader(content);
    if (!constantTimeEquals(r.take(_chainLabel.length), _chainLabel)) {
      throw const FormatException('chain entry has another label');
    }
    final app = r.readLpStr();
    final poolId = r.readLpStr();
    if (r.readU8() != kChainVersion) {
      throw const FormatException('unknown chain entry version');
    }
    final seq = r.readU64();
    final prev = Uint8List.fromList(r.take(kChainHashBytes));
    final kind = ChainKind.fromCode(r.readU8());
    final actor = r.readLpStr();
    final payload = Uint8List.fromList(r.readLp());
    if (r.remaining != 0) {
      throw const FormatException('trailing bytes in the entry');
    }
    if ((seq == 0) != (kind == ChainKind.genesis)) {
      throw const FormatException('only the genesis entry has sequence 0');
    }
    if (seq == 0 && !_zeros(prev)) {
      throw const FormatException('genesis has a predecessor');
    }
    return ChainEntry._(
      raw: Uint8List.fromList(raw),
      app: app,
      poolId: poolId,
      seq: seq,
      prev: prev,
      kind: kind,
      actor: actor,
      payload: payload,
    );
  }

  /// SHA-512 of the whole entry. The next entry's `prev` names it.
  Future<Uint8List> hash() => sha512(raw);

  /// Checks the P1 signature with the actor's raw ML-DSA-87 key, and that the
  /// entry belongs to [app] and [poolId].
  Future<bool> verify({
    required String app,
    required String poolId,
    required Uint8List actorSignPub,
  }) async {
    if (this.app != app || this.poolId != poolId) return false;
    if (actorSignPub.length != kSignPubBytes) return false;
    try {
      await cmsVerify(raw, actorSignPub);
      return true;
    } on IntegrityException {
      return false;
    }
  }
}

bool _zeros(Uint8List b) => b.every((x) => x == 0);

/// The newest entry the server holds: its sequence number and hash. Before
/// genesis there is no head, and a new entry names [zeroHash] as its prev.
class ChainHead {
  const ChainHead(this.seq, this.hash);

  final int seq;
  final Uint8List hash;

  /// Sequence and prev of the entry that follows this head.
  int get nextSeq => seq + 1;
  Uint8List get nextPrev => hash;

  static final Uint8List zeroHash = Uint8List(kChainHashBytes);
}

/// What a device's epoch acknowledgement signs. It names the app, pool, device
/// and epoch, so an ack cannot be replayed for another pool, device or epoch.
Uint8List epochAckMessage(
  String app,
  String poolId,
  String deviceId,
  int epoch,
) => cat([
  versioned('epoch-ack\n'),
  lpStr(app),
  lpStr(poolId),
  lpStr(deviceId),
  u32(epoch),
]);

/// What a rekey entry's new keys sign. It names the entry's position, so the
/// new-key signature cannot be moved to another entry. [fromSeq] is the first
/// feed segment the new key signs; it is signed too, so the old key's end
/// point cannot be moved either.
Future<Uint8List> chainRekeyMessage({
  required String app,
  required String poolId,
  required int seq,
  required Uint8List prev,
  required String actor,
  required Uint8List signPub,
  required Uint8List boxPub,
  required int fromSeq,
}) async => cat([
  versioned('chain-rekey\n'),
  lpStr(app),
  lpStr(poolId),
  u64(seq),
  prev,
  lpStr(actor),
  lp(cat([signPub, boxPub])),
  u64(fromSeq),
]);

/// Builds and signs one entry as P1. [signer] is the actor's key.
Future<Uint8List> buildChainEntry({
  required String app,
  required String poolId,
  required int seq,
  required Uint8List prev,
  required ChainKind kind,
  required String actor,
  required Uint8List payload,
  required SignKey signer,
  required Random random,
}) => cmsSign(
  cat([
    _chainLabel,
    lpStr(app),
    lpStr(poolId),
    u8(kChainVersion),
    u64(seq),
    prev,
    u8(kind.code),
    lpStr(actor),
    lp(payload),
  ]),
  signer,
  random,
);

/// Payload layouts, one builder per kind. Each returns the bytes that go into
/// [buildChainEntry].
abstract final class ChainPayload {
  static Uint8List genesis({
    required String deviceId,
    required Uint8List signPub,
    required Uint8List boxPub,
    required Uint8List kitSignPub,
    required Uint8List kitId,
    required Uint8List kitPackage,
    required Uint8List kitBoxPub,
    required Uint8List kitWrapCommit,
  }) => cat([
    lpStr(deviceId),
    lp(signPub),
    lp(boxPub),
    lp(kitSignPub),
    lp(kitId),
    lp(kitPackage),
    lp(kitBoxPub),
    lp(kitWrapCommit),
  ]);

  static Uint8List add({
    required String deviceId,
    required Uint8List signPub,
    required Uint8List boxPub,
  }) => cat([lpStr(deviceId), lp(signPub), lp(boxPub)]);

  static Uint8List rotate({required int epoch, required Uint8List authHash}) {
    if (authHash.length != kChainHashBytes) {
      throw ArgumentError.value(authHash, 'authHash', 'not a SHA-512 digest');
    }
    return cat([u32(epoch), authHash]);
  }

  static Uint8List remove({required String deviceId}) => lpStr(deviceId);

  /// A recover-complete names the recovered device. It carries a member's
  /// countersign in a folder or peer pool, where no server reads the chain (see
  /// [chainRecoverAttestMessage]); the hosted form is the device alone, and a
  /// hosted recovery completes on the wait.
  static Uint8List recoverComplete({
    required String deviceId,
    String attester = '',
    Uint8List? attestSig,
  }) => attester.isEmpty
      ? lpStr(deviceId)
      : cat([lpStr(deviceId), lpStr(attester), lp(attestSig ?? Uint8List(0))]);

  /// The protocol the pool moves to. Only the owner signs it.
  static Uint8List upgrade({required int protocol}) => u32(protocol);

  /// Deletes the pool. The payload is empty: the entry itself is the order.
  static Uint8List delete() => Uint8List(0);

  /// The device that becomes owner.
  static Uint8List owner({required String deviceId}) => lpStr(deviceId);

  /// A recover-cancel names the device whose open recovery is vetoed.
  static Uint8List recoverCancel({required String deviceId}) => lpStr(deviceId);

  /// A kit change names the new kit's signing key and its id, as genesis does.
  static Uint8List kit({
    required Uint8List signPub,
    required Uint8List kitId,
    required Uint8List kitPackage,
    required Uint8List boxPub,
    required Uint8List wrapCommit,
  }) =>
      cat([lp(signPub), lp(kitId), lp(kitPackage), lp(boxPub), lp(wrapCommit)]);

  static Uint8List recoverStart({
    required String deviceId,
    required Uint8List signPub,
    required Uint8List boxPub,
  }) => cat([lpStr(deviceId), lp(signPub), lp(boxPub)]);

  /// A rekey payload carries the new keys, the first feed segment the new key
  /// signs, and the new key's signature over [chainRekeyMessage] for this
  /// position. Hosted pools have no feed and write 0.
  static Future<Uint8List> rekey({
    required String app,
    required String poolId,
    required int seq,
    required Uint8List prev,
    required String actor,
    required SignKey newSigner,
    required Uint8List signPub,
    required Uint8List boxPub,
    required int fromSeq,
    required Random random,
  }) async {
    final message = await chainRekeyMessage(
      app: app,
      poolId: poolId,
      seq: seq,
      prev: prev,
      actor: actor,
      signPub: signPub,
      boxPub: boxPub,
      fromSeq: fromSeq,
    );
    final newSig = await cmsSign(message, newSigner, random);
    return cat([lp(signPub), lp(boxPub), u64(fromSeq), lp(newSig)]);
  }
}

/// What a member signs to countersign an open recovery. It names the
/// recover-start entry by its hash, so a countersign cannot be moved to another
/// recovery of the same device.
Future<Uint8List> chainRecoverAttestMessage({
  required String app,
  required String poolId,
  required String deviceId,
  required Uint8List startHash,
}) async => cat([
  versioned('recover-attest\n'),
  lpStr(app),
  lpStr(poolId),
  lpStr(deviceId),
  startHash,
]);

/// A payload read back into fields. Only the fields a kind has are set; the
/// rest stay null. Reads exactly the layout [ChainPayload] writes.
class ChainBody {
  const ChainBody({
    this.deviceId,
    this.signPub,
    this.boxPub,
    this.kitSignPub,
    this.kitId,
    this.kitPackage,
    this.kitBoxPub,
    this.kitWrapCommit,
    this.epoch,
    this.authHash,
    this.fromSeq,
    this.newSignature,
    this.attester,
    this.attestSig,
    this.protocol,
  });

  final String? deviceId;
  final Uint8List? signPub;
  final Uint8List? boxPub;
  final Uint8List? kitSignPub;

  /// The kit's id, the key its package is stored under.
  final Uint8List? kitId;

  /// The kit's P3 package, sealed under the words' kit key.
  final Uint8List? kitPackage;
  final Uint8List? kitBoxPub;
  final Uint8List? kitWrapCommit;
  final int? epoch;
  final Uint8List? authHash;
  final int? fromSeq;
  final Uint8List? newSignature;

  /// The countersigning member of a recover-complete, empty when none.
  final String? attester;
  final Uint8List? attestSig;

  /// The protocol an upgrade moves the pool to.
  final int? protocol;

  static ChainBody parse(ChainKind kind, Uint8List bytes) {
    final r = ByteReader(bytes);
    final body = switch (kind) {
      ChainKind.genesis => ChainBody(
        deviceId: r.readLpStr(),
        signPub: r.readLp(),
        boxPub: r.readLp(),
        kitSignPub: r.readLp(),
        kitId: r.readLp(),
        kitPackage: r.readLp(),
        kitBoxPub: r.readLp(),
        kitWrapCommit: r.readLp(),
      ),
      ChainKind.add || ChainKind.recoverStart => ChainBody(
        deviceId: r.readLpStr(),
        signPub: r.readLp(),
        boxPub: r.readLp(),
      ),
      ChainKind.remove ||
      ChainKind.owner ||
      ChainKind.recoverCancel => ChainBody(deviceId: r.readLpStr()),
      ChainKind.recoverComplete => ChainBody(
        deviceId: r.readLpStr(),
        attester: r.remaining == 0 ? '' : r.readLpStr(),
        attestSig: r.remaining == 0 ? Uint8List(0) : r.readLp(),
      ),
      ChainKind.rotate => ChainBody(
        epoch: r.readU32(),
        authHash: r.take(kChainHashBytes),
      ),
      ChainKind.kit => ChainBody(
        signPub: r.readLp(),
        kitId: r.readLp(),
        kitPackage: r.readLp(),
        boxPub: r.readLp(),
        kitWrapCommit: r.readLp(),
      ),
      ChainKind.upgrade => ChainBody(protocol: r.readU32()),
      ChainKind.delete => const ChainBody(),
      ChainKind.rekey => ChainBody(
        signPub: r.readLp(),
        boxPub: r.readLp(),
        fromSeq: r.readU64(),
        newSignature: r.readLp(),
      ),
    };
    if (r.remaining != 0) {
      throw const FormatException('trailing bytes in the payload');
    }
    // A countersign names its member and carries its signature, or neither.
    if (kind == ChainKind.recoverComplete &&
        body.attester!.isEmpty != body.attestSig!.isEmpty) {
      throw const FormatException('recover-complete attester and signature');
    }
    return body;
  }
}

Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));
