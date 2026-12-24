import 'dart:typed_data';

import 'chain.dart';
import 'cms.dart' show wireVerifies;
import 'codec.dart' show b64u, constantTimeEquals;
import 'config.dart';
import 'crypto.dart' show kKemPubBytes, kSignPubBytes, sha512;
import 'members.dart' show isValidDeviceId;

/// What a chain reader knows about the chain an entry would extend: the feed
/// reader's working state, or the pool's stored chain when a single entry is
/// checked against it.
abstract interface class ChainFacts {
  /// The owner. Readers with no owner yet pass no facts at all.
  String get owner;

  /// The kit's signing key. The kit signs the recovery entries.
  Uint8List? get kitSignPub;

  /// The epoch the chain is at. A rotate entry names the next one.
  int get currentEpoch;

  /// True from a remove or rekey that leaves another member active, until a
  /// rotate entry lands. Only a due pool takes a rotation.
  bool get rotationDue;

  /// The device, other than the owner, that may rotate while a rotation is due:
  /// the device whose rekey made it due. Null when the owner alone may rotate.
  String? get rotationDueBy;

  /// The protocol the chain moved the pool to. Only an owner upgrade raises it.
  int get protocol;

  /// True from a delete entry on. Nothing after it extends the chain.
  bool get deleted;

  /// True from a recover-cancel or recover-complete until a kit entry
  /// replaces the kit. A spent kit recovers nothing more.
  bool get kitSpent;

  /// The device whose recovery is open, if one is.
  String? get pendingDevice;

  /// Every device that is an active member.
  Iterable<String> get activeDeviceIds;

  bool isActive(String deviceId);

  /// Whether [deviceId] has ever been a member, active or removed. A device id
  /// joins once, so a removed one is not admitted again.
  bool isKnown(String deviceId);

  /// Whether a known device id equals [deviceId] ignoring case. Folders on
  /// macOS and iCloud Drive fold case, so two such ids would share a directory.
  bool hasCaseVariant(String deviceId);

  /// The signing key of the active member [deviceId], or null.
  Uint8List? memberSignPub(String deviceId);

  /// Whether a device the chain ever admitted holds [signPub] or [boxPub], now
  /// or before one of its rekeys.
  bool holdsKey(Uint8List signPub, Uint8List boxPub);
}

/// One device as a chain reader holds it, for the membership queries of
/// [ChainMembership].
abstract interface class ChainMemberRecord {
  bool get active;
  Uint8List get signPub;
  Uint8List get boxPub;

  /// The signing keys the device used before its current one, from its rekeys.
  Iterable<Uint8List> get pastSignPubs;

  /// The sealing keys the device used before its current one, from its rekeys.
  Iterable<Uint8List> get pastBoxPubs;
}

/// The membership queries of [ChainFacts], written once over the devices a
/// reader holds. The map keeps every device ever admitted, removed ones too.
mixin ChainMembership implements ChainFacts {
  Map<String, ChainMemberRecord> get devices;

  @override
  Iterable<String> get activeDeviceIds => [
    for (final e in devices.entries)
      if (e.value.active) e.key,
  ];

  @override
  bool isActive(String deviceId) => devices[deviceId]?.active ?? false;

  @override
  bool isKnown(String deviceId) => devices.containsKey(deviceId);

  @override
  bool hasCaseVariant(String deviceId) {
    final folded = deviceId.toLowerCase();
    return devices.keys.any((id) => id.toLowerCase() == folded);
  }

  @override
  Uint8List? memberSignPub(String deviceId) =>
      isActive(deviceId) ? devices[deviceId]!.signPub : null;

  @override
  bool holdsKey(Uint8List signPub, Uint8List boxPub) => devices.values.any(
    (d) =>
        [
          d.signPub,
          ...d.pastSignPubs,
        ].any((k) => constantTimeEquals(k, signPub)) ||
        [d.boxPub, ...d.pastBoxPubs].any((k) => constantTimeEquals(k, boxPub)),
  );
}

/// The signature verdicts of one read's chain entries. A verdict depends on the
/// entry and on the key that signed it, so each such pair is checked once,
/// however many candidates or passes the read takes. [verifications] counts the
/// checks made, which bounds the work a hostile folder can force on one read.
class ChainVerdicts {
  final Map<String, bool> _known = {};
  int _verifications = 0;

  /// Signature checks made so far in this read.
  int get verifications => _verifications;

  Future<bool> verifies({
    required String app,
    required String poolId,
    required ChainEntry entry,
    required Uint8List signPub,
  }) async {
    final key = '${b64u(await entry.hash())}.${b64u(await sha512(signPub))}';
    final known = _known[key];
    if (known != null) return known;
    _verifications++;
    final verdict = await entry.verify(
      app: app,
      poolId: poolId,
      actorSignPub: signPub,
    );
    _known[key] = verdict;
    return verdict;
  }
}

/// Why [entry] may not extend the chain [facts] describes, or null when it may.
/// [facts] is null before genesis. The caller has parsed [body] from [entry]
/// and checked the entry's seq and prev. It applies the entry to its own state
/// only when this returns null. An upgrade is refused: this build speaks no
/// protocol above kProtocolMax, so it never honours one it cannot read.
Future<String?> refuseChainEntry({
  required String app,
  required String poolId,
  required ChainEntry entry,
  required ChainBody body,
  required ChainFacts? facts,
  ChainVerdicts? verdicts,
}) async {
  final checks = verdicts ?? ChainVerdicts();
  final badKey = _badKeySize(body);
  if (badKey != null) return badKey;
  if (entry.kind == ChainKind.genesis) {
    if (facts != null) return 'genesis after the chain began';
    if (entry.actor != body.deviceId) return 'genesis is signed by its creator';
    return await _signedBy(app, poolId, entry, body.signPub!, checks)
        ? null
        : 'chain entry signature does not verify';
  }
  if (facts == null) return 'the chain has no genesis yet';
  if (facts.deleted) return 'the pool is deleted';
  final actorRefusal = _refuseActor(entry, facts);
  if (actorRefusal != null) return actorRefusal;
  final signer = chainEntrySigner(entry, facts);
  if (signer == null) return 'the actor is not an active member';
  if (!await _signedBy(app, poolId, entry, signer, checks)) {
    return 'chain entry signature does not verify';
  }
  return _refuseRule(
    app: app,
    poolId: poolId,
    entry: entry,
    body: body,
    facts: facts,
  );
}

/// The key that must sign [entry] to extend the chain [facts] describes: the
/// kit's for a kit entry, else the actor's when it is an active member. Null
/// when no such key exists, so the entry cannot be verified at all.
Uint8List? chainEntrySigner(ChainEntry entry, ChainFacts facts) =>
    entry.actor == kKitActor
    ? facts.kitSignPub
    : facts.memberSignPub(entry.actor);

/// Only the kit starts and completes recoveries; members sign every other kind.
String? _refuseActor(ChainEntry entry, ChainFacts facts) {
  final kitActs = entry.actor == kKitActor;
  final isKitKind =
      entry.kind == ChainKind.recoverStart ||
      entry.kind == ChainKind.recoverComplete;
  if (isKitKind && !kitActs) {
    return 'only the recovery kit starts or completes recovery';
  }
  if (kitActs && !isKitKind) return 'the actor is not an active member';
  return null;
}

/// The rule for [entry]'s kind, once its actor and signature are settled.
Future<String?> _refuseRule({
  required String app,
  required String poolId,
  required ChainEntry entry,
  required ChainBody body,
  required ChainFacts facts,
}) async {
  switch (entry.kind) {
    case ChainKind.genesis:
      return null;
    case ChainKind.add:
      final id = body.deviceId!;
      final idRefusal = _refuseNewDevice(id);
      if (idRefusal != null) return idRefusal;
      if (facts.isKnown(id)) return 'the device is already a member';
      if (facts.pendingDevice == id) return 'a recovery of the device is open';
      // A hello is not signed, so anyone can copy a member's public keys into
      // one. A second device with those keys would be that member twice.
      if (facts.holdsKey(body.signPub!, body.boxPub!)) {
        return 'the keys belong to a device the chain already admitted';
      }
      if (facts.hasCaseVariant(id)) {
        return 'the device id collides with a member id';
      }
      return null;
    case ChainKind.remove:
      return _refuseRemove(entry, body.deviceId!, facts);
    case ChainKind.rotate:
      if (body.epoch! != facts.currentEpoch + 1) {
        return 'the rotation is not for the next epoch';
      }
      if (!facts.rotationDue) return 'no rotation is due';
      if (entry.actor != facts.owner && entry.actor != facts.rotationDueBy) {
        return 'only the owner or the device that made the rotation due rotates';
      }
      return null;
    case ChainKind.kit:
      // Only the owner makes a kit, spent or not: a member who could replace a
      // spent kit could take ownership through a recovery of its own device.
      if (entry.actor != facts.owner) {
        return 'only the owner makes a recovery kit';
      }
      return null;
    case ChainKind.owner:
      final id = body.deviceId!;
      if (entry.actor != facts.owner) {
        return 'only the owner transfers ownership';
      }
      if (id == facts.owner || !facts.isActive(id)) {
        return 'the new owner must be another active member';
      }
      return null;
    case ChainKind.upgrade:
      if (entry.actor != facts.owner) {
        return 'only the owner upgrades the pool';
      }
      final next = body.protocol!;
      if (next <= facts.protocol || next > kProtocolMax) {
        return 'the upgrade is not to a newer protocol this client speaks';
      }
      return null;
    case ChainKind.delete:
      if (entry.actor != facts.owner) {
        return 'only the owner deletes the pool';
      }
      return null;
    case ChainKind.rekey:
      return _refuseRekey(app, poolId, entry, body);
    case ChainKind.recoverStart:
      final id = body.deviceId!;
      final idRefusal = _refuseNewDevice(id);
      if (idRefusal != null) return idRefusal;
      if (facts.pendingDevice != null) return 'a recovery is already open';
      if (facts.kitSpent) {
        return 'the kit is spent: replace it before recovering';
      }
      if (facts.isKnown(id)) return 'the device is already a member';
      if (facts.holdsKey(body.signPub!, body.boxPub!)) {
        return 'the keys belong to a device the chain already admitted';
      }
      if (facts.hasCaseVariant(id)) {
        return 'the device id collides with a member id';
      }
      return null;
    case ChainKind.recoverCancel:
    case ChainKind.recoverComplete:
      if (facts.pendingDevice == null) return 'no recovery is open';
      if (facts.pendingDevice != body.deviceId) {
        return 'no recovery of this device is open';
      }
      return null;
  }
}

/// Why removing [id] by [entry] is refused, or null. The owner removes anyone;
/// any other device removes only itself.
String? _refuseRemove(ChainEntry entry, String id, ChainFacts facts) {
  if (!facts.isActive(id)) return 'the device is not an active member';
  if (entry.actor != facts.owner && entry.actor != id) {
    return 'only the owner removes a device';
  }
  // The owner's own leave would strand the pool: nobody left could delete
  // it, replace the kit or remove a device.
  final others = facts.activeDeviceIds.any((d) => d != id);
  if (id == facts.owner && others) {
    return 'the owner must transfer ownership before leaving';
  }
  return null;
}

/// Why rekey [entry] is refused, or null. The device names itself: the entry's
/// actor is the device whose keys change, and the new key signs the entry's
/// position, so an old key alone cannot move a device to a key it lacks.
Future<String?> _refuseRekey(
  String app,
  String poolId,
  ChainEntry entry,
  ChainBody body,
) async {
  final message = await chainRekeyMessage(
    app: app,
    poolId: poolId,
    seq: entry.seq,
    prev: entry.prev,
    actor: entry.actor,
    signPub: body.signPub!,
    boxPub: body.boxPub!,
    fromSeq: body.fromSeq!,
  );
  if (!await wireVerifies(body.signPub!, message, body.newSignature!)) {
    return 'the new key does not sign the rekey entry';
  }
  return null;
}

/// Why [id] may not be a device the chain admits, or null. The kit's own
/// device id is valid in form, so it is refused by name.
String? _refuseNewDevice(String id) {
  if (id == kKitDevice) return 'the recovery kit is not a device';
  if (!isValidDeviceId(id)) return 'not a device id';
  return null;
}

/// The rotation state after an entry of [kind] by [actor]. A remove or rekey
/// that leaves another active member makes the next rotation due, since the
/// device it removed may still hold the current epoch's keys. A rekey makes
/// its own device the one that may rotate; a remove leaves it to the owner.
/// A rotate clears both. [othersActive] is whether any active member other
/// than the one the entry removes or rekeys is still active.
({bool due, String? dueBy}) rotationDueAfter({
  required bool due,
  required String? dueBy,
  required ChainKind kind,
  required String actor,
  required bool othersActive,
}) => switch (kind) {
  ChainKind.remove when othersActive => (due: true, dueBy: null),
  ChainKind.rekey when othersActive => (due: true, dueBy: actor),
  ChainKind.rotate => (due: false, dueBy: null),
  _ => (due: due, dueBy: dueBy),
};

/// Whether an invite has lapsed: its add entry was received at [addedAtMs],
/// the device has not proven it holds its keys, and [nowMs] is past [window].
/// A proven device never lapses, whenever its proof is read. Readers exclude a
/// lapsed invite from the acks a key drop waits for. The owner writes the
/// remove entry, so a lapsed invite waits for an owner that is online.
bool inviteLapsed({
  required bool proven,
  required int? addedAtMs,
  required int nowMs,
  required Duration window,
}) => !proven && addedAtMs != null && nowMs - addedAtMs > window.inMilliseconds;

Future<bool> _signedBy(
  String app,
  String poolId,
  ChainEntry entry,
  Uint8List signPub,
  ChainVerdicts verdicts,
) =>
    verdicts.verifies(app: app, poolId: poolId, entry: entry, signPub: signPub);

/// A key of the wrong size would pass every check here and throw only in the
/// rotation that seals to it, which then holds every member's writes.
String? _badKeySize(ChainBody body) {
  for (final key in [body.signPub, body.kitSignPub]) {
    if (key != null && key.length != kSignPubBytes) {
      return 'a signing key has the wrong size';
    }
  }
  for (final key in [body.boxPub, body.kitBoxPub]) {
    if (key != null && key.length != kKemPubBytes) {
      return 'a sealing key has the wrong size';
    }
  }
  return null;
}
