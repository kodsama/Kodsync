import 'dart:math';
import 'dart:typed_data';

import 'chain_state.dart';
import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'errors.dart';

/// `u32(epoch) || key || naming || auth`, sealed to the recipient. The naming
/// key rides in every wrap so a device that has dropped older keys can still
/// derive record ids.
const int _wrapPlainBytes = 4 + kKeyBytes + kNamingBytes + kAuthBytes;

/// A wrap is P3 around P2: its size is bounded above only, since the DER
/// lengths vary with the plaintext.
bool _isWrapLength(Uint8List blob) =>
    blob.length <= kSymOverhead + kSealToOverhead + _wrapPlainBytes;

const String kRecoveryRecipient = 'recovery';

const int kNamingBytes = 64;

class EpochKey {
  const EpochKey({
    required this.epoch,
    required this.key,
    required this.auth,
    required this.naming,
  });

  final int epoch;
  final Uint8List key;
  final Uint8List auth;
  final Uint8List naming;
}

/// `auth_1` is 64 zero bytes; `auth_e` chains to the previous epoch key and to
/// the chain head of the rotate entry that introduced `e`. The head is what
/// stops a removed device from minting a next epoch: it has to name an entry
/// the chain holds, and only an active member can write one.
Future<Uint8List> epochAuth({
  required String app,
  required String poolId,
  required int epoch,
  required Uint8List key,
  required Uint8List chainHead,
  Uint8List? previousKey,
}) async {
  if (epoch == 1) return Uint8List(kAuthBytes);
  if (previousKey == null) {
    throw ArgumentError.notNull('previousKey');
  }
  final authKey = await derive(previousKey, 'epoch-auth', [app, poolId]);
  return hmacSha512(authKey, cat([u32(epoch), key, chainHead]));
}

/// What a rotate entry commits to. The key is in the commitment because a
/// joiner that lacks the previous key cannot recompute the auth, so without it
/// nothing in the chain would bind the key the joiner receives. The naming key
/// is in it for the same reason: a joiner whose epoch 1 was dropped cannot
/// derive it, and a member could otherwise hand each device another one.
Future<Uint8List> epochCommitment({
  required int epoch,
  required Uint8List key,
  required Uint8List naming,
  required Uint8List auth,
}) => sha512(cat([u32(epoch), key, naming, auth]));

/// Which form of commitment [authHash] is for these values: true for
/// [epochCommitment], false for the form rotations of 1.5.0 or older wrote,
/// which leaves the naming key out, and null for neither.
Future<bool?> commitmentForm(
  Uint8List authHash, {
  required int epoch,
  required Uint8List key,
  required Uint8List naming,
  required Uint8List auth,
}) async {
  final bound = await epochCommitment(
    epoch: epoch,
    key: key,
    naming: naming,
    auth: auth,
  );
  if (constantTimeEquals(bound, authHash)) return true;
  final legacy = await sha512(cat([u32(epoch), key, auth]));
  return constantTimeEquals(legacy, authHash) ? false : null;
}

/// The kit's proof of the first epoch key, carried as `auth` of the kit's
/// epoch-1 wrap. Only the words can make it. Without it a server, which knows
/// the kit's public box key, could seal a pool of its own to the kit and read
/// whatever the recovered device writes next.
Future<Uint8List> recoveryEpochAuth({
  required Uint8List kitKey,
  required String app,
  required String poolId,
  required Uint8List firstKey,
}) async {
  final authKey = await derive(kitKey, 'recovery-auth', [app, poolId]);
  return hmacSha512(authKey, cat([u32(1), firstKey]));
}

const String _wrapLabel = 'wrap';

Uint8List _wrapContext(
  String app,
  String poolId,
  String recipient,
  int epoch,
) => cat([lpStr(app), lpStr(poolId), lpStr(recipient), u32(epoch)]);

/// Seals [epochKey] to the ML-KEM-1024 key [recipientPub] (P2), then seals that
/// under [chain], the secret the recipient already holds (P3). The outer layer
/// binds the slot: app, pool, recipient and epoch. An outsider who breaks the
/// KEM still needs [chain] to reach the epoch key.
Future<Uint8List> wrapEpochKey({
  required String app,
  required String poolId,
  required String recipient,
  required Uint8List recipientPub,
  required Uint8List chain,
  required EpochKey epochKey,
  required Random random,
}) async {
  final inner = await cmsSealTo(
    cat([u32(epochKey.epoch), epochKey.key, epochKey.naming, epochKey.auth]),
    recipientPub,
    random,
  );
  return sealSym(
    key: chain,
    label: _wrapLabel,
    context: _wrapContext(app, poolId, recipient, epochKey.epoch),
    plain: inner,
    random: random,
  );
}

/// Opens a wrap addressed to [recipient] with its [box] key, under [chain]. Does
/// not check the auth chain; see [acceptEpoch].
Future<EpochKey> unwrapEpochKey({
  required String app,
  required String poolId,
  required String recipient,
  required KemKey box,
  required Uint8List chain,
  required int epoch,
  required Uint8List blob,
}) async {
  if (!_isWrapLength(blob)) {
    throw const IntegrityException('wrap has the wrong size');
  }
  final inner = await openSym(
    key: chain,
    label: _wrapLabel,
    context: _wrapContext(app, poolId, recipient, epoch),
    sealed: blob,
  );
  final plain = await cmsOpenWith(inner, box);
  // Checked before the reads: once the AEAD has passed, a short plaintext would
  // otherwise surface as a FormatException, not an integrity fault.
  if (plain.length != _wrapPlainBytes) {
    throw const IntegrityException('wrap plaintext has the wrong size');
  }
  final r = ByteReader(plain);
  final inner32 = r.readU32();
  if (inner32 != epoch) throw const IntegrityException('wrap epoch mismatch');
  final key = Uint8List.fromList(r.take(kKeyBytes));
  final naming = Uint8List.fromList(r.take(kNamingBytes));
  final auth = Uint8List.fromList(r.take(kAuthBytes));
  return EpochKey(epoch: inner32, key: key, naming: naming, auth: auth);
}

/// Adds [wrap] to [held] only when the chain holds a rotate entry for its epoch
/// that commits to this auth, and the auth verifies against the previous epoch
/// key already held. [binding] is that rotate entry, read from a verified chain
/// (null for epoch 1, which genesis binds). Throws [IntegrityException]
/// otherwise, so a server or a removed device cannot slip in an epoch of its own.
///
/// Returns whether the rotate entry binds the naming key. With [requireBound]
/// a rotate entry in the form of 1.5.0 or older is refused: once a pool's
/// rotations bind the naming key, a member cannot drop back to the form that
/// does not.
Future<bool> acceptEpoch({
  required String app,
  required String poolId,
  required Map<int, Uint8List> held,
  required EpochKey wrap,
  required EpochBinding? binding,
  bool requireBound = false,
}) async {
  // The auth is checked before a held key returns early: callers keep the
  // wrap's auth for the welcomes and kits they seal, so an unchecked one would
  // reach joiners and recoveries.
  if (wrap.epoch == 1) {
    if (!constantTimeEquals(wrap.auth, Uint8List(kAuthBytes))) {
      throw const IntegrityException('epoch 1 auth is not the zero value');
    }
    _keepHeld(held, wrap);
    return false;
  }
  if (binding == null) {
    throw const IntegrityException(
      'the chain has no rotate entry for this epoch',
    );
  }
  final bound = await commitmentForm(
    binding.authHash,
    epoch: wrap.epoch,
    key: wrap.key,
    naming: wrap.naming,
    auth: wrap.auth,
  );
  if (bound == null) {
    throw const IntegrityException(
      'epoch auth is not the one the chain committed to',
    );
  }
  if (!bound && requireBound) {
    throw const IntegrityException(
      'a rotation after one that binds the naming key does not bind it',
    );
  }
  if (held.containsKey(wrap.epoch)) {
    _keepHeld(held, wrap);
    return bound;
  }
  final previous = held[wrap.epoch - 1];
  if (previous == null) {
    // The first epoch a device receives has no predecessor to check against:
    // it was dropped before the device joined or recovered. Its key and auth
    // are then checked by the chain commitment alone, which only an active
    // member could have produced. A gap anywhere else is still refused.
    if (held.isNotEmpty) {
      throw const IntegrityException('epoch chain has a gap');
    }
    held[wrap.epoch] = wrap.key;
    return bound;
  }
  final expected = await epochAuth(
    app: app,
    poolId: poolId,
    epoch: wrap.epoch,
    key: wrap.key,
    chainHead: binding.chainHead,
    previousKey: previous,
  );
  if (!constantTimeEquals(expected, wrap.auth)) {
    throw const IntegrityException('epoch auth does not verify');
  }
  held[wrap.epoch] = wrap.key;
  return bound;
}

/// Stores [wrap]'s key, or checks it against the key [held] already has for
/// that epoch.
void _keepHeld(Map<int, Uint8List> held, EpochKey wrap) {
  final existing = held[wrap.epoch];
  if (existing == null) {
    held[wrap.epoch] = wrap.key;
  } else if (!constantTimeEquals(existing, wrap.key)) {
    throw const IntegrityException('epoch key differs from the one held');
  }
}
