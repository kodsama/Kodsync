import 'dart:math';
import 'dart:typed_data';

import 'chain.dart';
import 'chain_state.dart' show kRecoveryMinWait;
import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'errors.dart';
import 'feed_state.dart';
import 'folder_store.dart';
import 'pool_keys.dart';
import 'pool_store.dart' show copiesOf;
import 'wrap.dart';

/// Epoch wraps. They are files beside the feeds, written once.
/// A rotate entry in the chain names each epoch and commits to its key, the
/// naming key and its auth (`epochCommitment`), so a wrap that the chain does
/// not vouch for is refused.

/// The folder path of one wrap. Epoch 1 has no rotate entry, so its wrap sits
/// under `genesis`; later epochs sit under the tag their rotate entry commits to.
String wrapPath(int epoch, Uint8List? authHash, String recipient) {
  if (epoch == 1) return 'wraps/1/genesis/$recipient.wrap';
  if (authHash == null) throw ArgumentError.notNull('authHash');
  return 'wraps/$epoch/${b64u(authHash)}/$recipient.wrap';
}

/// The recipient name a kit's wraps carry. The kit made at pool creation uses
/// [kRecoveryRecipient]; a kit made later names its wraps with a tag of its
/// sign key, so the wraps of both kits can sit side by side.
bool isKitRecipient(String recipient) =>
    recipient == kRecoveryRecipient ||
    recipient.startsWith('$kRecoveryRecipient-');

/// The tagged recipient name of a kit made after pool creation.
Future<String> kitRecipientFor(Uint8List kitSignPub) async =>
    '$kRecoveryRecipient-${b64u((await sha512(kitSignPub)).sublist(0, 16))}';

/// The folder path of a kit's floor file. Only a kit made after pool creation
/// has one: its tagged name is the file's name.
Future<String> kitFloorPath(Uint8List kitSignPub) async =>
    'wraps/${await kitRecipientFor(kitSignPub)}.floor';

/// What a kit's floor file signs: the lowest epoch the kit's wraps start at.
Uint8List _kitFloorPrefix(String app, String poolId) =>
    cat([versioned('kit-floor\n'), lpStr(app), lpStr(poolId)]);

/// The floor file of a kit, signed by the kit's own sign key. The kit's wraps
/// start at [floor]; a route cannot raise or lower it without the kit's seed.
Future<Uint8List> signKitFloor({
  required String app,
  required String poolId,
  required int floor,
  required SignKey sign,
  required Random random,
}) => cmsSign(cat([_kitFloorPrefix(app, poolId), u32(floor)]), sign, random);

/// The floor a kit's floor file names, or null when no copy verifies under the
/// kit's sign key. A copy that a route planted does not count.
Future<int?> readKitFloor(
  FolderReader store, {
  required String app,
  required String poolId,
  required Uint8List kitSignPub,
}) async {
  final prefix = _kitFloorPrefix(app, poolId);
  for (final copy in await copiesOf(store, await kitFloorPath(kitSignPub))) {
    final Uint8List content;
    try {
      content = await cmsVerify(copy, kitSignPub);
    } on IntegrityException {
      continue;
    }
    if (content.length == prefix.length + 4 &&
        constantTimeEquals(content.sublist(0, prefix.length), prefix)) {
      final floor = ByteData.sublistView(content).getUint32(prefix.length);
      return floor < 1 ? null : floor;
    }
  }
  return null;
}

/// The recipient name the current kit's wraps carry: the tagged name when the
/// folder holds the kit's floor file or the tagged epoch-1 wrap, the creation
/// kit's name otherwise.
Future<String> currentKitRecipient(
  FolderReader store,
  Uint8List kitSignPub, {
  required String app,
  required String poolId,
}) async {
  final tagged = await kitRecipientFor(kitSignPub);
  if (await readKitFloor(
        store,
        app: app,
        poolId: poolId,
        kitSignPub: kitSignPub,
      ) !=
      null) {
    return tagged;
  }
  final found = await store.read(wrapPath(1, null, tagged));
  return found == null ? kRecoveryRecipient : tagged;
}

/// One rotation ready to publish. Write every wrap first, then the segment
/// with the rotate entry, so no reader sees a rotation without its wraps.
class EpochRotation {
  EpochRotation({
    required this.epoch,
    required this.auth,
    required this.authHash,
    required this.key,
    required this.wraps,
  });

  final int epoch;

  /// The epoch's auth, which the rotating device keeps for welcomes.
  final Uint8List auth;

  /// The rotate entry's payload: `SHA-512(auth_epoch)`.
  final Uint8List authHash;

  /// The new epoch key, for the rotating device to hold.
  final Uint8List key;

  /// Folder path to wrap bytes, one per active member and, while the kit is
  /// live, one for the kit.
  final Map<String, Uint8List> wraps;
}

/// Makes the next epoch over [keys], wrapped for every active member of
/// [chain] and for the kit. [chain] must already hold any removal the rotation
/// answers, so the removed device gets no wrap. The caller's rotate entry must
/// follow [chain]'s head: `auth` binds to that head.
Future<EpochRotation> rotateEpoch({
  required String app,
  required String poolId,
  required PoolKeys keys,
  required ChainView chain,
  required Uint8List? kitWrapKey,
  required Random random,
  String kitRecipient = kRecoveryRecipient,
}) async {
  if (keys.currentEpoch != chain.epoch) {
    throw IntegrityException(
      'keys are at epoch ${keys.currentEpoch}, the chain at ${chain.epoch}',
    );
  }
  // The number alone does not show the key is the chain's: a rotate that lost
  // its fork leaves a key at the same epoch. Wraps sealed under it open for no
  // member on the bound key, and for whoever got the losing wraps.
  if (chain.epoch >= 2) {
    final binding = chain.rotations[chain.epoch];
    if (binding == null ||
        await commitmentForm(
              binding.authHash,
              epoch: chain.epoch,
              key: keys.key(chain.epoch),
              naming: keys.naming,
              auth: keys.authOf(chain.epoch),
            ) ==
            null) {
      throw IntegrityException(
        'the key held for epoch ${chain.epoch} is not the one the chain binds',
      );
    }
  }
  // A spent kit gets no new epoch keys: the rotation wraps for the kit only
  // while it is live, and the replacement kit covers the epoch later.
  final kitBox = chain.kitBoxPub;
  if (kitBox == null) throw const IntegrityException('the pool has no kit');
  if (!chain.kitSpent && kitWrapKey == null) {
    throw const IntegrityException('the pool has no recovery kit');
  }
  final epoch = chain.epoch + 1;
  final head = chain.head ?? (throw const IntegrityException('no chain'));
  final previous = keys.key(chain.epoch);
  final key = randomBytes(random, kKeyBytes);
  final auth = await epochAuth(
    app: app,
    poolId: poolId,
    epoch: epoch,
    key: key,
    chainHead: head.hash,
    previousKey: previous,
  );
  final authHash = await epochCommitment(
    epoch: epoch,
    key: key,
    naming: keys.naming,
    auth: auth,
  );
  final epochKey = EpochKey(
    epoch: epoch,
    key: key,
    auth: auth,
    naming: keys.naming,
  );
  final wraps = <String, Uint8List>{};
  for (final m in chain.members.values) {
    if (!m.active) continue;
    wraps[wrapPath(epoch, authHash, m.id)] = await wrapEpochKey(
      app: app,
      poolId: poolId,
      recipient: m.id,
      recipientPub: m.boxPub,
      chain: previous,
      epochKey: epochKey,
      random: random,
    );
  }
  if (!chain.kitSpent) {
    wraps[wrapPath(epoch, authHash, kitRecipient)] = await wrapEpochKey(
      app: app,
      poolId: poolId,
      recipient: kitRecipient,
      recipientPub: kitBox,
      chain: kitWrapKey!,
      epochKey: epochKey,
      random: random,
    );
  }
  return EpochRotation(
    epoch: epoch,
    auth: auth,
    authHash: authHash,
    key: key,
    wraps: wraps,
  );
}

/// Opens every wrap addressed to [recipient] that the chain has rotated to and
/// the folder holds, in epoch order, and adds each to [held] and its auth to
/// [auths]. Stops at the first epoch with no wrap for this recipient: the
/// recipient was removed before that rotation, or the wrap is not written yet.
///
/// A device starts after the newest epoch it holds. The kit starts at epoch 1
/// and proves epoch 1 with [kitRoot]. A wrap whose auth does not match the
/// chain's commitment, or that does not open, throws [IntegrityException].
///
/// [naming] is the pool's naming key as the device persisted it. Every opened
/// epoch must carry that key, in this call and in every call before it, so a
/// wrap naming another pool key cannot be opened after a restart either.
Future<Uint8List?> openEpochs({
  required String app,
  required String poolId,
  required ChainView chain,
  required FolderReader store,
  required String recipient,
  required KemKey box,
  required Map<int, Uint8List> held,
  Uint8List? naming,
  Map<int, Uint8List>? auths,
  Uint8List? kitWrapKey,
  Uint8List? kitRoot,
  int? from,
}) async {
  var epoch = from ?? (held.isEmpty ? 1 : held.keys.reduce(max) + 1);
  var seenNaming = naming;
  var bound = false;
  while (epoch <= chain.epoch) {
    final binding = epoch == 1 ? null : chain.rotations[epoch];
    if (epoch > 1 && binding == null) {
      throw IntegrityException('the chain has no rotation to epoch $epoch');
    }
    final blobs = await copiesOf(
      store,
      wrapPath(epoch, binding?.authHash, recipient),
    );
    if (blobs.isEmpty) return seenNaming;
    final wrap = await _firstOpening(blobs, (blob) async {
      var opened = await unwrapEpochKey(
        app: app,
        poolId: poolId,
        recipient: recipient,
        box: box,
        chain: isKitRecipient(recipient)
            ? (kitWrapKey ?? (throw ArgumentError.notNull('kitWrapKey')))
            : held[epoch - 1] ??
                  (throw IntegrityException('no key for epoch ${epoch - 1}')),
        epoch: epoch,
        blob: blob,
      );
      if (epoch == 1 && isKitRecipient(recipient)) {
        final expected = await recoveryEpochAuth(
          kitKey: kitRoot ?? (throw ArgumentError.notNull('kitRoot')),
          app: app,
          poolId: poolId,
          firstKey: opened.key,
        );
        if (!constantTimeEquals(expected, opened.auth)) {
          throw const IntegrityException(
            'the recovery kit does not vouch for this pool key',
          );
        }
        opened = EpochKey(
          epoch: 1,
          key: opened.key,
          auth: Uint8List(kAuthBytes),
          naming: opened.naming,
        );
      }
      // The naming checks sit inside the opener, so a copy that opens but
      // names another pool key is passed over for the next copy.
      if (epoch == 1 &&
          !constantTimeEquals(
            opened.naming,
            await poolNaming(app, poolId, opened.key),
          )) {
        throw const IntegrityException('epoch 1 names another pool key');
      }
      if (seenNaming != null &&
          !constantTimeEquals(seenNaming, opened.naming)) {
        throw const IntegrityException('wraps carry different naming keys');
      }
      // So is the chain check, on a scratch copy of [held]: a copy sealed under
      // a key a removed member kept, or a wrap from a losing rotation, opens
      // but fails it, and must not hide the honest copy behind it.
      await acceptEpoch(
        app: app,
        poolId: poolId,
        held: Map.of(held),
        wrap: opened,
        binding: binding,
        requireBound: bound,
      );
      return opened;
    });
    seenNaming = wrap.naming;
    bound =
        await acceptEpoch(
          app: app,
          poolId: poolId,
          held: held,
          wrap: wrap,
          binding: binding,
          requireBound: bound,
        ) ||
        bound;
    auths?[epoch] = wrap.auth;
    epoch++;
  }
  return seenNaming;
}

/// The result of [open] on the first of [copies] it accepts. A copy that does
/// not open is junk a store planted under the same name, or a torn write, so
/// the next copy is tried; when none opens, the first failure stands.
Future<T> _firstOpening<T>(
  List<Uint8List> copies,
  Future<T> Function(Uint8List copy) open,
) async {
  IntegrityException? first;
  for (final copy in copies) {
    try {
      return await open(copy);
    } on IntegrityException catch (e) {
      first ??= e;
    }
  }
  throw first!;
}

/// Whether a recovery first seen at [firstSeenMs] may complete at [nowMs].
bool recoveryWaitElapsed({
  required int firstSeenMs,
  required int nowMs,
  Duration wait = kRecoveryMinWait,
}) => nowMs - firstSeenMs >= wait.inMilliseconds;

/// A member's countersign of an open recovery, or null when the member must
/// not sign yet: its wait has not elapsed on its own clock. The member signs
/// nothing else for it.
Future<Uint8List?> countersignRecovery({
  required SignKey key,
  required String app,
  required String poolId,
  required String deviceId,
  required Uint8List startHash,
  required int firstSeenMs,
  required int nowMs,
  required Random random,
}) async {
  if (!recoveryWaitElapsed(firstSeenMs: firstSeenMs, nowMs: nowMs)) {
    return null;
  }
  final message = await chainRecoverAttestMessage(
    app: app,
    poolId: poolId,
    deviceId: deviceId,
    startHash: startHash,
  );
  return cmsSign(message, key, random);
}
