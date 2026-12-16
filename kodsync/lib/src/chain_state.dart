import 'dart:typed_data';

import 'chain.dart';
import 'chain_rules.dart';
import 'codec.dart';
import 'config.dart';
import 'errors.dart';
import 'feed_state.dart';

/// One device as the verified chain names it. An inactive device keeps its
/// last keys: a stale entry it signed still has to be refused by status, not
/// by a missing key.
class ChainDevice {
  const ChainDevice({
    required this.signPub,
    required this.boxPub,
    required this.active,
    this.addedAt,
    this.signed = false,
  });

  final Uint8List signPub;
  final Uint8List boxPub;
  final bool active;

  /// The server's receipt time, Unix seconds, of the add entry that admitted
  /// this device. Null when the entry carried none, or the device is genesis.
  final int? addedAt;

  /// Whether this device has signed a chain entry. Only its own signature
  /// proves it holds its keys, so the server's listing never sets this.
  final bool signed;
}

/// The rotate entry that introduced an epoch. [chainHead] is the hash of the
/// entry before it: the value the epoch's auth value binds to.
class EpochBinding {
  const EpochBinding({
    required this.actor,
    required this.authHash,
    required this.chainHead,
  });

  final String actor;
  final Uint8List authHash;
  final Uint8List chainHead;
}

/// The shortest wait a recovery may complete after, measured between the
/// server's receipt times for its recover-start and recover-complete entries.
/// Clients enforce it themselves, so a server with a shorter wait cannot
/// complete a recovery early in a pool whose clients keep this default.
const Duration kRecoveryMinWait = Duration(hours: 72);

/// A kit older than this is flagged in `PoolStatus.recoveryKitOld`. The kit is
/// a root credential that may have been copied or lost track of, so apps should
/// ask the person to make a fresh one.
const Duration kRecoveryKitMaxAge = Duration(days: 365);

/// A stored chain entry with the server's receipt time for it, in Unix seconds.
/// The time is null for entries that carry none; recovery entries must carry
/// one wherever the minimum wait applies.
typedef ChainRecord = ({Uint8List raw, int? receivedAt});

/// A recovery the chain has open: the device the kit started, the hash of its
/// recover-start entry, and when the server received that entry.
class PendingRecovery {
  const PendingRecovery({
    required this.deviceId,
    required this.signPub,
    required this.boxPub,
    required this.startHash,
    this.receivedAt,
  });

  final String deviceId;
  final Uint8List signPub;
  final Uint8List boxPub;
  final Uint8List startHash;
  final int? receivedAt;
}

/// The membership chain as this client has verified it: every entry from
/// genesis, each checked against the state the entries before it made. The
/// server's device list is only checked against this; membership, owner, kit
/// keys and epoch bindings are read from here.
///
/// Immutable: [extend] returns the next state and leaves this one alone, so a
/// refused entry changes nothing.
class ChainState implements ChainFacts {
  ChainState._({
    required this.app,
    required this.poolId,
    required this.hashes,
    required Map<String, ChainDevice> devices,
    required this.owner,
    required this.protocol,
    required this.kitSignPub,
    required this.kitId,
    required this.kitPackage,
    required this.kitBoxPub,
    required this.kitWrapCommit,
    required this.currentEpoch,
    required this.rotationDue,
    this.rotationDueBy,
    required Map<int, EpochBinding> epochs,
    this.kitReceivedAt,
    this.pending,
    this.kitSpent = false,
    this.deleted = false,
    required this.recoveryMinWait,
  }) : devices = Map.unmodifiable(devices),
       epochs = Map.unmodifiable(epochs);

  /// Before genesis. The first entry must have sequence 0 and a zero prev,
  /// which is what [ChainHead]'s next values give here.
  factory ChainState.empty({
    required String app,
    required String poolId,
    Duration recoveryMinWait = kRecoveryMinWait,
  }) => ChainState._(
    app: app,
    poolId: poolId,
    recoveryMinWait: recoveryMinWait,
    hashes: const [],
    devices: const {},
    owner: '',
    protocol: 0,
    kitSignPub: Uint8List(0),
    kitId: Uint8List(0),
    kitPackage: Uint8List(0),
    kitBoxPub: Uint8List(0),
    kitWrapCommit: Uint8List(0),
    currentEpoch: 0,
    rotationDue: false,
    rotationDueBy: null,
    epochs: const {},
  );

  /// The chain a folder read verified, as the pool's stored chain. A folder pool
  /// keeps the view itself rather than a replay through [extend]: the folder
  /// accepts entries the hosted rules refuse, such as a recovery completed by a
  /// member's countersign, and a replay that stops there would stall the stored
  /// chain for good. [view] must have a head.
  factory ChainState.fromVerifiedView(
    ChainView view, {
    required String app,
    required String poolId,
    Duration recoveryMinWait = kRecoveryMinWait,
  }) {
    final head = view.head;
    if (head == null) throw StateError('a chain view without a head');
    final hashes = [
      for (var seq = 0; seq <= head.seq; seq++) view.entryHashes[seq]!,
    ];
    final open = view.pendingRecovery;
    final start = view.pendingRecoveryStart;
    return ChainState._(
      app: app,
      poolId: poolId,
      recoveryMinWait: recoveryMinWait,
      hashes: hashes,
      devices: {
        for (final m in view.members.values)
          m.id: ChainDevice(
            signPub: m.signPub,
            boxPub: m.boxPub,
            active: m.active,
          ),
      },
      owner: view.owner ?? '',
      protocol: view.protocol,
      kitSignPub: view.kitSignPub ?? Uint8List(0),
      kitId: view.kitId ?? Uint8List(0),
      kitPackage: view.kitPackage ?? Uint8List(0),
      kitBoxPub: view.kitBoxPub ?? Uint8List(0),
      kitWrapCommit: view.kitWrapCommit ?? Uint8List(0),
      currentEpoch: view.epoch,
      rotationDue: view.rotationDue,
      rotationDueBy: view.rotationDueBy,
      epochs: view.rotations,
      pending: open == null || start == null
          ? null
          : PendingRecovery(
              deviceId: open.id,
              signPub: open.signPub,
              boxPub: open.boxPub,
              startHash: start,
            ),
      kitSpent: view.kitSpent,
      deleted: view.deleted,
    );
  }

  /// Verifies a whole chain from genesis. Any entry that fails stops the replay.
  static Future<ChainState> replay({
    required String app,
    required String poolId,
    required Iterable<ChainRecord> entries,
    Duration recoveryMinWait = kRecoveryMinWait,
  }) async {
    var state = ChainState.empty(
      app: app,
      poolId: poolId,
      recoveryMinWait: recoveryMinWait,
    );
    for (final e in entries) {
      state = await state.extend(e.raw, receivedAt: e.receivedAt);
    }
    return state;
  }

  final String app;
  final String poolId;

  /// The hash of every entry this device verified, indexed by sequence. Kept
  /// whole so a record's writer head can be checked at any sequence, not only
  /// the newest.
  final List<Uint8List> hashes;

  /// The newest verified entry, or the empty head before genesis.
  ChainHead get head => hashes.isEmpty
      ? ChainHead(-1, ChainHead.zeroHash)
      : ChainHead(hashes.length - 1, hashes.last);

  /// The hash this device verified for entry [seq], or null past its head.
  Uint8List? hashAt(int seq) =>
      seq >= 0 && seq < hashes.length ? hashes[seq] : null;

  /// Whether [h] is an entry on this device's verified chain. A head this
  /// device does not hold, or that differs at its sequence, is on another chain.
  bool holds(ChainHead h) {
    final ours = hashAt(h.seq);
    return ours != null && constantTimeEquals(ours, h.hash);
  }

  final Map<String, ChainDevice> devices;
  @override
  final String owner;
  @override
  final Uint8List kitSignPub;

  /// The id the kit's package is stored under: the words' `kitId`.
  final Uint8List kitId;

  /// The kit's P3 package, from the latest kit entry or the genesis.
  final Uint8List kitPackage;
  final Uint8List kitBoxPub;

  /// The commitment the kit's wrap key must match; see [kitWrapCommitment].
  final Uint8List kitWrapCommit;
  @override
  final int currentEpoch;

  /// True from a remove or rekey entry that leaves other active devices, until
  /// a rotate entry lands. The server's own flag is only checked against it.
  @override
  final bool rotationDue;

  /// The device, other than the owner, that may rotate while one is due. Set
  /// by the rekey that made the rotation due; a remove leaves it to the owner.
  @override
  final String? rotationDueBy;

  /// Server receipt time, Unix seconds, of the entry that set the current kit
  /// (genesis or a kit entry). Null when the entry carried no receipt time.
  final int? kitReceivedAt;

  /// The protocol the verified chain moved the pool to. Set by genesis and
  /// raised only by owner-signed upgrade entries, so a server's word alone
  /// never moves a pool.
  @override
  final int protocol;

  /// Bindings for epochs 2 and up. Epoch 1 is bound by genesis, which has no
  /// rotate entry.
  final Map<int, EpochBinding> epochs;

  /// The open recovery, if one is. Only one may be open.
  final PendingRecovery? pending;

  /// The shortest wait a recovery may complete after. See [kRecoveryMinWait].
  final Duration recoveryMinWait;

  /// True from a recover-cancel or recover-complete until a kit entry
  /// replaces the kit. While it stands only the owner may replace the kit, and
  /// no recovery starts.
  @override
  final bool kitSpent;

  /// True from a delete entry on. The pool is gone: no entry extends it, and
  /// readers wipe local data as they do after a hosted delete.
  @override
  final bool deleted;

  @override
  String? get pendingDevice => pending?.deviceId;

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
  Iterable<String> get activeDeviceIds =>
      devices.entries.where((e) => e.value.active).map((e) => e.key);

  /// The verified state without its entries: the head this device holds and
  /// what the entries made of it. It is stored locally so a restart resumes
  /// from the head instead of replaying from genesis. Trusted like the keys
  /// beside it: the entries it summarizes are signed, the store is not.
  Map<String, Object?> toJson() => {
    'hashes': [for (final h in hashes) b64u(h)],
    'owner': owner,
    'protocol': protocol,
    'kitSignPub': b64u(kitSignPub),
    'kitId': b64u(kitId),
    'kitPackage': b64u(kitPackage),
    'kitBoxPub': b64u(kitBoxPub),
    'kitWrapCommit': b64u(kitWrapCommit),
    'currentEpoch': currentEpoch,
    'rotationDue': rotationDue,
    'rotationDueBy': rotationDueBy,
    'kitReceivedAt': kitReceivedAt,
    'devices': {
      for (final e in devices.entries)
        e.key: {
          'signPub': b64u(e.value.signPub),
          'boxPub': b64u(e.value.boxPub),
          'active': e.value.active,
          'addedAt': e.value.addedAt,
          'signed': e.value.signed,
        },
    },
    'epochs': {
      for (final e in epochs.entries)
        '${e.key}': {
          'actor': e.value.actor,
          'authHash': b64u(e.value.authHash),
          'chainHead': b64u(e.value.chainHead),
        },
    },
    'pending': pending == null
        ? null
        : {
            'deviceId': pending!.deviceId,
            'signPub': b64u(pending!.signPub),
            'boxPub': b64u(pending!.boxPub),
            'startHash': b64u(pending!.startHash),
            'receivedAt': pending!.receivedAt,
          },
    'kitSpent': kitSpent,
    'deleted': deleted,
  };

  factory ChainState.fromJson({
    required String app,
    required String poolId,
    required Map<String, Object?> json,
    Duration recoveryMinWait = kRecoveryMinWait,
  }) {
    Uint8List bytes(Object? v) => unb64u(v! as String);
    final devices = <String, ChainDevice>{
      for (final e in (json['devices']! as Map<String, Object?>).entries)
        e.key: ChainDevice(
          signPub: bytes((e.value! as Map<String, Object?>)['signPub']),
          boxPub: bytes((e.value! as Map<String, Object?>)['boxPub']),
          active: (e.value! as Map<String, Object?>)['active']! as bool,
          addedAt: (e.value! as Map<String, Object?>)['addedAt'] as int?,
          signed:
              (e.value! as Map<String, Object?>)['signed'] as bool? ?? false,
        ),
    };
    final epochs = <int, EpochBinding>{
      for (final e in (json['epochs']! as Map<String, Object?>).entries)
        int.parse(e.key): EpochBinding(
          actor: (e.value! as Map<String, Object?>)['actor']! as String,
          authHash: bytes((e.value! as Map<String, Object?>)['authHash']),
          chainHead: bytes((e.value! as Map<String, Object?>)['chainHead']),
        ),
    };
    // Stores from before recovery was in the chain have neither key.
    final pj = json['pending'] as Map<String, Object?>?;
    return ChainState._(
      app: app,
      poolId: poolId,
      pending: pj == null
          ? null
          : PendingRecovery(
              deviceId: pj['deviceId']! as String,
              signPub: bytes(pj['signPub']),
              boxPub: bytes(pj['boxPub']),
              startHash: bytes(pj['startHash']),
              receivedAt: pj['receivedAt'] as int?,
            ),
      kitSpent: json['kitSpent'] == true,
      deleted: json['deleted'] == true,
      recoveryMinWait: recoveryMinWait,
      hashes: [for (final h in json['hashes']! as List) bytes(h)],
      devices: devices,
      owner: json['owner']! as String,
      protocol: json['protocol']! as int,
      kitSignPub: bytes(json['kitSignPub']),
      kitId: bytes(json['kitId']),
      kitPackage: bytes(json['kitPackage']),
      kitBoxPub: bytes(json['kitBoxPub']),
      kitWrapCommit: bytes(json['kitWrapCommit']),
      kitReceivedAt: json['kitReceivedAt'] as int?,
      currentEpoch: json['currentEpoch']! as int,
      // Absent in states stored before the chain tracked rotation.
      rotationDue: json['rotationDue'] as bool? ?? false,
      rotationDueBy: json['rotationDueBy'] as String?,
      epochs: epochs,
    );
  }

  /// Checks [raw] against this head and returns the state it leads to. Refuses
  /// anything that does not extend the head, is signed by a key the chain
  /// does not hold for its actor, or is not allowed for its actor at this point.
  ///
  /// [receivedAt] is the server's receipt time for [raw], in Unix seconds. It
  /// is needed for recover-start and recover-complete entries.
  Future<ChainState> extend(Uint8List raw, {int? receivedAt}) async {
    final ChainEntry entry;
    final ChainBody body;
    try {
      entry = ChainEntry.parse(raw);
      body = ChainBody.parse(entry.kind, entry.payload);
    } on FormatException catch (e) {
      throw IntegrityException('chain entry is malformed: ${e.message}');
    }
    if (entry.seq != head.nextSeq ||
        !constantTimeEquals(entry.prev, head.nextPrev)) {
      throw const IntegrityException(
        'chain entry does not extend the verified head',
      );
    }
    final refusal = await refuseChainEntry(
      app: app,
      poolId: poolId,
      entry: entry,
      body: body,
      facts: head.seq < 0 ? null : this,
    );
    if (refusal != null) throw IntegrityException(refusal);

    final kind = entry.kind;
    final devs = Map.of(devices);
    var kitAt = kitReceivedAt;
    var owned = owner;
    var proto = protocol;
    var kitSign = kitSignPub;
    var kitIdent = kitId;
    var kitPkg = kitPackage;
    var kitBox = kitBoxPub;
    var kitWrap = kitWrapCommit;
    var epoch = currentEpoch;
    var due = rotationDue;
    var dueBy = rotationDueBy;
    final bindings = Map.of(epochs);
    var open = pending;
    var spent = kitSpent;
    var gone = deleted;
    switch (kind) {
      case ChainKind.genesis:
        devs[body.deviceId!] = ChainDevice(
          signPub: body.signPub!,
          boxPub: body.boxPub!,
          active: true,
        );
        owned = body.deviceId!;
        proto = kProtocolMin;
        kitSign = body.kitSignPub!;
        kitIdent = body.kitId!;
        kitPkg = body.kitPackage!;
        kitBox = body.kitBoxPub!;
        kitWrap = body.kitWrapCommit!;
        kitAt = receivedAt;
        epoch = 1;
      case ChainKind.add:
        devs[body.deviceId!] = ChainDevice(
          signPub: body.signPub!,
          boxPub: body.boxPub!,
          active: true,
          addedAt: receivedAt,
        );
      case ChainKind.remove:
        final id = body.deviceId!;
        final old = devs[id]!;
        devs[id] = ChainDevice(
          signPub: old.signPub,
          boxPub: old.boxPub,
          active: false,
        );
        (due: due, dueBy: dueBy) = rotationDueAfter(
          due: due,
          dueBy: dueBy,
          kind: kind,
          actor: entry.actor,
          othersActive: devs.values.any((d) => d.active),
        );
      case ChainKind.rotate:
        final next = body.epoch!;
        bindings[next] = EpochBinding(
          actor: entry.actor,
          authHash: body.authHash!,
          chainHead: head.hash,
        );
        epoch = next;
        (due: due, dueBy: dueBy) = rotationDueAfter(
          due: due,
          dueBy: dueBy,
          kind: kind,
          actor: entry.actor,
          othersActive: false,
        );
      case ChainKind.kit:
        kitSign = body.signPub!;
        kitIdent = body.kitId!;
        kitPkg = body.kitPackage!;
        kitBox = body.boxPub!;
        kitWrap = body.kitWrapCommit!;
        kitAt = receivedAt;
        spent = false;
        // A recovery the previous kit started must not complete under this
        // one. Closing it here frees the pool to recover again.
        open = null;
      case ChainKind.owner:
        owned = body.deviceId!;
      case ChainKind.delete:
        gone = true;
      // Refused by chain rules while no protocol above this build's exists, so
      // an upgrade entry never reaches here and the protocol stays as it is.
      case ChainKind.upgrade:
        break;
      case ChainKind.rekey:
        devs[entry.actor] = ChainDevice(
          signPub: body.signPub!,
          boxPub: body.boxPub!,
          active: true,
          addedAt: devs[entry.actor]!.addedAt,
        );
        (due: due, dueBy: dueBy) = rotationDueAfter(
          due: due,
          dueBy: dueBy,
          kind: kind,
          actor: entry.actor,
          othersActive: devs.entries.any(
            (e) => e.key != entry.actor && e.value.active,
          ),
        );
      case ChainKind.recoverStart:
        // The device joins only when the recovery completes; until then it
        // is named here and nowhere in the device list.
        open = PendingRecovery(
          deviceId: body.deviceId!,
          signPub: body.signPub!,
          boxPub: body.boxPub!,
          startHash: await entry.hash(),
          receivedAt: receivedAt,
        );
      case ChainKind.recoverCancel:
        open = null;
        spent = true;
      case ChainKind.recoverComplete:
        final recovering = open!;
        // The wait is measured on the server's clock, as the receipt times
        // the server stamped on the two entries. Without a minimum (tests)
        // there is nothing to check.
        final minWait = recoveryMinWait.inSeconds;
        if (minWait > 0 &&
            (recovering.receivedAt == null ||
                receivedAt == null ||
                receivedAt - recovering.receivedAt! < minWait)) {
          throw const IntegrityException(
            'a recovery completes before its wait has passed',
          );
        }
        // A countersign would be a second way to finish early, which hosted
        // pools do not offer.
        if (body.attester!.isNotEmpty || body.attestSig!.isNotEmpty) {
          throw const IntegrityException(
            'a hosted recovery completes on the wait, not on a countersign',
          );
        }
        devs[recovering.deviceId] = ChainDevice(
          signPub: recovering.signPub,
          boxPub: recovering.boxPub,
          active: true,
        );
        // The kit is the proof, and the lost device may have been the owner.
        owned = recovering.deviceId;
        open = null;
        // The words that recovered once must not recover again.
        spent = true;
    }

    final signer = devs[entry.actor];
    if (signer != null && !signer.signed) {
      devs[entry.actor] = ChainDevice(
        signPub: signer.signPub,
        boxPub: signer.boxPub,
        active: signer.active,
        addedAt: signer.addedAt,
        signed: true,
      );
    }
    return ChainState._(
      app: app,
      poolId: poolId,
      hashes: [...hashes, await entry.hash()],
      devices: devs,
      owner: owned,
      protocol: proto,
      kitSignPub: kitSign,
      kitId: kitIdent,
      kitPackage: kitPkg,
      kitBoxPub: kitBox,
      kitWrapCommit: kitWrap,
      currentEpoch: epoch,
      rotationDue: due,
      rotationDueBy: dueBy,
      epochs: bindings,
      kitReceivedAt: kitAt,
      pending: open,
      kitSpent: spent,
      deleted: gone,
      recoveryMinWait: recoveryMinWait,
    );
  }
}
