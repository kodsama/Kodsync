import 'dart:typed_data';

import 'chain.dart';
import 'chain_rules.dart';
import 'codec.dart';
import 'feed_state.dart';

/// One device as the verified chain names it. An inactive device keeps its
/// last keys: a stale entry it signed still has to be refused by status, not
/// by a missing key.
class ChainDevice implements ChainMemberRecord {
  const ChainDevice({
    required this.signPub,
    required this.boxPub,
    required this.active,
    this.pastSignPubs = const [],
    this.pastBoxPubs = const [],
  });

  @override
  final Uint8List signPub;
  @override
  final Uint8List boxPub;
  @override
  final bool active;
  @override
  final List<Uint8List> pastSignPubs;
  @override
  final List<Uint8List> pastBoxPubs;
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

/// The shortest wait a recovery may complete after its recover-start. A store
/// route's clock is read against it (`folderRecoveryClock`), and members
/// countersign only after it. The chain holds no time, so the wait is enforced
/// on the route's clock: a route that controls its own file times can still
/// shorten it (`docs/security.md`, "Recovery clocks").
const Duration kRecoveryMinWait = Duration(hours: 72);

/// A kit older than this is flagged in `PoolStatus.recoveryKitOld`. The kit is
/// a root credential that may have been copied or lost track of, so apps should
/// ask the person to make a fresh one.
const Duration kRecoveryKitMaxAge = Duration(days: 365);

/// A recovery the chain has open: the device the kit started, the hash of its
/// recover-start entry.
class PendingRecovery {
  const PendingRecovery({
    required this.deviceId,
    required this.signPub,
    required this.boxPub,
    required this.startHash,
  });

  final String deviceId;
  final Uint8List signPub;
  final Uint8List boxPub;
  final Uint8List startHash;
}

/// The membership chain as this client has verified it, stored between reads:
/// [evaluateChain] is the one place chain rules are applied, and this keeps
/// what its view made of the entries. Membership, owner, kit keys and epoch
/// bindings are read from here. Immutable.
class ChainState with ChainMembership implements ChainFacts {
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
  }) : devices = Map.unmodifiable(devices),
       epochs = Map.unmodifiable(epochs);

  /// Before genesis. The first entry must have sequence 0 and a zero prev,
  /// which is what [ChainHead]'s next values give here.
  factory ChainState.empty({required String app, required String poolId}) =>
      ChainState._(
        app: app,
        poolId: poolId,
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

  /// The chain a feed read verified, as the pool's stored chain. [view] must
  /// have a head.
  factory ChainState.fromVerifiedView(
    ChainView view, {
    required String app,
    required String poolId,
    int? kitReceivedAt,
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
      hashes: hashes,
      devices: {
        for (final m in view.members.values)
          m.id: ChainDevice(
            signPub: m.signPub,
            boxPub: m.boxPub,
            active: m.active,
            pastSignPubs: [for (final era in m.formerSignEras) era.signPub],
            pastBoxPubs: m.formerBoxPubs,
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
      kitReceivedAt: kitReceivedAt,
    );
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

  @override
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

  /// True from a recover-cancel or recover-complete until a kit entry
  /// replaces the kit. While it stands only the owner may replace the kit, and
  /// no recovery starts.
  @override
  final bool kitSpent;

  /// True from a delete entry on. The pool is gone: no entry extends it, and
  /// readers wipe local data.
  @override
  final bool deleted;

  @override
  String? get pendingDevice => pending?.deviceId;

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
          'pastSignPubs': [for (final k in e.value.pastSignPubs) b64u(k)],
          'pastBoxPubs': [for (final k in e.value.pastBoxPubs) b64u(k)],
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
          },
    'kitSpent': kitSpent,
    'deleted': deleted,
  };

  factory ChainState.fromJson({
    required String app,
    required String poolId,
    required Map<String, Object?> json,
  }) {
    Uint8List bytes(Object? v) => unb64u(v! as String);
    final devices = <String, ChainDevice>{
      for (final e in (json['devices']! as Map<String, Object?>).entries)
        e.key: ChainDevice(
          signPub: bytes((e.value! as Map<String, Object?>)['signPub']),
          boxPub: bytes((e.value! as Map<String, Object?>)['boxPub']),
          active: (e.value! as Map<String, Object?>)['active']! as bool,
          // A store written before past keys were kept has none for a device
          // that rekeyed; the entries that held them are not stored.
          pastSignPubs: [
            for (final k
                in (e.value! as Map<String, Object?>)['pastSignPubs']
                        as List? ??
                    const [])
              bytes(k),
          ],
          pastBoxPubs: [
            for (final k
                in (e.value! as Map<String, Object?>)['pastBoxPubs'] as List? ??
                    const [])
              bytes(k),
          ],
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
            ),
      kitSpent: json['kitSpent'] == true,
      deleted: json['deleted'] == true,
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
}
