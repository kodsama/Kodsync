import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import 'adapter.dart';
import 'app_callback.dart';
import 'api.dart';
import 'blobs.dart';
import 'chain.dart';
import 'chain_rules.dart';
import 'chain_state.dart';
import 'codec.dart';
import 'cms.dart';
import 'codes.dart';
import 'config.dart';
import 'crypto.dart';
import 'der.dart';
import 'envelope.dart';
import 'errors.dart';
import 'events.dart';
import 'feed.dart';
import 'feed_epochs.dart';
import 'feed_state.dart';
import 'feed_writer.dart';
import 'kit.dart';
import 'folder_clock.dart';
import 'folder_store.dart';
import 'folder_pairing.dart';
import 'members.dart';
import 'models.dart';
import 'offers.dart';
import 'peer_session.dart';
import 'peer_socket_io.dart';
import 'tls/https_client.dart';
import 'tls/identity.dart';
import 'tls/openssl.dart';
import 'tls/relay.dart';
import 'tls/tls_session.dart';
import 'pool_keys.dart';
import 'pool_scope.dart';
import 'pool_store.dart';
import 'server_store.dart';
import 'rendezvous.dart';
import 'wrap.dart';

part 'client_folder.dart';
part 'client_peer.dart';
part 'client_testing.dart';

const int _pushBatchSize = 200;
const int _pullPage = 500;
// Bounds a sync that keeps answering more pages: at 500 records a page this
// reads five million records, far past any real pool.
const int _maxPullPages = 10000;
const int _conflictRounds = 3;
const int _blobRounds = 3;

/// Pages of records the re-seal pass reads in one sync, so a large pool is
/// re-sealed over several syncs.
const int _resealPagesPerSync = 4;

/// Segments a folder device writes between two snapshots of its feed.
const int kFolderCompactEvery = 32;

/// Refused stream attempts in a row before [Kodsync.changes] starts polling.
const int _refusalsBeforePolling = 3;
const Duration _pollEvery = Duration(seconds: 2);
// The lifetime of an offer on the server. Polls for it stop here even when the
// server answers with a later expiry or never answers at all.
const Duration _offerLifetime = Duration(minutes: 10);

/// A recovery kit a pool's members vouch for: its package id and sealed
/// package, its public keys and the wrap key every recovery wrap mixes in.
typedef _Kit = ({
  Uint8List kitId,
  Uint8List signPub,
  Uint8List boxPub,
  Uint8List wrapKey,
});

/// A kit made by newRecoveryKit and not yet confirmed. Its seeds are kept with
/// its entropy, so a restart derives the same keys.
typedef _PendingKit = ({
  Uint8List entropy,
  Uint8List signSeed,
  Uint8List kemSeed,
});

/// The keys of a kit whose package this device opened with its words.
typedef _KitKeyRecord = ({
  Uint8List entropy,
  Uint8List kitId,
  Uint8List package,
  SignKey sign,
  KemKey box,
  Uint8List wrapKey,
});

_Kit _kitFromJson(Map<String, Object?> j) => (
  kitId: unb64u(j['kitId']! as String),
  signPub: unb64u(j['signPub']! as String),
  boxPub: unb64u(j['boxPub']! as String),
  wrapKey: unb64u(j['wrapKey']! as String),
);

Map<String, Object?> _kitToJson(_Kit k) => {
  'kitId': b64u(k.kitId),
  'signPub': b64u(k.signPub),
  'boxPub': b64u(k.boxPub),
  'wrapKey': b64u(k.wrapKey),
};

class _DeviceKeys {
  _DeviceKeys({
    required this.id,
    required this.signSeed,
    required this.kemSeed,
    required this.sign,
    required this.box,
    required this.identity,
  });

  final String id;
  final Uint8List signSeed;
  final Uint8List kemSeed;
  final SignKey sign;
  final KemKey box;
  final DeviceIdentity identity;

  static Future<_DeviceKeys> build(
    String id,
    Uint8List signSeed,
    Uint8List kemSeed,
  ) async {
    final sign = SignKey.fromSeed(signSeed);
    final box = KemKey.fromSeed(kemSeed);
    return _DeviceKeys(
      id: id,
      signSeed: signSeed,
      kemSeed: kemSeed,
      sign: sign,
      box: box,
      identity: DeviceIdentity(
        id: id,
        signPub: sign.publicKey,
        boxPub: box.publicKey,
      ),
    );
  }

  /// Fresh keys from the RBG.
  static Future<_DeviceKeys> draw(String id, Random random) =>
      build(id, drawSignSeed(random), drawKemSeed(random));
}

/// Reads the chain after [start] a page at a time and extends [start] with
/// each entry; every entry must extend the head before it. With [upTo] the
/// read stops at that sequence number. When the read reaches the end, the
/// server's head must be the entry the read ended on: a server that rolls the
/// chain back, or shows another chain, is refused.
Future<ChainState> _readChain(
  SyncApi api,
  String token,
  ChainState start, {
  int? upTo,
}) async {
  var state = start;
  for (;;) {
    if (upTo != null && state.head.seq >= upTo) break;
    final page = await api.chain(
      start.poolId,
      token,
      after: state.head.seq < 0 ? null : state.head.seq,
      limit: 50,
    );
    if (page.entries.isEmpty && page.more) {
      throw const IntegrityException('the server sent an empty chain page');
    }
    for (final e in page.entries) {
      if (upTo != null && state.head.seq >= upTo) break;
      state = await state.extend(e.entry, receivedAt: e.receivedAt);
    }
    if (upTo != null && state.head.seq >= upTo) break;
    // A page's head below what this device has verified is a server that
    // forgot entries it had sent. Its own check below would catch it too, but
    // with a message that does not say so.
    if (page.head.seq < state.head.seq) {
      throw const IntegrityException('the server rolled back the chain');
    }
    if (!page.more) {
      if (state.head.seq != page.head.seq ||
          !constantTimeEquals(state.head.hash, page.head.hash)) {
        throw const IntegrityException(
          'the server chain does not end on the entries it sent',
        );
      }
      break;
    }
  }
  if (upTo != null && state.head.seq < upTo) {
    throw const IntegrityException('the chain does not reach the welcome head');
  }
  return state;
}

class _Pool {
  _Pool(this.keys, this.server, this.protocol, this.keyword, this.chain);

  /// Folder pools have no server round trips; their state is read from the
  /// folder, and [server] is only the app's default, kept for the membership.
  bool folder = false;

  /// Where a feed pool's files live off this device. Empty for a hosted pool.
  List<PoolRoute> routes = const [];

  /// A pool whose members sync with each other directly.
  bool get peer => routes.any((r) => r is PeersPoolRoute);

  /// How this device reaches the pool's first shared folder, or null.
  Map<String, Object?>? get folderDescriptor => [
    for (final r in routes)
      if (r is FolderPoolRoute) r.descriptor,
  ].firstOrNull;

  /// This device's own way to some of [routes], such as its own login to a
  /// shared folder. Kept on this device alone.
  Map<PoolRoute, PoolRoute> standIns = const {};

  /// A pool a 1.1 device made in a shared folder: its archive stays the one
  /// the app gave with that folder, so nothing it verified is read again.
  bool folderArchive = false;

  /// The archive, and a peer pool's device folder, are kept apart by pool
  /// (`pool_scope.dart`). False only for a pool a 1.0 device made or joined,
  /// whose files sit unscoped and stay where they are.
  bool scoped = true;

  /// Refusals from the last folder read this session. Not persisted: a fresh
  /// session reports none until its first read.
  List<FolderRefusal> folderRefusals = const [];

  /// Folder pools only: silent members from the last folder read this session.
  List<String> folderSilentMembers = const [];

  /// Folder pools only: bytes the last folder read took from the folder.
  int folderBytes = 0;

  final PoolKeys keys;
  final Uri server;
  int protocol;
  final String keyword;

  /// Peer pools only: where each other member was last reached or said it
  /// serves, newest first, by device id. Learned from pairing and from every
  /// completed session, and dialed in each round, so members find each other
  /// with no server.
  final Map<String, List<String>> peerEndpoints = {};

  /// The membership chain this device verified, up to the head it holds.
  ChainState chain;

  /// The epoch this device can prove: the chain's, capped at the last epoch
  /// whose key it opened. Server claims about the epoch are compared with this.
  int get verifiedEpoch => min(chain.currentEpoch, keys.currentEpoch);

  /// Joined, keys stored, but the old data not yet erased. Finished before
  /// anything else syncs, so a crash mid-join never mixes two pools' data.
  bool wipePending = false;

  /// The highest epoch, record seq and chain seq this device has seen the
  /// server report. An answer below any of them is a rollback.
  int maxEpoch = 0;
  int maxRecordSeq = 0;

  /// When this device last read the pool to its end, in epoch milliseconds.
  int? lastFullSyncMs;

  /// Forks found so far, by record id. Kept across restarts: a fork is not
  /// cleared by a later answer, only reported.
  final Map<String, ForkEvidence> forks = {};

  /// The re-seal pass: the epoch it re-seals to, how far it has read, and
  /// whether a record it met could not be sealed this pass. [ackedEpoch] is
  /// the newest epoch the server has our acknowledgement for.
  int resealEpoch = 0;
  int resealAfter = 0;
  bool resealDirty = false;
  int ackedEpoch = 0;

  /// Devices whose epoch ack this device verified, so a later read the server
  /// withholds acks from still holds their proof of join.
  final Set<String> ackProven = {};

  /// The folder pool's feed seq at its newest snapshot, so compaction counts
  /// the segments written since.
  int folderSnapshotSeq = 0;

  PoolMembership membershipOf(String deviceId) => PoolMembership(
    poolId: keys.poolId,
    keyword: keyword,
    server: server,
    protocol: protocol,
    currentEpoch: keys.currentEpoch,
    isOwner: chain.owner.isNotEmpty && chain.owner == deviceId,
    mode: peer
        ? PoolMode.peer
        : folder
        ? PoolMode.folder
        : PoolMode.hosted,
    routes: List.unmodifiable(routes),
  );
}

class _Prep {
  _Prep(this.change, this.id, this.baseRev);

  final OutgoingChange change;
  final String id;
  int baseRev;
}

/// The random identity and key of a blob being uploaded, and its chunk count.
class _BlobPlan {
  _BlobPlan(Random random, this.count)
    : id = b64u(randomBytes(random, 16)),
      key = randomBytes(random, kKeyBytes);

  final String id;
  final Uint8List key;
  final int count;

  BlobRef ref({required int length, required Uint8List sha512}) =>
      BlobRef(id: id, key: key, length: length, chunks: count, sha512: sha512);
}

/// The client half of Kodsync for one app on one device. Make one per app
/// and call [open] before any other member. Call [close] when the app shuts
/// down its HTTP use of this instance.
class Kodsync {
  /// [config] names the app and the server. [secrets] keeps the device and pool
  /// keys, and [state] keeps the verified sync state; both must survive
  /// restarts. [httpClient] is closed by [close] only when this instance made
  /// it.
  ///
  /// The pool's mode decides which storage it needs, so a device that may
  /// create or join any kind of pool gets all three up front; a device never
  /// picks a mode when it joins. [deviceFolder] is a folder only this device
  /// uses, where a peer pool keeps its copy: without it this device cannot be
  /// in a peer pool. [openFolder] opens a shared folder from its descriptor:
  /// without it this device cannot be in a folder pool. [joinFolders] are
  /// descriptors of shared folders this device reaches before it is in any
  /// pool, such as the app's iCloud container: a new device writes its offer
  /// into each, so a member of a pool kept there finds it with no network
  /// path between the two. [open] throws [FolderRequiredException] when the
  /// stored pool needs storage this instance was not given.
  ///
  /// [clock] is the time source and [sleep] the pause between retries.
  /// [random] and [peerHosts] are for tests only: production draws from the
  /// OS and finds this device's addresses itself.
  Kodsync({
    required this.config,
    required this._secrets,
    required this._state,
    http.Client? httpClient,
    // Production always draws from the secure source; a test may inject a
    // seeded one to make its keys repeatable.
    @visibleForTesting Random? random,
    Future<void> Function(Duration)? sleep,
    this._deviceFolder,
    this._openFolder,
    this._joinFolders = const [],
    DateTime Function()? clock,
    // A test listens on loopback only, where production finds the device's
    // network addresses and listens on all of them.
    @visibleForTesting this._peerHosts,
  }) : _clock = clock ?? DateTime.now,
       _random = random ?? const OpenSslRandom(),
       _sleep = sleep ?? Future<void>.delayed,
       _http =
           httpClient ?? ProfileHttpClient(anchorsPem: config.trustAnchorsPem),
       _ownsHttp = httpClient == null {
    if (config.openSslLibssl != null || config.openSslLibcrypto != null) {
      OpenSsl.load(
        libsslPath: config.openSslLibssl,
        libcryptoPath: config.openSslLibcrypto,
      );
    }
  }

  /// The app id, server, platform and device name this instance runs with.
  final SyncConfig config;

  final DateTime Function() _clock;
  final SecretStore _secrets;
  final SyncStateStore _state;
  final Random _random;
  final Future<void> Function(Duration) _sleep;
  final http.Client _http;
  final bool _ownsHttp;
  final Map<String, SyncApi> _apis = {};

  _DeviceKeys? _device;

  /// The storage of this device's folder or peer pool. Null for hosted pools.
  FolderMode? _folder;

  final FolderMode? _deviceFolder;
  final OpenFolder? _openFolder;
  final List<Map<String, Object?>> _joinFolders;
  final Future<List<String>> Function()? _peerHosts;

  /// Keys a rotation made but may not have finished installing. A crash
  /// between the server's switch and ours leaves them here; the next sign-in
  /// that the old keys fail settles which ones the server holds.
  _DeviceKeys? _pendingKeys;
  _Pool? _pool;
  String? _token;
  int _tokenExpiresAt = 0;
  Map<String, MemberRecord> _members = {};

  /// The recovery keys the pool's members vouched for in `_ks.recovery`.
  _Kit? _recoveryKit;

  /// The kit above is accepted by the server but its sealed record is not
  /// yet stored. `sync` sends it, so a lost connection never costs the words.
  bool _recoveryUnsent = false;

  /// The last sync took a new route list from the feeds; the routes reopen
  /// once it ends.
  bool _routesMoved = false;

  /// The kit made by [newRecoveryKit] and not yet confirmed. The old kit stays
  /// valid on the server until [confirmRecoveryKit] retires it.
  _PendingKit? _pendingKit;

  /// Offers whose digits were refused. Held in memory, so a restart of the
  /// client forgets them; see docs/security.md.
  final Set<String> _refusedOffers = {};

  /// The peer server this device runs, while it serves inbound sessions.
  PeerServer? _peerServer;
  bool _serving = false;

  /// When each peer's last punch failed, by device id. Held in memory: a
  /// restart forgets it, and the next relayed sync tries the punch once again.
  final Map<String, DateTime> _punchFailures = {};

  /// Signature verdicts for the folder and peer segments this device has read.
  /// Kept across reads, so an archived segment is verified once per run.
  final SignatureCache _signatures = SignatureCache();

  /// Peer offers this device listens on, by offer id, until they end.
  final Map<String, _PeerOffer> _peerOffers = {};

  /// The digits [confirmationDigits] computed for each approval. Held here,
  /// not on the approval, so no caller can set them and skip the check that
  /// [admitDevice] makes.
  final Expando<String> _confirmedDigits = Expando('confirmed digits');

  /// Member side: the peer session each read offer opened, until the offer is
  /// approved and its snapshot sent.
  final Map<String, ({PeerSession session, String endpoint})> _peerSessions =
      {};

  /// Wipes the unconfirmed kit entropy and forgets it. Called once the kit is
  /// confirmed or the pool is left, so the words cannot be recovered from
  /// memory afterwards.
  void _dropPendingEntropy() {
    final pending = _pendingKit;
    if (pending != null) {
      wipeBytes(pending.entropy);
      wipeBytes(pending.signSeed);
      wipeBytes(pending.kemSeed);
    }
    _pendingKit = null;
  }

  /// Which of the two pool slots holds the stored pool, null before any write.
  String? _poolSlot;

  /// The last pool write queued. See [_persistPool].
  Future<void> _poolWrites = Future<void>.value();

  String get _deviceKey => 'kodsync.${config.appId}.device';
  String get _poolKey => 'kodsync.${config.appId}.pool';
  // Written on every folder sync and publish, outside the pool body, so those
  // writes do not rewrite the body. The publish marker is set before a segment
  // is sent and cleared after, so the repair finds it whatever the body holds.
  String get _folderBasesKey => 'kodsync.${config.appId}.folder-bases';
  // The server's reply to a recovery's completion, kept until the pool is stored.
  String get _admissionKey => 'kodsync.${config.appId}.admission';
  String get _folderPublishKey => 'kodsync.${config.appId}.folder-publish';

  /// The port this device last listened on for peers. Device-wide, since the
  /// new device listens for its offer before it holds a pool.
  String get _peerPortKey => 'kodsync.${config.appId}.peer-port';

  /// Loads the device identity, creating it on first run, and the pool
  /// membership. Throws [UnreadableStateException] when either is stored in a
  /// form this release cannot read; [resetDevice] clears it.
  Future<void> open() async {
    final stored = await _secrets.read(_deviceKey);
    if (stored == null) {
      final id = b64u(randomBytes(_random, 16));
      _device = await _DeviceKeys.draw(id, _random);
      await _persistDevice();
    } else {
      await _readable('device key', () => _loadDevice(stored));
    }
    await _readable('pool', _loadPool);
  }

  /// Runs [read], turning a stored value of the wrong shape into one typed
  /// refusal. The app's own errors and the library's typed ones pass through.
  Future<void> _readable(String what, Future<void> Function() read) async {
    try {
      await read();
    } on KodsyncException {
      rethrow;
    } on Object catch (e) {
      if (e is TypeError || e is FormatException || e is ArgumentError) {
        _device = null;
        _pendingKeys = null;
        throw UnreadableStateException(what);
      }
      rethrow;
    }
  }

  Future<void> _loadDevice(Uint8List stored) async {
    final j = _unjson(stored);
    _device = await _DeviceKeys.build(
      j['id']! as String,
      unb64u(j['signSeed']! as String),
      unb64u(j['kemSeed']! as String),
    );
    final next = j['next'];
    if (next is Map<String, Object?>) {
      _pendingKeys = await _DeviceKeys.build(
        _dev.id,
        unb64u(next['signSeed']! as String),
        unb64u(next['kemSeed']! as String),
      );
    }
  }

  Future<void> _loadPool() async {
    final poolBytes = await _readPoolBody();
    if (poolBytes != null) {
      final j = _unjson(poolBytes);
      // A 1.1 record names its one folder or its peer flag; a 1.2 record
      // lists its routes.
      final descriptor = j['folder'] as Map<String, Object?>?;
      final listed = j['routes'] as List<Object?>?;
      final List<PoolRoute> routes;
      if (listed != null) {
        routes = [for (final r in listed) PoolRoute.fromJson(r)];
      } else if (j['peer'] == true) {
        routes = const [PoolRoute.peers()];
      } else if (j['mode'] == 'folder') {
        routes = [
          PoolRoute.folder(
            descriptor ?? (throw const FolderRequiredException()),
          ),
        ];
      } else {
        routes = const [];
      }
      final standIns = {
        for (final e in (j['standIns'] as List<Object?>?) ?? const [])
          PoolRoute.fromJson((e! as Map<String, Object?>)['route']):
              PoolRoute.fromJson((e as Map<String, Object?>)['by']),
      };
      final folderArchive =
          j['folderArchive'] == true ||
          (listed == null && j['mode'] == 'folder' && j['peer'] != true);
      _folder = j['mode'] == 'folder'
          ? await _poolFolder(
              j['poolId']! as String,
              routes,
              scoped: j['scoped'] == true,
              folderArchive: folderArchive,
              standIns: standIns,
            )
          : null;
      final keys = PoolKeys(
        app: config.appId,
        poolId: j['poolId']! as String,
        naming: unb64u(j['naming']! as String),
        epochs: {
          for (final e in (j['epochs']! as Map<String, Object?>).entries)
            int.parse(e.key): unb64u(e.value! as String),
        },
        auths: {
          for (final e in (j['auths']! as Map<String, Object?>).entries)
            int.parse(e.key): unb64u(e.value! as String),
        },
      );
      _pool =
          _Pool(
              keys,
              Uri.parse(j['server']! as String),
              j['protocol']! as int,
              await keys.keyword(),
              j['chain'] is Map<String, Object?>
                  ? ChainState.fromJson(
                      app: config.appId,
                      poolId: keys.poolId,
                      json: j['chain']! as Map<String, Object?>,
                      recoveryMinWait: kRecoveryMinWait,
                    )
                  : ChainState.empty(
                      app: config.appId,
                      poolId: keys.poolId,
                      recoveryMinWait: kRecoveryMinWait,
                    ),
            )
            ..folder = j['mode'] == 'folder'
            ..routes = routes
            ..standIns = standIns
            ..folderArchive = folderArchive
            ..scoped = j['scoped'] == true
            ..wipePending = j['wipePending'] == true
            ..maxEpoch = (j['maxEpoch'] as int?) ?? 0
            ..maxRecordSeq = (j['maxRecordSeq'] as int?) ?? 0
            ..resealEpoch = (j['resealEpoch'] as int?) ?? 0
            ..resealAfter = (j['resealAfter'] as int?) ?? 0
            ..resealDirty = j['resealDirty'] == true
            ..ackedEpoch = (j['ackedEpoch'] as int?) ?? 0
            ..ackProven.addAll(
              ((j['ackProven'] as List<Object?>?) ?? const []).cast<String>(),
            )
            ..lastFullSyncMs = j['lastFullSyncMs'] as int?
            ..folderSnapshotSeq = (j['folderSnapshotSeq'] as int?) ?? 0;
      for (final f in (j['forks'] as List<Object?>?) ?? const []) {
        final fork = _forkFromJson(f! as Map<String, Object?>);
        _pool!.forks[fork.recordId] = fork;
      }
      for (final e
          in ((j['peerEndpoints'] as Map<String, Object?>?) ?? const {})
              .entries) {
        _pool!.peerEndpoints[e.key] = List<String>.from(
          e.value! as List<Object?>,
        );
      }
      _members = {
        for (final e
            in ((j['members'] as Map<String, Object?>?) ?? const {}).entries)
          e.key: MemberRecord.fromJson(e.value! as Map<String, Object?>),
      };
      final kit = j['recovery'];
      if (kit is Map<String, Object?>) {
        _recoveryKit = _kitFromJson(kit);
        _recoveryUnsent = j['recoveryUnsent'] == true;
      }
      final pending = j['pendingKit'];
      if (pending is Map<String, Object?>) {
        _pendingKit = (
          entropy: unb64u(pending['entropy']! as String),
          signSeed: unb64u(pending['signSeed']! as String),
          kemSeed: unb64u(pending['kemSeed']! as String),
        );
      }
    }
  }

  /// This device's identity. Throws [StateError] before [open].
  DeviceIdentity get device => _dev.identity;

  /// Null when this device is in no pool.
  /// The pool this device belongs to, or null when it is in none. Throws
  /// [StateError] before [open].
  PoolMembership? get pool {
    _requireOpen();
    return _pool?.membershipOf(_dev.id);
  }

  /// Closes the HTTP client this instance made. A client the app passed in is
  /// left open.
  void close() {
    if (_ownsHttp) _http.close();
  }

  // ---- plumbing -----------------------------------------------------------

  void _requireOpen() {
    if (_device == null) throw StateError('Call open() first.');
  }

  _DeviceKeys get _dev {
    _requireOpen();
    return _device!;
  }

  _Pool get _requirePool {
    _requireOpen();
    final p = _pool;
    if (p == null) throw const NotInPoolException();
    return p;
  }

  Uint8List _json(Map<String, Object?> j) =>
      Uint8List.fromList(utf8.encode(jsonEncode(j)));

  Map<String, Object?> _unjson(Uint8List b) =>
      jsonDecode(utf8.decode(b)) as Map<String, Object?>;

  int get _nowMs => _clock().millisecondsSinceEpoch;

  int get _nowSec => _nowMs ~/ 1000;

  SyncApi _apiFor(Uri server) => _apis.putIfAbsent(originOf(server), () {
    final base = Uri.parse(originOf(server) + server.path);
    return SyncApi(base, client: _http);
  });

  DeviceDescriptor get _descriptor => DeviceDescriptor(
    id: _dev.id,
    signPub: _dev.identity.signPub,
    boxPub: _dev.identity.boxPub,
    name: config.deviceName,
    platform: config.platform,
    client: config.client,
    library: kLibraryVersion,
    protocolMin: kProtocolMin,
    protocolMax: kProtocolMax,
  );

  DeviceIn _deviceIn(DeviceDescriptor d) => DeviceIn(
    id: d.id,
    signPub: d.signPub,
    boxPub: d.boxPub,
    platform: d.platform,
    client: d.client,
    library: d.library,
    protocolMin: d.protocolMin,
    protocolMax: d.protocolMax,
  );

  /// Runs [body] after the public calls already queued. A call made from inside
  /// a running [body] shares its zone and runs at once, so public calls may
  /// call one another without waiting on themselves.
  Future<T> _exclusive<T>(Future<T> Function() body) {
    // An app callback waits on the body that called it: a call from there
    // would wait on itself. Refused at once, so the app sees the mistake.
    if (inAppCallback()) {
      throw StateError(
        'A Kodsync call made from an app callback (adapter, resolve, applyRemote) '
        'would wait on the call that is running it. Make it after the call returns.',
      );
    }
    if (Zone.current[this] != null) return body();
    final run = _exclusiveQueue.then(
      (_) => runZoned(body, zoneValues: {this: true}),
    );
    _exclusiveQueue = run.then<void>((_) {}, onError: (Object _) {});
    return run;
  }

  /// Where [_exclusive] queues the calls that change this device's pool state.
  Future<void> _exclusiveQueue = Future<void>.value();

  Future<void> _persistPool() => _queuePoolWrite(_writePool);

  /// Runs [write] after the pool writes already queued. A failed write does not
  /// stop the ones behind it.
  Future<void> _queuePoolWrite(Future<void> Function() write) {
    final run = _poolWrites.then((_) => write());
    _poolWrites = run.then<void>((_) {}, onError: (Object _) {});
    return run;
  }

  /// The pool, its member records and its recovery kit, as one stored body.
  ///
  /// The body is written to the slot the pointer does not name, then the
  /// pointer moves to it. A crash leaves the pointer on the old body, which is
  /// still whole, or on the new one. Writes run one at a time: each picks the
  /// slot from the pointer, so overlapping writes would share a slot and the
  /// second would delete the body the pointer now names.
  Future<void> _writePool() async {
    // A write queued before a forget may run after it, when there is no pool.
    final p = _pool;
    if (p == null) return;
    final next = _poolSlot == 'a' ? 'b' : 'a';
    await _secrets.write(
      '$_poolKey.$next',
      _json({
        'poolId': p.keys.poolId,
        'server': p.server.toString(),
        'protocol': p.protocol,
        'naming': b64u(p.keys.naming),
        'epochs': {
          for (final e in p.keys.epochs.entries) '${e.key}': b64u(e.value),
        },
        'auths': {
          for (final e in p.keys.auths.entries) '${e.key}': b64u(e.value),
        },
        'resealEpoch': p.resealEpoch,
        'resealAfter': p.resealAfter,
        'resealDirty': p.resealDirty,
        'ackedEpoch': p.ackedEpoch,
        'ackProven': p.ackProven.toList(),
        'folderSnapshotSeq': p.folderSnapshotSeq,
        'chain': p.chain.toJson(),
        if (p.folder) 'mode': 'folder',
        if (p.folder) 'routes': [for (final r in p.routes) r.toJson()],
        if (p.folderArchive) 'folderArchive': true,
        if (p.standIns.isNotEmpty)
          'standIns': [
            for (final e in p.standIns.entries)
              {'route': e.key.toJson(), 'by': e.value.toJson()},
          ],
        if (p.folder && p.scoped) 'scoped': true,
        if (p.peerEndpoints.isNotEmpty) 'peerEndpoints': p.peerEndpoints,
        if (p.wipePending) 'wipePending': true,
        'forks': [for (final f in p.forks.values) _forkJson(f)],
        'maxEpoch': p.maxEpoch,
        'maxRecordSeq': p.maxRecordSeq,
        if (p.lastFullSyncMs != null) 'lastFullSyncMs': p.lastFullSyncMs,
        'members': {for (final e in _members.entries) e.key: e.value.toJson()},
        if (_recoveryKit case final k?) 'recovery': _kitToJson(k),
        if (_recoveryUnsent) 'recoveryUnsent': true,
        if (_pendingKit case final k?)
          'pendingKit': {
            'entropy': b64u(k.entropy),
            'signSeed': b64u(k.signSeed),
            'kemSeed': b64u(k.kemSeed),
          },
      }),
    );
    await _secrets.write(_poolKey, _json({'slot': next}));
    final old = _poolSlot;
    _poolSlot = next;
    if (old != null) await _secrets.delete('$_poolKey.$old');
  }

  /// The stored pool body, found through the pointer under the pool key.
  Future<Uint8List?> _readPoolBody() async {
    final pointer = await _secrets.read(_poolKey);
    if (pointer == null) return null;
    final slot = _unjson(pointer)['slot'];
    if (slot is! String) throw const UnreadableStateException('pool pointer');
    _poolSlot = slot;
    final body = await _secrets.read('$_poolKey.$slot');
    if (body == null) throw const UnreadableStateException('pool body');
    return body;
  }

  Future<void> _finishWipe(SyncAdapter adapter) async {
    final p = _requirePool;
    await runAppCallback(() => adapter.wipe());
    await _state.clear();
    await _secrets.delete(_folderBasesKey);
    p.wipePending = false;
    await _persistPool();
  }

  /// Queued behind the body write in flight, so that write cannot restore the
  /// slots this deletes.
  Future<void> _forget() => _queuePoolWrite(_forgetNow);

  Future<void> _forgetNow() async {
    await _secrets.delete(_poolKey);
    for (final slot in const ['a', 'b']) {
      await _secrets.delete('$_poolKey.$slot');
    }
    _poolSlot = null;
    await _secrets.delete(_folderBasesKey);
    await _secrets.delete(_admissionKey);
    await _state.clear();
    _pool?.keys.dispose();
    _pool = null;
    _token = null;
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    _dropPendingEntropy();
  }

  /// Calls made outside [_call] map the server's protocol refusal the same
  /// way, so apps see one exception type for it.
  Future<T> _mapProtocol<T>(Future<T> call) async {
    try {
      return await call;
    } on SyncApiException catch (e) {
      if (e.code != 'protocol_unsupported') rethrow;
      throw IncompatibleProtocolException(
        poolProtocol: e.details['poolProtocol'] as int?,
        deviceMin: kProtocolMin,
        deviceMax: kProtocolMax,
      );
    }
  }

  /// Signs in with the device key. A `signature_invalid` answer may mean the
  /// server switched to the pending pair before this device saved it. Only the
  /// verified [chain] can say which pair is current, so the pending pair is
  /// installed only when the chain records its key; the answer alone is not
  /// proof, since a server can send it at will.
  Future<SessionGrant> _openSession(
    Uri server,
    String poolId, {
    ChainState? chain,
  }) async {
    try {
      return await _openSessionAs(server, poolId, _dev);
    } on SyncApiException catch (e) {
      final pending = _pendingKeys;
      if (e.code != 'signature_invalid' || pending == null || chain == null) {
        rethrow;
      }
      final grant = await _openSessionAs(server, poolId, pending);
      final verified = await _readChain(
        _apiFor(server),
        grant.session.token,
        chain,
      );
      final recorded = verified.devices[pending.id];
      if (recorded == null ||
          !recorded.active ||
          !constantTimeEquals(recorded.signPub, pending.identity.signPub)) {
        throw const IntegrityException(
          'the server accepted a signing key the chain does not record',
        );
      }
      _device = pending;
      _pendingKeys = null;
      await _persistDevice();
      return grant;
    }
  }

  Future<SessionGrant> _openSessionAs(
    Uri server,
    String poolId,
    _DeviceKeys keys,
  ) async {
    final api = _apiFor(server);
    final ch = await api.challenge();
    final signature = await wireSign(
      keys.sign,
      challengeMessage(
        purpose: 'session',
        app: config.appId,
        challenge: ch.challenge,
        poolId: poolId,
        deviceId: keys.id,
      ),
    );
    return _mapProtocol(
      api.createSession(
        poolId: poolId,
        deviceId: keys.id,
        challenge: ch.challenge,
        signature: signature,
        client: config.client,
        library: kLibraryVersion,
        protocolMin: kProtocolMin,
        protocolMax: kProtocolMax,
      ),
    );
  }

  Future<String> _ensureToken() async {
    final p = _requirePool;
    final token = _token;
    if (token != null && _tokenExpiresAt - 60 > _nowSec) return token;
    final grant = await _openSession(p.server, p.keys.poolId, chain: p.chain);
    _token = grant.session.token;
    _tokenExpiresAt = grant.session.expiresAt;
    // The protocol comes from the verified chain. The server's word alone
    // never moves it, so a grant that names a newer one is not honoured yet.
    // Only a higher chain protocol is taken: the stored one is never lowered.
    return grant.session.token;
  }

  /// The entry this device signs after [head]. Every member action is one.
  Future<Uint8List> _entryAfter(
    ChainHead head,
    String poolId,
    ChainKind kind,
    Uint8List payload,
  ) => buildChainEntry(
    app: config.appId,
    poolId: poolId,
    seq: head.nextSeq,
    prev: head.nextPrev,
    kind: kind,
    actor: _dev.id,
    payload: payload,
    signer: _dev.sign,
    random: _random,
  );

  /// Brings the verified chain of [p] up to the server's head. Nothing past
  /// the last entry that verified is stored.
  Future<void> _adoptChain(SyncApi api, _Pool p, String token) async {
    final next = await _readChain(api, token, p.chain);
    if (next.head.seq <= p.chain.head.seq) return;
    p.chain = next;
    // Raised only from the verified chain, never lowered.
    if (p.chain.protocol > p.protocol) p.protocol = p.chain.protocol;
    if (identical(p, _pool)) {
      await _adoptTakenKit(p);
      await _persistPool();
    }
  }

  /// Runs [send] on the verified head of [p]. The chain is brought up to the
  /// server's head first, so every entry extends what this device verified. A
  /// conflict means another entry landed first: the chain is read again and
  /// [send] runs once more, up to [_conflictRounds] times.
  Future<T> _onHead<T>(
    SyncApi api,
    _Pool p,
    String token,
    Future<T> Function(ChainHead head) send,
  ) async {
    for (var round = 1; ; round++) {
      try {
        // A stale head is refused by the server as a conflict, so the read
        // before each send is needed only after one.
        final result = await send(p.chain.head);
        await _adoptChain(api, p, token);
        return result;
      } on SyncApiException catch (e) {
        if (e.code != 'chain_conflict' || round >= _conflictRounds) rethrow;
        await _adoptChain(api, p, token);
      }
    }
  }

  /// Whether [encoded], the entry a `device_removed` answer carries, proves
  /// this device's removal. A server cannot write an entry the owner or the
  /// device signed, so a valid one proves it. It must be newer than the head
  /// this device verified, name this device, and be signed by the owner or by
  /// the device itself, under the key the verified chain holds for it.
  Future<bool> _provesRemoval(_Pool p, Object? encoded) async {
    if (encoded is! String) return false;
    final ChainEntry entry;
    final ChainBody body;
    try {
      entry = ChainEntry.parse(unb64u(encoded));
      body = ChainBody.parse(entry.kind, entry.payload);
    } on Object {
      return false;
    }
    final signer = p.chain.devices[entry.actor];
    if (entry.kind != ChainKind.remove ||
        entry.seq <= p.chain.head.seq ||
        body.deviceId != _dev.id ||
        (entry.actor != p.chain.owner && entry.actor != _dev.id) ||
        signer == null) {
      return false;
    }
    return entry.verify(
      app: config.appId,
      poolId: p.keys.poolId,
      actorSignPub: signer.signPub,
    );
  }

  /// Runs [fn] with a session, signing in again once on `token_invalid`.
  /// A `device_removed` answer drops the pool and throws
  /// [DeviceRemovedException] only when the removal it carries is proven; see
  /// [_provesRemoval]. Without a proof the keys stay and the answer is a fault.
  Future<T> _call<T>(Future<T> Function(SyncApi api, String token) fn) async {
    final p = _requirePool;
    final api = _apiFor(p.server);
    for (var attempt = 0; ; attempt++) {
      try {
        return await fn(api, await _ensureToken());
      } on SyncApiException catch (e) {
        if (e.code == 'device_removed') {
          if (!await _provesRemoval(p, e.details['removal'])) {
            throw const IntegrityException(
              'the server reports this device removed, but no removal in the '
              'chain proves it; the pool keys are kept',
            );
          }
          await _forget();
          throw const DeviceRemovedException();
        }
        if (e.code == 'token_invalid' && attempt == 0) {
          _token = null;
          continue;
        }
        if (e.code == 'protocol_unsupported') {
          throw IncompatibleProtocolException(
            poolProtocol: e.details['poolProtocol'] as int?,
            deviceMin: kProtocolMin,
            deviceMax: kProtocolMax,
          );
        }
        if (e.code == 'owner_transfer_first') {
          throw const OwnerTransferFirstException();
        }
        rethrow;
      }
    }
  }

  // ---- pool creation and recovery ----------------------------------------

  /// Every epoch key this pool holds, each with the auth value the verified
  /// chain binds it to. Epoch 1 has no rotate entry; its auth is zero.
  /// The naming key every wrap of one pool must carry. A wrap that names
  /// another key is refused: the ids of its records would not be this pool's.
  static Uint8List _commonNaming(Uint8List? seen, Uint8List found) {
    if (seen != null && !constantTimeEquals(seen, found)) {
      throw const IntegrityException('wraps carry different naming keys');
    }
    return found;
  }

  /// The epoch keys this device holds, each with its auth as the chain
  /// committed it. An auth whose predecessor is gone cannot be recomputed, so
  /// it is checked against the commitment alone.
  Future<Map<int, EpochKey>> _epochKeys(PoolKeys keys, ChainState chain) async {
    final out = <int, EpochKey>{};
    for (final e in keys.epochs.keys) {
      final auth = keys.authOf(e);
      if (e > 1) {
        final binding = chain.epochs[e];
        if (binding == null) {
          throw IntegrityException(
            'the chain has no rotate entry for epoch $e',
          );
        }
        final commitment = await epochCommitment(
          epoch: e,
          key: keys.key(e),
          auth: auth,
        );
        if (!constantTimeEquals(commitment, binding.authHash)) {
          throw IntegrityException('epoch $e does not match its rotate entry');
        }
      }
      out[e] = EpochKey(
        epoch: e,
        key: keys.key(e),
        auth: auth,
        naming: keys.naming,
      );
    }
    return out;
  }

  /// The kit's keys, its sealed package, and the epoch wraps it opens. The
  /// kit covers every epoch from [floor] up that this device holds.
  Future<
    ({_Kit kit, Uint8List package, List<String> words, List<EpochBlob> wraps})
  >
  _makeRecovery(
    PoolKeys keys,
    ChainState chain, {
    required int floor,
    required _PendingKit pending,
    Future<String> Function(Uint8List signPub)? recipientOf,
  }) async {
    final kit = await _kitOf(pending);
    final box = KemKey.fromSeed(pending.kemSeed);
    final recipient = recipientOf == null
        ? kRecoveryRecipient
        : await recipientOf(kit.signPub);
    final bound = await _epochKeys(keys, chain);
    final wraps = <EpochBlob>[];
    for (var e = floor; e <= keys.currentEpoch; e++) {
      // Keys this device no longer holds cannot be wrapped; a kit made from a
      // floor below them covers the held epochs only.
      if (!keys.epochs.containsKey(e)) continue;
      wraps.add(
        EpochBlob(
          e,
          await wrapEpochKey(
            app: keys.app,
            poolId: keys.poolId,
            recipient: recipient,
            recipientPub: box.publicKey,
            chain: kit.wrapKey,
            // Epoch 1 is proven by the kit itself; later epochs by the chain.
            epochKey: e == 1
                ? EpochKey(
                    epoch: 1,
                    key: keys.key(1),
                    auth: await recoveryEpochAuth(
                      kitKey: pending.signSeed,
                      app: keys.app,
                      poolId: keys.poolId,
                      firstKey: keys.key(1),
                    ),
                    naming: keys.naming,
                  )
                : bound[e]!,
            random: _random,
          ),
        ),
      );
    }
    final package = await sealKitPackage(
      entropy: pending.entropy,
      signSeed: pending.signSeed,
      kemSeed: pending.kemSeed,
      random: _random,
    );
    return (
      kit: kit,
      package: package,
      words: await encodeBip39(pending.entropy),
      wraps: wraps,
    );
  }

  /// The public half of a kit and the wrap key its records carry, from its
  /// seeds alone, so a device can rebuild a kit the server took.
  Future<_Kit> _kitOf(_PendingKit pending) async => (
    kitId: await kitIdOf(pending.entropy),
    signPub: SignKey.fromSeed(pending.signSeed).publicKey,
    boxPub: KemKey.fromSeed(pending.kemSeed).publicKey,
    wrapKey: await kitWrapKey(pending.signSeed),
  );

  /// This device's TLS identity: its device sign key as a certificate. Built
  /// once, since key generation is the slow part.
  TlsIdentity get _deviceTls =>
      _tlsIdentity ??= TlsIdentity.fromSeed(_dev.sign.seed);

  TlsIdentity? _tlsIdentity;

  /// The active member of the pool whose device key is [key], or null.
  String? _memberIdOf(_Pool p, Uint8List key) {
    for (final e in p.chain.devices.entries) {
      if (e.value.active && constantTimeEquals(e.value.signPub, key)) {
        return e.key;
      }
    }
    return null;
  }

  /// Listener side of the TLS profile: admits any active member's device key,
  /// and the kit key of this pool for a recovering joiner while the kit is
  /// live. Anything else is refused in the handshake.
  Future<TlsSession> _acceptTls(PeerChannel channel) {
    final p = _requirePool;
    return acceptPeerTls(
      channel,
      identity: _deviceTls,
      admit: (key) =>
          _memberIdOf(p, key) != null ||
          (!p.chain.kitSpent &&
              p.chain.kitSignPub.isNotEmpty &&
              constantTimeEquals(p.chain.kitSignPub, key)),
    );
  }

  /// Runs one exchange with [deviceId]. The direct endpoints the presence names
  /// are tried first, each with a short connect timeout. Then the relay, when
  /// the presence names a token. A relayed session tries to upgrade to a direct
  /// socket by a punch; if that fails the exchange stays on the relay.
  Future<PeerRoundOutcome> _dialPeer(
    String deviceId,
    List<String> endpoints,
    Uint8List? relay,
    SyncAdapter adapter,
    String ownEndpoint,
  ) async {
    Object error = const PeerException('no endpoint to dial');
    for (final endpoint in endpoints) {
      try {
        final (host, port) = _splitEndpoint(endpoint);
        final report = await _exchangeOn(
          await openPeerSession(
            await dialPeer(host, port, timeout: kPeerDirectTimeout),
            initiator: true,
            expectPeer: deviceId,
          ),
          adapter,
          endpoint: ownEndpoint,
          dialed: endpoint,
        );
        return PeerRoundOutcome(deviceId, report: report);
      } on Object catch (e) {
        error = e;
      }
    }
    if (relay != null) {
      try {
        final report = await _exchangeOn(
          await openPeerSession(
            await dialRelay(
              _requirePool.server,
              relay,
              anchorsPem: config.trustAnchorsPem,
            ),
            initiator: true,
            expectPeer: deviceId,
          ),
          adapter,
          endpoint: ownEndpoint,
          relayed: true,
        );
        return PeerRoundOutcome(deviceId, report: report);
      } on Object catch (e) {
        error = e;
      }
    }
    return PeerRoundOutcome(deviceId, error: error);
  }

  /// Runs one exchange on [session], which it closes. Both sides first send
  /// the endpoint they listen on, then the seen vectors and segments. Once it
  /// completes, the peer's endpoints are remembered: [dialed], the one this
  /// side reached it on, then the one the peer names.
  Future<PeerSyncReport> _exchangeOn(
    PeerSession session,
    SyncAdapter adapter, {
    required String endpoint,
    String? dialed,
    bool relayed = false,
    Uint8List? received,
  }) async => _exclusive(() async {
    // A punch replaces the relay session, which it closes.
    var active = session;
    try {
      final Uint8List theirFrame;
      if (received == null) {
        await session.send(Uint8List.fromList(utf8.encode(endpoint)));
        theirFrame = await session.receive();
      } else {
        // The listener already sent its endpoint and read the peer's first frame.
        theirFrame = received;
      }
      final theirs = utf8.decode(theirFrame, allowMalformed: true);
      if (relayed) active = await _upgradeSession(session);
      final report = await syncWithPeer(active, adapter);
      await _rememberEndpoints(active.peerDeviceId, [?dialed, theirs]);
      return report;
    } finally {
      await active.close();
    }
  });

  /// Puts [endpoints] first among those this device remembers for [deviceId],
  /// keeping at most [kPeerEndpointsKept]. An endpoint that does not parse as
  /// `host:port` is not kept. Members no longer active are forgotten here.
  Future<void> _rememberEndpoints(
    String deviceId,
    List<String> endpoints,
  ) async {
    final p = _requirePool;
    final old = p.peerEndpoints[deviceId] ?? const <String>[];
    final kept = {
      for (final e in endpoints)
        if (_dialable(e)) e,
      ...old,
    }.take(kPeerEndpointsKept).toList();
    if (kept.join('\n') == old.join('\n')) return;
    p.peerEndpoints
      ..removeWhere((id, _) => !p.chain.isActive(id))
      ..[deviceId] = kept;
    await _persistPool();
  }

  /// Makes a pool with this device as its first member. The [mode] is chosen
  /// here once: every device that joins later follows it without choosing.
  ///
  /// A hosted pool lives on [server], the app's server by default. A server
  /// that gates pool creation wants an [entitlement] token. The callback gets
  /// the new pool id and the server's origin, and returns the token the app's
  /// own backend signed for both after checking the purchase. The token names
  /// that origin, so it cannot create pools on another server.
  ///
  /// A folder pool lives in the shared folder [folder] describes, which the
  /// constructor's openFolder opens; the descriptor reaches each new device
  /// sealed in its welcome. A peer pool lives in the constructor's
  /// deviceFolder on each device.
  Future<RecoveryKit> createPool({
    PoolMode mode = PoolMode.hosted,
    Uri? server,
    Future<String> Function(String poolId, String origin)? entitlement,
    Map<String, Object?>? folder,
  }) => _exclusive(() async {
    if (mode != PoolMode.hosted && (server != null || entitlement != null)) {
      throw ArgumentError(
        'a folder or peer pool has no server to name or gate',
      );
    }
    if ((mode == PoolMode.folder) != (folder != null)) {
      throw ArgumentError.value(
        folder,
        'folder',
        'a folder pool needs its descriptor, and only it takes one',
      );
    }
    switch (mode) {
      case PoolMode.folder:
        if (_pool != null) throw const AlreadyInPoolException();
        return _createFolderPool([PoolRoute.folder(folder!)]);
      case PoolMode.peer:
        if (_pool != null) throw const AlreadyInPoolException();
        return _createFolderPool(const [PoolRoute.peers()]);
      case PoolMode.hosted:
        return _createHostedPool(server: server, entitlement: entitlement);
    }
  });

  /// Adds [route] to this feed pool. Every member learns it at its next
  /// sync, and the new route gets the pool's files from this device's
  /// replica now. A route the app cannot open, such as a folder without an
  /// [OpenFolder], throws before anything is written; one that cannot be
  /// reached throws after it is listed, and catches up on a later sync.
  Future<void> addRoute(PoolRoute route) => _exclusive(() async {
    final p = _requirePool;
    if (!p.folder) {
      throw const KodsyncException('a hosted pool has no routes to add');
    }
    route = _resolveRoute(route);
    if (p.routes.contains(route)) return;
    final next = [...p.routes, route];
    final folder = await _poolFolder(
      p.keys.poolId,
      next,
      scoped: p.scoped,
      folderArchive: p.folderArchive,
      standIns: p.standIns,
    );
    if (route case ServerPoolRoute(:final origin?))
      await _registerOn(origin, p);
    await _writeRoutes(next);
    p.routes = next;
    await _persistPool();
    _folder = folder;
    final store = folder.store;
    if (store is PoolStore) await store.catchUp(strict: true, self: _dev.id);
  });

  /// Makes the pool known to a server added as a route: the genesis entry
  /// says who may write, and the feeds this device then relays name every
  /// member since. A server that knows the pool already is left as it is.
  Future<void> _registerOn(Uri origin, _Pool p) async {
    final genesis = await _genesisEntry();
    try {
      await _apiFor(origin).createFeedPool(
        poolId: p.keys.poolId,
        app: config.appId,
        protocol: p.protocol,
        device: _deviceIn(_descriptor),
        chain: genesis,
      );
    } on SyncApiException catch (e) {
      if (e.code != 'pool_exists') rethrow;
    }
  }

  /// The pool's genesis entry, from the first segment of its creator's feed.
  Future<Uint8List> _genesisEntry() async {
    final store = _requireFolder.store;
    for (final device in await store.list('feeds')) {
      final raw = await store.read('feeds/$device/0.seg');
      if (raw == null) continue;
      for (final e in Segment.parse(raw).entries) {
        if (e.kind != FeedKind.chain) continue;
        if (ChainEntry.parse(e.bytes).kind == ChainKind.genesis) return e.bytes;
      }
    }
    throw const IntegrityException('the pool holds no genesis entry');
  }

  /// Drops [route] from this feed pool. Its files stay where they are; no
  /// device syncs with it once it reads the change. A pool keeps at least one
  /// route.
  Future<void> removeRoute(PoolRoute route) => _exclusive(() async {
    final p = _requirePool;
    route = _resolveRoute(route);
    if (!p.routes.contains(route)) return;
    final next = [
      for (final r in p.routes)
        if (r != route) r,
    ];
    if (next.isEmpty) {
      throw const KodsyncException('a pool keeps at least one route');
    }
    await _writeRoutes(next, drop: [route]);
    p.routes = next;
    await _persistPool();
    await _reopenRoutes();
  });

  Future<RecoveryKit> _createHostedPool({
    Uri? server,
    Future<String> Function(String poolId, String origin)? entitlement,
  }) async {
    if (_pool != null) throw const AlreadyInPoolException();
    final srv = server ?? config.server;
    checkServer(srv);
    final api = _apiFor(srv);
    final poolId = newPoolId(_random);
    final firstKey = randomBytes(_random, kKeyBytes);
    final keys = PoolKeys(
      app: config.appId,
      poolId: poolId,
      naming: await poolNaming(config.appId, poolId, firstKey),
      epochs: {1: firstKey},
      auths: {1: Uint8List(kAuthBytes)},
    );
    final recovery = await _makeRecovery(
      keys,
      ChainState.empty(
        app: config.appId,
        poolId: poolId,
        recoveryMinWait: kRecoveryMinWait,
      ),
      floor: 1,
      pending: _drawKit(),
    );
    final token = await entitlement?.call(poolId, srv.origin);
    final wrapCommit = await kitWrapCommitment(recovery.kit.wrapKey);
    final genesis = await buildChainEntry(
      app: config.appId,
      poolId: poolId,
      seq: 0,
      prev: ChainHead.zeroHash,
      kind: ChainKind.genesis,
      actor: _dev.id,
      payload: ChainPayload.genesis(
        deviceId: _dev.id,
        signPub: _dev.identity.signPub,
        boxPub: _dev.identity.boxPub,
        kitSignPub: recovery.kit.signPub,
        kitId: recovery.kit.kitId,
        kitPackage: recovery.package,
        kitBoxPub: recovery.kit.boxPub,
        kitWrapCommit: wrapCommit,
      ),
      signer: _dev.sign,
      random: _random,
    );
    final created = await _mapProtocol(
      api.createPool(
        poolId: poolId,
        entitlement: token,
        app: config.appId,
        protocol: kProtocolVersion,
        recoverySignPub: recovery.kit.signPub,
        recoveryBoxPub: recovery.kit.boxPub,
        recoveryWrapCommit: wrapCommit,
        recoveryWraps: recovery.wraps,
        device: _deviceIn(_descriptor),
        chain: genesis,
      ),
    );
    final keyword = await keys.keyword();
    await _state.clear();
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    _dropPendingEntropy();
    final chain = await ChainState.replay(
      app: config.appId,
      poolId: poolId,
      // The server's create reply has no receipt time, and this device made the
      // genesis a moment ago, so its clock stands in for the receipt.
      entries: [
        (raw: genesis, receivedAt: _clock().millisecondsSinceEpoch ~/ 1000),
      ],
      recoveryMinWait: kRecoveryMinWait,
    );
    if (created.pool.poolId != poolId) {
      throw const IntegrityException('the server named another pool');
    }
    _pool = _Pool(keys, srv, created.pool.protocol, keyword, chain);
    _token = created.session.token;
    _tokenExpiresAt = created.session.expiresAt;
    await _persistPool();
    await _rememberRecovery(recovery.kit);
    // The pool exists now, so the words must reach the person whatever
    // happens next. Both records are written again by the next sync.
    try {
      await _writeOwnMember();
      await _sendRecovery();
    } on Exception {
      // Left for sync.
    }
    return RecoveryKit(
      poolId: formatPoolId(poolId),
      words: recovery.words,
      keyword: keyword,
    );
  }

  /// Draws a kit: entropy for its words, and seeds for its keys, all from the
  /// RBG. Nothing about the keys comes from the words.
  _PendingKit _drawKit() => (
    entropy: randomBytes(_random, kRecoveryEntropyBytes),
    signSeed: drawSignSeed(_random),
    kemSeed: drawKemSeed(_random),
  );

  /// Refuses unless this device is the owner: only the owner makes a kit.
  /// Throws unless this device is the owner, reading the chain at the server's
  /// head first in hosted mode.
  Future<void> _checkKitOwner(_Pool p) async {
    if (p.folder) {
      await _folderKitView(p);
      return;
    }
    await _call((api, t) => _adoptChain(api, p, t));
    if (p.chain.owner != _dev.id) {
      throw const KodsyncException(
        'only the owner makes a recovery kit',
        code: 'not_permitted',
      );
    }
  }

  /// Makes the words of a replacement kit. Nothing is sent to the server: the new kit's
  /// package goes into the chain when [confirmRecoveryKit] makes it live, and
  /// until then the current kit keeps recovering. The words are stored with
  /// the pool first, so a crash after this returns still leaves
  /// [pendingRecoveryKit] to show them again. An unconfirmed kit made before
  /// this one is dropped here.
  Future<RecoveryKit> newRecoveryKit() => _exclusive(() async {
    final p = _requirePool;
    await _checkKitOwner(p);
    _dropPendingEntropy();
    _pendingKit = _drawKit();
    await _persistPool();
    return _pendingKitWords(p);
  });

  /// The replacement kit made by [newRecoveryKit] and not yet confirmed, or
  /// null. An app that restarts mid-replacement shows these words again, then
  /// calls [confirmRecoveryKit].
  Future<RecoveryKit?> pendingRecoveryKit() async {
    final p = _requirePool;
    if (_pendingKit == null) return null;
    return _pendingKitWords(p);
  }

  Future<RecoveryKit> _pendingKitWords(_Pool p) async => RecoveryKit(
    poolId: formatPoolId(p.keys.poolId),
    words: await encodeBip39(_pendingKit!.entropy),
    keyword: p.keyword,
  );

  /// Makes the pending kit live: the server takes its keys, the old words stop
  /// recovering, and this device keeps the new kit for sync to store. Call
  /// this only after the app has stored the words from [newRecoveryKit].
  ///
  /// Each step is safe to repeat. If the call fails or the process dies, the
  /// pending kit stays and this call can run again.
  Future<void> confirmRecoveryKit() => _exclusive(() async {
    final p = _requirePool;
    final pending = _pendingKit;
    if (pending == null) {
      throw StateError('No pending recovery kit. Call newRecoveryKit first.');
    }
    if (p.folder) return _confirmFolderRecoveryKit(pending);
    await _call((api, t) => _adoptChain(api, p, t));
    // The adoption stores a kit the server already took, and drops its pending
    // seeds: that kit is live, so there is nothing left to confirm.
    if (_pendingKit == null) return;
    final serverFloor = (await _call(
      (api, t) => api.poolInfo(p.keys.poolId, t),
    )).recordFloor;
    // The server's floor is taken only as far as this device can prove it: no
    // higher than the epochs it holds or the chain carries.
    final floor = min(
      serverFloor,
      min(p.keys.lowestEpoch, p.chain.currentEpoch),
    );
    final recovery = await _makeRecovery(
      p.keys,
      p.chain,
      floor: floor,
      pending: pending,
    );
    final kit = recovery.kit;
    final wrapCommit = await kitWrapCommitment(kit.wrapKey);
    await _call(
      (api, t) => _onHead(
        api,
        p,
        t,
        (head) async => api.putRecovery(
          p.keys.poolId,
          t,
          signPub: kit.signPub,
          boxPub: kit.boxPub,
          wrapCommit: wrapCommit,
          wraps: recovery.wraps,
          chain: await _entryAfter(
            head,
            p.keys.poolId,
            ChainKind.kit,
            ChainPayload.kit(
              signPub: kit.signPub,
              kitId: kit.kitId,
              kitPackage: recovery.package,
              boxPub: kit.boxPub,
              wrapCommit: wrapCommit,
            ),
          ),
        ),
      ),
    );
    _recoveryKit = kit;
    _recoveryUnsent = true;
    _dropPendingEntropy();
    await _persistPool();
    // Sync sends the record once no rotation is held: the record carries the
    // wrap key, which a removed device must not read from a sealed epoch.
  });

  /// Opens a recovery of the pool the kit belongs to. Nothing is wiped and no
  /// session is issued: the device waits until [completeRecovery] succeeds
  /// after the server's wait, and any member may veto the attempt meanwhile.
  Future<RecoveryAttempt> recover({
    required String poolId,
    required String words,
    Uri? server,
    Map<String, Object?>? folder,
    bool peer = false,
  }) async => _exclusive(() async {
    if (_pool != null) throw const AlreadyInPoolException();
    final id = normalizePoolId(poolId);
    if (id == null) throw const InvalidCodeException('Not a pool id.');
    if (peer) {
      final device = await _poolFolder(id, const [PoolRoute.peers()]);
      final srv = server ?? config.server;
      checkServer(srv);
      return _startPeerRecovery(
        device,
        srv,
        id,
        await _peerKit(words, id, srv),
      );
    }
    if (folder != null) {
      final shared = await _poolFolder(id, [PoolRoute.folder(folder)]);
      return _startFolderRecovery(
        shared,
        id,
        await _folderKit(await _readFolderView(shared, id), words),
      );
    }
    final srv = server ?? config.server;
    checkServer(srv);
    final api = _apiFor(srv);
    final kit = await _hostedKit(api, words);
    final head = await api.chainHead(id);
    final chain = await buildChainEntry(
      app: config.appId,
      poolId: id,
      seq: head.nextSeq,
      prev: head.nextPrev,
      kind: ChainKind.recoverStart,
      actor: kKitActor,
      payload: ChainPayload.recoverStart(
        deviceId: _dev.id,
        signPub: _dev.identity.signPub,
        boxPub: _dev.identity.boxPub,
      ),
      signer: kit.sign,
      random: _random,
    );
    return _mapProtocol(
      api.recover(id, device: _deviceIn(_descriptor), chain: chain),
    );
  });

  /// Completes this device's open recovery once the server's wait has passed,
  /// then joins the pool. Wipes this device's app data and sync state first,
  /// like joining by offer. [recover] must have opened the attempt.
  Future<PoolMembership> completeRecovery({
    required String poolId,
    required String words,
    required SyncAdapter adapter,
    Uri? server,
    Map<String, Object?>? folder,
    bool peer = false,
  }) => _exclusive(() async {
    if (_pool != null) throw const AlreadyInPoolException();
    final id = normalizePoolId(poolId);
    if (id == null) throw const InvalidCodeException('Not a pool id.');
    if (peer) {
      final device = await _poolFolder(id, const [PoolRoute.peers()]);
      final srv = server ?? config.server;
      checkServer(srv);
      return _completePeerRecovery(
        id,
        await _peerKit(words, id, srv),
        adapter,
        device,
        srv,
      );
    }
    if (folder != null) {
      final shared = await _poolFolder(id, [PoolRoute.folder(folder)]);
      return _completeFolderRecovery(
        id,
        await _folderKit(await _readFolderView(shared, id), words),
        adapter,
        shared,
        routes: [PoolRoute.folder(folder)],
      );
    }
    final srv = server ?? config.server;
    checkServer(srv);
    final api = _apiFor(srv);
    final kit = await _hostedKit(api, words);
    final root = kit.sign.seed;
    final box = kit.box;
    final wrapKey = kit.wrapKey;
    // The server admits this device and spends the kit in one step, so its
    // reply is stored before the chain is read. A failed read then resumes
    // here; the kit is spent and the completion cannot be sent again.
    var admission = await _storedAdmission(id);
    late final Session session;
    if (admission != null) {
      session = (await _openSessionAs(srv, id, _dev)).session;
    } else {
      final head = await api.chainHead(id);
      final chain = await buildChainEntry(
        app: config.appId,
        poolId: id,
        seq: head.nextSeq,
        prev: head.nextPrev,
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        payload: ChainPayload.recoverComplete(deviceId: _dev.id),
        signer: kit.sign,
        random: _random,
      );
      try {
        final result = await _mapProtocol(
          api.recoverComplete(id, chain: chain),
        );
        admission = (
          app: result.pool.app,
          protocol: result.pool.protocol,
          wraps: result.wraps,
        );
        await _storeAdmission(id, admission);
        session = result.session;
      } on SyncApiException catch (e) {
        // The completion landed earlier and its reply was lost. The entry is in
        // the chain, so it is not sent again: this device signs in as itself, now
        // active, and reads the kit's wraps the server keeps for it.
        if (e.code != 'no_recovery' && e.code != 'chain_conflict') rethrow;
        session = (await _openSessionAs(srv, id, _dev)).session;
        final info = await api.poolInfo(id, session.token);
        final wraps = await api.wraps(id, session.token, after: 0);
        admission = (app: info.app, protocol: info.protocol, wraps: wraps);
        await _storeAdmission(id, admission);
      }
    }
    if (admission.app != config.appId) {
      throw const InvalidCodeException('The pool belongs to another app.');
    }
    // The session recover returned reads the chain from genesis. The chain
    // verifies the recover-start under the kit it holds, so a kit the chain
    // does not hold cannot pass; here the chain must admit this device.
    final verified = await _readChain(
      api,
      session.token,
      ChainState.empty(
        app: config.appId,
        poolId: id,
        recoveryMinWait: kRecoveryMinWait,
      ),
    );
    // The package the server gave must be the chain's kit, not another one the
    // same words open.
    if (!constantTimeEquals(kit.package, verified.kitPackage)) {
      throw const IntegrityException(
        'the kit package is not the one the chain names',
      );
    }
    final own = verified.devices[_dev.id];
    if (own == null ||
        !own.active ||
        !_descriptor.sameKeys(own.signPub, own.boxPub)) {
      throw const IntegrityException(
        'the pool chain does not admit this device',
      );
    }
    final held = <int, Uint8List>{};
    final auths = <int, Uint8List>{};
    Uint8List? naming;
    final sorted = [...admission.wraps]..sort((a, b) => a.epoch - b.epoch);
    for (final w in sorted) {
      var k = await unwrapEpochKey(
        app: config.appId,
        poolId: id,
        recipient: kRecoveryRecipient,
        box: box,
        chain: wrapKey,
        epoch: w.epoch,
        blob: w.blob,
      );
      if (k.epoch == 1) {
        final expected = await recoveryEpochAuth(
          kitKey: root,
          app: config.appId,
          poolId: id,
          firstKey: k.key,
        );
        if (!constantTimeEquals(expected, k.auth)) {
          throw const IntegrityException(
            'the recovery kit does not vouch for this pool key',
          );
        }
        k = EpochKey(
          epoch: 1,
          key: k.key,
          auth: Uint8List(kAuthBytes),
          naming: k.naming,
        );
      }
      await acceptEpoch(
        app: config.appId,
        poolId: id,
        held: held,
        wrap: k,
        binding: verified.epochs[k.epoch],
      );
      auths[k.epoch] = k.auth;
      naming = _commonNaming(naming, k.naming);
    }
    if (naming == null || !held.containsKey(verified.currentEpoch)) {
      throw const IntegrityException('recovery wraps are incomplete');
    }
    final keys = PoolKeys(
      app: config.appId,
      poolId: id,
      naming: naming,
      epochs: held,
      auths: auths,
    );
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    // The words just used are spent. A replacement is drawn now, for the app
    // to show through [pendingRecoveryKit] and make live with
    // [confirmRecoveryKit].
    _dropPendingEntropy();
    _pendingKit = _drawKit();
    _pool = _Pool(keys, srv, admission.protocol, await keys.keyword(), verified)
      ..wipePending = true;
    _token = session.token;
    _tokenExpiresAt = session.expiresAt;
    await _persistPool();
    await _secrets.delete(_admissionKey);
    await _finishWipe(adapter);
    await _writeOwnMember();
    return _requirePool.membershipOf(_dev.id);
  });

  /// Keeps the completion's reply until the pool is stored, so a crash after
  /// the server spent the kit can resume from it.
  Future<void> _storeAdmission(
    String poolId,
    ({String app, int protocol, List<EpochBlob> wraps}) admission,
  ) => _secrets.write(
    _admissionKey,
    _json({
      'poolId': poolId,
      'app': admission.app,
      'protocol': admission.protocol,
      'wraps': [for (final w in admission.wraps) w.toJson()],
    }),
  );

  /// The stored reply to a recovery's completion for [poolId], or null.
  Future<({String app, int protocol, List<EpochBlob> wraps})?> _storedAdmission(
    String poolId,
  ) async {
    final raw = await _secrets.read(_admissionKey);
    if (raw == null) return null;
    final j = _unjson(raw);
    if (j['poolId'] != poolId) return null;
    return (
      app: j['app']! as String,
      protocol: j['protocol']! as int,
      wraps: [
        for (final w in j['wraps']! as List<Object?>)
          EpochBlob.fromJson(w! as Map<String, Object?>),
      ],
    );
  }

  /// Whether [words] name this pool's current kit. The chain holds the kit id,
  /// so the words are checked against it here, with no server round trip.
  Future<bool> checkRecoveryWords(String words) async {
    final p = _requirePool;
    final Uint8List entropy;
    try {
      entropy = await decodeBip39(words);
    } on FormatException {
      return false;
    }
    final chainKitId = p.folder
        ? (await _readFolderView(_requireFolder, p.keys.poolId)).chain.kitId
        : p.chain.kitId;
    return chainKitId != null &&
        constantTimeEquals(await kitIdOf(entropy), chainKitId);
  }

  /// Vetoes the open recovery of [deviceId]. The device is refused, and the
  /// pool's kit is due for replacement: until [newRecoveryKit] lands, no
  /// recovery starts, and only the owner may replace the kit.
  Future<void> vetoRecovery(String deviceId) => _exclusive(() {
    final p = _requirePool;
    if (p.folder) return _vetoFolderRecovery(deviceId);
    return _call(
      (api, t) => _onHead(
        api,
        p,
        t,
        (head) async => api.recoverCancel(
          p.keys.poolId,
          deviceId,
          t,
          chain: await _entryAfter(
            head,
            p.keys.poolId,
            ChainKind.recoverCancel,
            ChainPayload.recoverCancel(deviceId: deviceId),
          ),
        ),
      ),
    );
  });

  /// Vetoes the open recovery of [deviceId] and makes a replacement kit. Its
  /// words are returned as [newRecoveryKit] does; call [confirmRecoveryKit]
  /// once they are stored.
  Future<RecoveryKit> vetoRecoveryAndReplaceKit(String deviceId) =>
      _exclusive(() async {
        // Checked before the veto: a member's veto would land and then fail.
        await _checkKitOwner(_requirePool);
        await vetoRecovery(deviceId);
        return newRecoveryKit();
      });

  /// The entropy of [words], or [InvalidCodeException] for words that are
  /// not a kit's.
  Future<Uint8List> _entropyOf(String words) async {
    try {
      return await decodeBip39(words);
    } on FormatException catch (e) {
      throw InvalidCodeException(e.message);
    }
  }

  /// The keys of the kit [entropy] names, once [package] opens under it. A
  /// package that does not open is not this kit: the words are wrong.
  Future<_KitKeyRecord> _openKit(Uint8List entropy, Uint8List package) async {
    final ({SignKey sign, KemKey kem}) opened;
    try {
      opened = await openKitPackage(entropy: entropy, package: package);
    } on IntegrityException {
      throw const WrongRecoveryWordsException();
    }
    return (
      entropy: entropy,
      kitId: await kitIdOf(entropy),
      package: package,
      sign: opened.sign,
      box: opened.kem,
      wrapKey: await kitWrapKey(opened.sign.seed),
    );
  }

  /// The kit of [words] as a hosted pool holds it under the words' id. No
  /// package under that id means the words are not this pool's kit.
  Future<_KitKeyRecord> _hostedKit(SyncApi api, String words) async {
    final entropy = await _entropyOf(words);
    final Uint8List package;
    try {
      package = await api.getKit(await kitIdOf(entropy));
    } on SyncApiException catch (e) {
      if (e.code == 'kit_not_found') throw const WrongRecoveryWordsException();
      rethrow;
    }
    return _openKit(entropy, package);
  }

  /// The kit of [words] as a folder pool's chain names it: the package of the
  /// chain's current kit, opened with the words. Words for another kit are
  /// refused before anything is opened.
  Future<_KitKeyRecord> _folderKit(FeedView view, String words) async {
    final entropy = await _entropyOf(words);
    final chain = view.chain;
    final kitId = chain.kitId;
    if (kitId == null ||
        kitId.isEmpty ||
        !constantTimeEquals(kitId, await kitIdOf(entropy))) {
      throw const WrongRecoveryWordsException();
    }
    final package = chain.kitPackage;
    if (package == null) {
      throw const IntegrityException('the chain names a kit with no package');
    }
    return _openKit(entropy, package);
  }

  // ---- member records ----------------------------------------------------

  Future<void> _putMember(String localId, MemberRecord? record) async {
    await _putRecord(
      kMemberCollection,
      localId,
      record == null ? null : _json(record.toJson()),
    );
    if (record == null) {
      _members.remove(localId);
    } else {
      _members[localId] = record;
    }
    await _persistPool();
  }

  /// Keeps a kit the server accepted, before anything else can fail.
  Future<void> _rememberRecovery(_Kit kit) async {
    _recoveryKit = kit;
    _recoveryUnsent = true;
    await _persistPool();
  }

  /// A pending kit the chain names was taken by the server, though this device
  /// may have died before it stored the kit. Its seeds rebuild the kit, so the
  /// chain's kit is stored here rather than refused until someone confirms again.
  Future<void> _adoptTakenKit(_Pool p) async {
    final pending = _pendingKit;
    if (pending == null || p.folder) return;
    final kit = await _kitOf(pending);
    if (!_sameKit(kit, p.chain)) return;
    _recoveryKit = kit;
    _recoveryUnsent = true;
    _dropPendingEntropy();
    await _persistPool();
  }

  /// Stores the sealed record that vouches for the remembered kit.
  Future<void> _sendRecovery() async {
    final k = _recoveryKit!;
    await _putRecord(
      kRecoveryCollection,
      kRecoveryId,
      _json({
        'kitId': b64u(k.kitId),
        'signPub': b64u(k.signPub),
        'boxPub': b64u(k.boxPub),
        'wrapKey': b64u(k.wrapKey),
        'madeBy': _dev.id,
        'madeAtMs': _nowMs,
      }),
    );
    _recoveryUnsent = false;
    await _persistPool();
  }

  Future<void> _putRecord(
    String collection,
    String localId,
    Uint8List? body,
  ) async {
    final p = _requirePool;
    final id = await p.keys.recordId(collection, localId);
    for (var attempt = 0; attempt < 3; attempt++) {
      final data = await sealRecordData(
        keys: p.keys,
        collection: collection,
        localId: localId,
        body: body,
        modifiedMs: _nowMs,
        schema: 0,
        writerDeviceId: _dev.id,
        writerHead: p.chain.head,
        random: _random,
      );
      final baseRev = await _state.rev(id);
      final result = await _call(
        (api, t) => api.pushRecords(
          p.keys.poolId,
          t,
          protocol: p.protocol,
          records: [
            RecordWrite(
              id: id,
              baseRev: baseRev,
              deleted: body == null,
              data: data,
            ),
          ],
        ),
      );
      _checkAccepted({id: baseRev}, result.accepted);
      _raiseRecordSeq(result.accepted);
      if (result.accepted.isNotEmpty) {
        await _state.setRevs({id: result.accepted.first.rev});
        return;
      }
      final conflict = result.conflicts.first;
      _sent({id: baseRev}, conflict.id);
      await _state.setRevs({id: conflict.current?.rev ?? 0});
    }
    throw const KodsyncException('Could not write a reserved record.');
  }

  MemberRecord _ownRecord() {
    final d = _descriptor;
    return MemberRecord(
      name: d.name,
      client: d.client,
      library: d.library,
      protocolMin: d.protocolMin,
      protocolMax: d.protocolMax,
    );
  }

  Future<void> _writeOwnMember() => _putMember(_dev.id, _ownRecord());

  /// Rewrites the own name record when the name or an app version changed.
  Future<void> _refreshOwnMember() async {
    final mine = _members[_dev.id];
    final now = _ownRecord();
    if (mine != null &&
        mine.name == now.name &&
        mine.client == now.client &&
        mine.library == now.library &&
        mine.protocolMin == now.protocolMin &&
        mine.protocolMax == now.protocolMax) {
      return;
    }
    await _writeOwnMember();
  }

  // ---- offers: new device ------------------------------------------------

  /// Opens an offer and returns what the screen shows. A new device does not
  /// know which kind of pool it will join, so the offer goes out on every
  /// route this device has, and the member's pool takes the one it uses:
  ///
  /// - posted on [server], the app's server by default, for a hosted pool;
  /// - served on a listener at this device's network addresses, which the QR
  ///   names, for a folder or peer pool whose member reaches this device.
  ///   Only when the constructor got a deviceFolder or an openFolder: an app
  ///   with hosted pools alone opens no port;
  /// - written into each of the constructor's joinFolders, for a folder pool
  ///   kept there.
  ///
  /// A route that fails is left out, so an unreachable server still leaves
  /// the others. Throws the server's error only when no route works.
  Future<JoinOffer> openOffer({required SyncAdapter adapter, Uri? server}) =>
      _exclusive(() async {
        final srv = server ?? config.server;
        checkServer(srv);
        final secret = randomBytes(_random, kOfferSecretBytes);
        final keys = await OfferKeys.fromSecret(config.appId, secret);
        final eph = KemKey.fromSeed(drawKemSeed(_random));
        final p = _pool;
        final nonce = randomBytes(_random, kOfferNonceBytes);
        final hello = Hello(
          app: config.appId,
          device: _descriptor,
          ephPub: eph.publicKey,
          poolId: p?.keys.poolId,
          poolKeyword: p?.keyword,
          hasData: await runAppCallback(() => adapter.hasData()),
          createdAtMs: _nowMs,
          commit: await offerCommit(nonce),
        );
        // One sealed hello for every route: both sides hash it into the digits.
        final helloBlob = await sealHello(
          keys: keys,
          hello: hello,
          random: _random,
        );
        final routes = <OfferRoute>[];
        final owner = b64u(randomBytes(_random, kKeyBytes));
        // The server post and the direct listener start together, so a server
        // that hangs delays the code by one wait at most.
        final posting = _apiFor(srv)
            .putOffer(
              keys.offerId,
              app: config.appId,
              hello: helloBlob,
              owner: owner,
            )
            .then<Object>(
              (at) => at,
              onError: (Object e, StackTrace st) => (e, st),
            );
        final mailbox = MemoryFolderStore();
        // Only a device that can hold a peer or folder pool listens: a
        // hosted-only app opens no port and raises no local network prompt.
        final direct = _deviceFolder != null || _openFolder != null;
        final peer = direct
            ? await _startPeerOffer(keys, helloBlob, mailbox, srv)
            : null;
        if (peer != null) routes.add(PeerRoute(mailbox));
        var expiresAt = _clock().add(kInviteWindow);
        Object? serverError;
        StackTrace? serverStack;
        switch (await posting) {
          case final int at:
            routes.add(ServerRoute(srv, owner));
            // A server offer is waited on for at most [_offerLifetime],
            // whatever later expiry the server reports.
            final posted = DateTime.fromMillisecondsSinceEpoch(at * 1000);
            final capped = _clock().add(_offerLifetime);
            if (routes.length == 1) {
              expiresAt = posted.isBefore(capped) ? posted : capped;
            }
          case (final Object e, final StackTrace st):
            serverError = e;
            serverStack = st;
        }
        for (final descriptor in _joinFolders) {
          try {
            final folder = await _openSharedFolder(descriptor);
            await writeFolderHello(
              folder: folder.store,
              keys: keys,
              blob: helloBlob,
            );
            routes.add(FolderRoute(folder, descriptor));
            expiresAt = _clock().add(kInviteWindow);
          } on Object {
            // A folder this device cannot reach now carries no offer; the
            // other routes still do.
          }
        }
        if (routes.isEmpty) {
          Error.throwWithStackTrace(serverError!, serverStack!);
        }
        return JoinOffer(
          qrText: buildQrText(
            app: config.appId,
            secret: secret,
            server: srv,
            defaultServer: config.server,
            endpoints: peer?.endpoints ?? const [],
            fingerprint: peer?.fingerprint,
          ),
          offerId: keys.offerId,
          expiresAt: expiresAt,
          keys: keys,
          ephemeral: eph,
          helloBlob: helloBlob,
          nonce: nonce,
          routes: routes,
        );
      });

  /// Withdraws a [JoinOffer] this device opened, so the QR code stops working.
  /// Every route is tried; the first failure is thrown after the others ran.
  Future<void> cancelOffer(JoinOffer offer) => _exclusive(() async {
    Object? failure;
    StackTrace? stack;
    for (final route in offer.routes.toList()) {
      try {
        await _withdrawRoute(offer, route);
      } on Object catch (e, st) {
        failure ??= e;
        stack ??= st;
      }
    }
    if (failure != null) Error.throwWithStackTrace(failure, stack!);
  });

  /// Ends one route of [offer] and removes it from the offer.
  Future<void> _withdrawRoute(JoinOffer offer, OfferRoute route) async {
    offer.routes.remove(route);
    switch (route) {
      case ServerRoute(:final server, :final owner):
        try {
          await _apiFor(server).deleteOffer(offer.offerId, owner);
        } on SyncApiException catch (e) {
          if (e.code != 'offer_gone') rethrow;
        }
      case FolderRoute(:final folder):
        await deleteFolderOffer(folder: folder.store, keys: offer.keys);
      case PeerRoute():
        await _endPeerOffer(offer.offerId, removeFiles: true);
    }
  }

  /// The whole new-device side of a join in one call: opens the offer, hands
  /// the QR text to [showQr], and once a member answered passes the six
  /// digits to [confirmDigits]. It shows them and returns whether the person
  /// says the other device shows the same six digits. The person confirms on
  /// both devices: the member sends the pool's keys only after its own
  /// confirmation, and this device accepts them only after this one. A device
  /// that answered the QR in the member's place shows other digits, or none.
  ///
  /// The new device never picks a mode: the member's pool decides it, as
  /// [openOffer] says.
  ///
  /// [showQr] must keep the code on screen until [confirmDigits] is called.
  /// False from [confirmDigits], a cancel through [cancelled], or an offer that
  /// expires unanswered or unconfirmed cancels the offer and returns null. Any
  /// error cancels the offer and is rethrown, so a failed pairing never joins
  /// and the offer cannot be reused.
  ///
  /// Returns the new membership. Use [openOffer] and [acceptWelcome] directly
  /// to show the welcome's keyword or to choose [deleteOldPoolIfLast].
  Future<PoolMembership?> joinPool({
    required SyncAdapter adapter,
    required FutureOr<void> Function(String qrText) showQr,
    required FutureOr<bool> Function(String digits) confirmDigits,
    Uri? server,
    bool Function()? cancelled,
  }) async {
    final offer = await openOffer(adapter: adapter, server: server);
    try {
      await showQr(offer.qrText);
      var refused = false;
      final welcome = await waitForWelcome(
        offer,
        cancelled: () => refused || (cancelled?.call() ?? false),
        onDigits: (digits) async => refused = !await confirmDigits(digits),
      );
      if (welcome == null || refused) {
        await cancelOffer(offer);
        return null;
      }
      await acceptWelcome(welcome, digits: offer.digits!, adapter: adapter);
      await _endPeerOffer(offer.offerId);
      return pool;
    } catch (_) {
      // The original error matters more than a failed cleanup.
      try {
        await cancelOffer(offer);
      } catch (_) {}
      rethrow;
    }
  }

  /// Polls every 2 seconds until the offer expires. Null on cancel or expiry.
  ///
  /// Once a member answered, this device reveals its nonce and passes the
  /// digits to [onDigits]: show them at once. The member compares them with
  /// its own screen and only then sends the welcome, so no key leaves the
  /// member before the person checked both screens.
  ///
  /// The first answer on any route fixes the route; the others close. Until
  /// then a route that fails is skipped while another one reads, so a server
  /// that goes down leaves a direct join running. When every route fails in
  /// one round, the first error is thrown.
  Future<IncomingWelcome?> waitForWelcome(
    JoinOffer offer, {
    bool Function()? cancelled,
    FutureOr<void> Function(String digits)? onDigits,
  }) async {
    var reported = false;
    while (true) {
      if (cancelled?.call() ?? false) return null;
      if (!_clock().isBefore(offer.expiresAt)) {
        // A folder keeps the offer's files until deleted, so the opener clears
        // them, and the listener stops with the offer.
        for (final route in offer.routes.toList()) {
          try {
            await _withdrawRoute(offer, route);
          } on Object {
            // An offer past its end answers nobody, withdrawn or not.
          }
        }
        return null;
      }
      try {
        if (offer.digits == null) {
          final found = await _firstAnswer(offer);
          if (found == null && offer.routes.isEmpty) return null;
          if (found != null) {
            offer.digits = await _reveal(offer, found.route, found.answer);
          }
        }
        final digits = offer.digits;
        if (digits != null && !reported) {
          reported = true;
          await onDigits?.call(digits);
        }
        if (digits != null) {
          final blob = await _routeWelcome(offer, offer.route!);
          if (blob != null) return await _openWelcome(offer, blob, digits);
        }
      } on SyncApiException catch (e) {
        if (e.code == 'offer_gone') return null;
        rethrow;
      }
      await _sleep(_pollEvery);
    }
  }

  /// The first answer any route holds, in the order the routes were opened.
  /// A server route whose offer is gone is dropped. Errors of a route are
  /// skipped when another route read this round; otherwise the first is
  /// thrown.
  Future<({OfferRoute route, Uint8List answer})?> _firstAnswer(
    JoinOffer offer,
  ) async {
    Object? failure;
    StackTrace? stack;
    var read = false;
    for (final route in offer.routes.toList()) {
      try {
        final answer = await _routeAnswer(offer, route);
        read = true;
        if (answer != null) return (route: route, answer: answer);
      } on SyncApiException catch (e, st) {
        if (e.code == 'offer_gone') {
          offer.routes.remove(route);
          read = true;
          continue;
        }
        failure ??= e;
        stack ??= st;
      } on Object catch (e, st) {
        failure ??= e;
        stack ??= st;
      }
    }
    if (!read && failure != null) Error.throwWithStackTrace(failure, stack!);
    return null;
  }

  Future<Uint8List?> _routeAnswer(JoinOffer offer, OfferRoute route) async {
    switch (route) {
      case ServerRoute(:final server):
        return (await _apiFor(server).getOffer(offer.offerId)).answer;
      case FolderRoute(:final folder):
        return readFolderAnswer(folder: folder.store, keys: offer.keys);
      case PeerRoute(:final mailbox):
        final answer = await readFolderAnswer(
          folder: mailbox,
          keys: offer.keys,
        );
        if (answer == null) _throwPeerOfferFailure(offer.offerId);
        return answer;
    }
  }

  Future<Uint8List?> _routeWelcome(JoinOffer offer, OfferRoute route) async {
    switch (route) {
      case ServerRoute(:final server, :final owner):
        return (await _apiFor(server).getWelcome(offer.offerId, owner)).welcome;
      case FolderRoute(:final folder):
        return readFolderWelcome(folder: folder.store, keys: offer.keys);
      case PeerRoute(:final mailbox):
        final welcome = await readFolderWelcome(
          folder: mailbox,
          keys: offer.keys,
        );
        if (welcome == null) _throwPeerOfferFailure(offer.offerId);
        return welcome;
    }
  }

  /// Opens the member's answer, reveals this device's nonce once, and returns
  /// the digits. The nonce was committed in the hello before the answer
  /// existed, and the answer is fixed before the nonce is shown, so neither
  /// side can fit its value to the other's. The answer's route becomes the
  /// offer's, and the other routes close: only the member that answered can
  /// complete this join.
  Future<String> _reveal(
    JoinOffer offer,
    OfferRoute route,
    Uint8List answer,
  ) async {
    offer.answerFrom = await openAnswer(
      keys: offer.keys,
      app: config.appId,
      blob: answer,
    );
    offer.route = route;
    // Kept on the offer: a retry after a lost response sends the same bytes,
    // which the server, or the folder, takes again.
    final reveal = offer.reveal ??= await sealReveal(
      keys: offer.keys,
      app: config.appId,
      nonce: offer.nonce,
      random: _random,
    );
    switch (route) {
      case ServerRoute(:final server, :final owner):
        await _apiFor(server).putReveal(offer.offerId, owner, reveal);
      case FolderRoute(:final folder):
        await writeOnceOrSame(folder.store, revealPath(offer.offerId), reveal);
      case PeerRoute(:final mailbox):
        await writeOnceOrSame(mailbox, revealPath(offer.offerId), reveal);
    }
    for (final other in offer.routes.toList()) {
      if (identical(other, route)) continue;
      try {
        await _withdrawRoute(offer, other);
      } on Object {
        // A route left open lapses with the offer; this join no longer reads it.
      }
    }
    return offerDigits(
      keys: offer.keys,
      hello: offer.helloBlob,
      answer: answer,
      nonce: offer.nonce,
    );
  }

  Future<IncomingWelcome> _openWelcome(
    JoinOffer offer,
    Uint8List blob,
    String digits,
  ) async {
    final welcome = await openWelcome(
      keys: offer.keys,
      app: config.appId,
      deviceId: _dev.id,
      ephemeral: offer.ephemeral,
      blob: blob,
    );
    // The person confirmed digits that cover the answer, and the answer names
    // the pool and member that welcome. A welcome from anyone else, such as
    // another holder of the QR racing the member, is refused.
    final from = offer.answerFrom;
    if (from == null ||
        welcome.poolId != from.poolId ||
        welcome.invitedById != from.memberId) {
      throw const IntegrityException(
        'the welcome does not come from the member that answered',
      );
    }
    // The epoch keys and their chain bindings are checked in acceptWelcome,
    // where the chain is read. Here only the shape is checked.
    if (!welcome.epochs.containsKey(welcome.currentEpoch)) {
      throw const IntegrityException('welcome epochs are incomplete');
    }
    // A server carries only hosted pools, a shared folder only its own pool,
    // and a direct session any pool kept in folders.
    final route = offer.route!;
    final fits = switch (route) {
      ServerRoute() => welcome.folder == null,
      FolderRoute() => welcome.folder != null && !welcome.peer,
      PeerRoute() => welcome.folder != null,
    };
    if (!fits) {
      throw const IntegrityException('welcome is for another kind of pool');
    }
    Uint8List? naming;
    for (final e in welcome.epochs.values) {
      naming = _commonNaming(naming, e.naming);
    }
    final keys = PoolKeys(
      app: config.appId,
      poolId: welcome.poolId,
      naming: naming!,
      epochs: {for (final e in welcome.epochs.entries) e.key: e.value.key},
      auths: {for (final e in welcome.epochs.entries) e.key: e.value.auth},
    );
    if (await keys.keyword() != welcome.keyword) {
      throw const IntegrityException('keyword does not match the keys');
    }
    Uri? server;
    FolderMode? folder;
    var routes = const <PoolRoute>[];
    var standIns = const <PoolRoute, PoolRoute>{};
    switch (route) {
      case ServerRoute():
        try {
          server = Uri.parse(welcome.server);
          checkServer(server);
        } on Object {
          throw const IntegrityException(
            'welcome names a server that is not allowed',
          );
        }
      case FolderRoute():
        // This device keeps reaching the folder the way it found the offer.
        routes = _welcomeRoutes(welcome);
        standIns = _standIns(routes, route.descriptor);
        folder = await _poolFolder(welcome.poolId, routes, standIns: standIns);
      case PeerRoute():
        routes = _welcomeRoutes(welcome);
        folder = await _poolFolder(welcome.poolId, routes);
        if (welcome.peer) {
          await _movePeerOfferFiles(offer.offerId, route.mailbox, folder.store);
        }
    }
    final Compatibility compatibility;
    if (_pool?.keys.poolId == welcome.poolId) {
      compatibility = Compatibility.alreadyMember;
    } else if (welcome.protocol > kProtocolMax) {
      compatibility = Compatibility.deviceTooOld;
    } else if (welcome.protocol < kProtocolMin) {
      compatibility = Compatibility.deviceTooNew;
    } else {
      compatibility = Compatibility.ok;
    }
    return IncomingWelcome(
      welcome: welcome,
      server: server,
      replacesPoolKeyword: _pool?.keyword,
      compatibility: compatibility,
      digits: digits,
      folder: folder,
      routes: routes,
      standIns: standIns,
    );
  }

  /// The routes [welcome] names. A 1.1 member's welcome names one folder or
  /// the peer flag instead.
  List<PoolRoute> _welcomeRoutes(Welcome welcome) => welcome.routes.isNotEmpty
      ? welcome.routes
      : welcome.peer
      ? const [PoolRoute.peers()]
      : [PoolRoute.folder(welcome.folder!)];

  /// This device's own way to a listed folder: the joinFolders descriptor it
  /// found the offer through, which may carry its own login. It stands in for
  /// the pool's one folder route; with several folders listed, or the folder
  /// named as this device reached it, nothing stands in.
  Map<PoolRoute, PoolRoute> _standIns(
    List<PoolRoute> listed,
    Map<String, Object?> reachedBy,
  ) {
    final own = PoolRoute.folder(reachedBy);
    final folders = listed.whereType<FolderPoolRoute>().toList();
    if (folders.length != 1 || listed.contains(own)) return const {};
    return {folders.single: own};
  }

  /// Runs the four ordered steps: activate the new session, leave the old
  /// pool, wipe local data and state, then write the member record and pull.
  /// A failure before the wipe leaves the old pool and data in place.
  ///
  /// [digits] is what the person read off the screen as matching the
  /// member's. Nothing is accepted without it, so a welcome from someone who
  /// answered the QR first cannot be taken silently.
  Future<void> acceptWelcome(
    IncomingWelcome welcome, {
    required String digits,
    required SyncAdapter adapter,
    bool deleteOldPoolIfLast = false,
  }) => _exclusive(() async {
    // Six digits give about 20 bits, so a second guess at the same offer would
    // be a real chance to pass. One try per offer; a new offer is a new join.
    final offer = [
      welcome.server,
      welcome.welcome.poolId,
      welcome.welcome.deviceId,
      welcome.welcome.invitedAtMs,
    ].join('|');
    if (_refusedOffers.contains(offer) ||
        digits.replaceAll(' ', '') != welcome.digits.replaceAll(' ', '')) {
      _refusedOffers.add(offer);
      throw const DigitsMismatchException();
    }
    if (welcome.compatibility == Compatibility.alreadyMember) {
      throw const AlreadyInPoolException();
    }
    if (welcome.compatibility != Compatibility.ok) {
      throw IncompatibleProtocolException(
        poolProtocol: welcome.protocol,
        deviceMin: kProtocolMin,
        deviceMax: kProtocolMax,
      );
    }
    final folder = welcome.folder;
    if (folder != null) {
      return _acceptFolderWelcome(welcome, folder, adapter: adapter);
    }
    final server = welcome.server!;
    final w = welcome.welcome;
    final grant = await _openSession(server, w.poolId);
    final api = _apiFor(server);
    final token = grant.session.token;
    // The welcome is believed only as far as the chain it names. Its head must
    // be on the chain, the inviter must have been a member there, and that
    // entry must have admitted this device with its keys.
    final atWelcome = await _readChain(
      api,
      token,
      ChainState.empty(
        app: config.appId,
        poolId: w.poolId,
        recoveryMinWait: kRecoveryMinWait,
      ),
      upTo: w.chainSeq,
    );
    if (!constantTimeEquals(atWelcome.head.hash, w.chainHash)) {
      throw const IntegrityException('the welcome names another chain entry');
    }
    if (!atWelcome.isActive(w.invitedById)) {
      throw const IntegrityException(
        'the inviter was not a member when it welcomed this device',
      );
    }
    final admitted = atWelcome.devices[_dev.id];
    if (admitted == null ||
        !admitted.active ||
        !_descriptor.sameKeys(admitted.signPub, admitted.boxPub)) {
      throw const IntegrityException(
        'the welcome head does not admit this device',
      );
    }
    final chain = await _readChain(api, token, atWelcome);
    final held = <int, Uint8List>{};
    final auths = <int, Uint8List>{};
    Uint8List? naming;
    for (final e in w.epochs.keys.toList()..sort()) {
      await acceptEpoch(
        app: config.appId,
        poolId: w.poolId,
        held: held,
        wrap: w.epochs[e]!,
        binding: chain.epochs[e],
      );
      auths[e] = w.epochs[e]!.auth;
      naming = _commonNaming(naming, w.epochs[e]!.naming);
    }
    // The epoch the welcome names must be the one the chain had at its head:
    // a welcome that names an older epoch would seat this device on keys the
    // chain has moved past.
    if (w.currentEpoch != atWelcome.currentEpoch) {
      throw const IntegrityException(
        'the welcome names another epoch than its chain entry',
      );
    }
    if (naming == null || !held.containsKey(atWelcome.currentEpoch)) {
      throw const IntegrityException('welcome epochs are incomplete');
    }
    // A key the chain carries wins. Hosted chains carry none: there the
    // inviter's pinned key, sealed in the welcome, is the only source.
    final newPool = _Pool(
      PoolKeys(
        app: config.appId,
        poolId: w.poolId,
        naming: naming,
        epochs: held,
        auths: auths,
      ),
      server,
      chain.protocol,
      w.keyword,
      chain,
    );

    final old = _pool;
    if (old != null) {
      try {
        await _leaveRemote(deleteIfLast: deleteOldPoolIfLast);
      } on DeviceRemovedException {
        // The old pool already dropped this device; nothing left to leave.
      } on OwnerTransferFirstException {
        // Refused before the old pool is touched. Undoing the join here would
        // burn this device's id in the new pool; a retry after the transfer
        // finishes the switch.
        rethrow;
      } on Object {
        try {
          await _onHead(
            api,
            newPool,
            token,
            (head) async => api.removeDevice(
              w.poolId,
              _dev.id,
              token,
              chain: await _entryAfter(
                head,
                w.poolId,
                ChainKind.remove,
                ChainPayload.remove(deviceId: _dev.id),
              ),
            ),
          );
        } on Object {
          // Best effort: the invite also expires on its own.
        }
        rethrow;
      }
    }

    // One stored body holds the pool, its members and its kit, so the switch
    // to the new pool clears the old members and kit in the same write. A
    // crash before it keeps the old pool whole; after it, the new one.
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    _dropPendingEntropy();
    _pool = newPool..wipePending = true;
    _token = grant.session.token;
    _tokenExpiresAt = grant.session.expiresAt;
    await _persistPool();
    await _finishWipe(adapter);
    await _pull(adapter);
    await _refreshOwnMember();
    // The join is already stored and the owner's add is on the chain. A failed
    // ack is left for the next sync, whose re-seal posts it; failing here would
    // report a join that happened as failed.
    try {
      await _ackOwnEpoch();
    } on DeviceRemovedException {
      rethrow;
    } on Object {
      // Retried by the next sync.
    }
  });

  /// Posts this device's signed ack of the current epoch. The owner keeps it as
  /// proof of join, so a device that then goes quiet is not lapsed.
  Future<void> _ackOwnEpoch() async {
    final p = _requirePool;
    final target = p.keys.currentEpoch;
    final signature = await wireSign(
      _dev.sign,
      epochAckMessage(p.keys.app, p.keys.poolId, _dev.id, target),
    );
    await _call(
      (api, t) => api.ackEpoch(p.keys.poolId, t, target, signature: signature),
    );
    if (p.ackedEpoch < target) p.ackedEpoch = target;
    await _persistPool();
  }

  /// Leaves the current pool on the server, tombstoning this device's member
  /// record first. Local keys and state stay until the caller drops them.
  Future<void> _leaveRemote({required bool deleteIfLast}) async {
    final p = _requirePool;
    await _call((api, t) => _adoptChain(api, p, t));
    final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    // "Last" is read from the verified chain: the server's device list is not
    // proof that no other device is still in the pool.
    final last = p.chain.activeDeviceIds.every((id) => id == _dev.id);
    if (deleteIfLast && last) {
      await _deletePoolRemote(p.keys.poolId);
      return;
    }
    // Checked before the member record is tombstoned, so a refused leave
    // leaves no trace. The server enforces the same rule.
    if (info.ownerId == _dev.id && info.devices.any((d) => d.id != _dev.id)) {
      throw const OwnerTransferFirstException();
    }
    try {
      await _putMember(_dev.id, null);
    } on KodsyncException {
      // The record is cosmetic once the server drops the device.
    }
    await _removeRemote(p, _dev.id);
  }

  /// A signature over a fresh challenge, which the server wants on top of the
  /// token before it deletes a pool.
  Future<Proof> _deleteProof(SyncApi api, String poolId) async {
    final ch = await api.challenge();
    final message = challengeMessage(
      purpose: 'delete-pool',
      app: config.appId,
      challenge: ch.challenge,
      poolId: poolId,
      deviceId: _dev.id,
    );
    return Proof(ch.challenge, await wireSign(_dev.sign, message));
  }

  Future<void> _deletePoolRemote(String poolId) => _call(
    (api, t) async =>
        api.deletePool(poolId, t, await _deleteProof(api, poolId)),
  );

  Future<void> _removeRemote(_Pool p, String deviceId) => _call(
    (api, t) => _onHead(
      api,
      p,
      t,
      (head) async => api.removeDevice(
        p.keys.poolId,
        deviceId,
        t,
        chain: await _entryAfter(
          head,
          p.keys.poolId,
          ChainKind.remove,
          ChainPayload.remove(deviceId: deviceId),
        ),
      ),
    ),
  );

  // ---- offers: existing member -------------------------------------------

  /// Reads the QR text a joining device shows and says who is asking. This
  /// pool's mode picks the route: a hosted pool reads the offer from its
  /// server, a folder pool from its folder when the new device wrote it
  /// there, and otherwise a folder or peer pool dials the new device at the
  /// addresses the QR names. Throws [InvalidCodeException],
  /// [OfferExpiredException], [OfferTakenException] or
  /// [DeviceUnreachableException].
  Future<OfferPreview> readOffer(String qrText) async {
    final p = _requirePool;
    final qr = parseQrText(qrText.trim(), expectedApp: config.appId);
    final keys = await OfferKeys.fromSecret(config.appId, qr.secret);
    if (p.folder) {
      // A hello the new device wrote into this pool's own folder needs no
      // network path between the two.
      final inFolder =
          !p.peer &&
          ((await _requireFolder.store.read(helloPath(keys.offerId)))
                  ?.isNotEmpty ??
              false);
      final fingerprint = qr.fingerprint;
      if (inFolder || (!p.peer && fingerprint == null)) {
        return _readFolderOffer(keys);
      }
      if (fingerprint == null) throw const DeviceUnreachableException();
      return _readPeerOffer(keys, qr.endpoints, fingerprint, p.server);
    }
    final server = qr.server ?? config.server;
    // Checked before any request: the QR names the server, so a request to
    // another origin would show this device's address to it.
    if (originOf(server) != originOf(p.server)) {
      throw const InvalidCodeException('This offer cannot join this pool.');
    }
    final OfferInfo info;
    try {
      info = await _apiFor(server).getOffer(keys.offerId);
    } on SyncApiException catch (e) {
      if (e.code == 'offer_gone') throw const OfferExpiredException();
      rethrow;
    }
    // Another member's answer took the offer: only it may welcome the device.
    if (info.state != 'waiting' || info.answer != null) {
      throw const OfferTakenException();
    }
    final hello = await _openOfferHello(keys, info.hello);
    return OfferPreview(
      hello: hello,
      helloBlob: info.hello,
      keys: keys,
      offerServer: server,
      folder: false,
      currentPoolKeyword: hello.poolKeyword,
      currentPoolIsThisPool: hello.poolId == p.keys.poolId,
      compatibility: _offerCompatibility(hello, p, server: server),
    );
  }

  Future<Hello> _openOfferHello(OfferKeys keys, Uint8List blob) async {
    try {
      return await openHello(keys: keys, app: config.appId, blob: blob);
    } on IntegrityException {
      throw const InvalidCodeException();
    } on FormatException {
      throw const InvalidCodeException();
    }
  }

  /// Whether this pool can take the device that sent [hello]. A folder pool
  /// has no server, so [server] is null there.
  Compatibility _offerCompatibility(Hello hello, _Pool p, {Uri? server}) {
    if (hello.app != config.appId) return Compatibility.appMismatch;
    if (hello.poolId == p.keys.poolId) return Compatibility.alreadyMember;
    if (server != null && originOf(server) != originOf(p.server)) {
      return Compatibility.differentServer;
    }
    if (p.protocol > hello.device.protocolMax) {
      return Compatibility.deviceTooOld;
    }
    if (p.protocol < hello.device.protocolMin) {
      return Compatibility.deviceTooNew;
    }
    return Compatibility.ok;
  }

  /// Answers the offer: checks the new device can join, then posts this
  /// member's answer. No key leaves this device here. Call
  /// [confirmationDigits] next, show the digits, and call [admitDevice] only
  /// once the person confirmed both screens show the same digits.
  Future<OfferApproval> approveOffer(OfferPreview preview) async {
    final p = _requirePool;
    switch (preview.compatibility) {
      case Compatibility.ok:
        break;
      case Compatibility.alreadyMember:
        throw const AlreadyInPoolException();
      case Compatibility.deviceTooOld:
      case Compatibility.deviceTooNew:
        throw IncompatibleProtocolException(
          poolProtocol: p.protocol,
          deviceMin: preview.protocolMin,
          deviceMax: preview.protocolMax,
        );
      case Compatibility.differentServer:
      case Compatibility.appMismatch:
        throw const InvalidCodeException('This offer cannot join this pool.');
    }
    if (preview.folder) return _answerFolderOffer(preview);
    final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    final hello = preview.hello;
    // A hello may claim the id of a device already here with other keys.
    for (final d in info.devices) {
      if (d.id != hello.device.id) continue;
      if (!hello.device.sameKeys(d.signPub, d.boxPub)) {
        throw const ImpostorOfferException();
      }
      if (d.status == 'active') throw const AlreadyInPoolException();
    }
    // Kept on the preview: a retry after a lost response sends the same bytes,
    // which the server takes again.
    final answer = preview.answer ??= await sealAnswer(
      keys: preview.keys,
      app: config.appId,
      poolId: p.keys.poolId,
      memberId: _dev.id,
      random: _random,
    );
    try {
      await _call(
        (api, t) =>
            api.putAnswer(p.keys.poolId, preview.keys.offerId, t, answer),
      );
    } on SyncApiException catch (e) {
      switch (e.code) {
        case 'offer_taken':
          throw const OfferTakenException();
        case 'offer_gone':
          throw const OfferExpiredException();
      }
      rethrow;
    }
    return OfferApproval(preview: preview, answer: answer);
  }

  /// Waits for the new device's reveal, checks it against the commitment in
  /// its hello, and returns the digits both screens show. The person checks
  /// they match; then call [admitDevice].
  Future<String> confirmationDigits(OfferApproval approval) async {
    final digits = approval.preview.folder
        ? await _confirmFolderDigits(approval)
        : await _confirmHostedDigits(approval);
    _confirmedDigits[approval] = digits;
    return digits;
  }

  Future<String> _confirmHostedDigits(OfferApproval approval) async {
    final preview = approval.preview;
    final api = _apiFor(preview.offerServer!);
    final until = _clock().add(_offerLifetime);
    while (true) {
      if (!_clock().isBefore(until)) throw const OfferExpiredException();
      final OfferInfo info;
      try {
        info = await api.getOffer(preview.keys.offerId);
      } on SyncApiException catch (e) {
        if (e.code == 'offer_gone') throw const OfferExpiredException();
        rethrow;
      }
      final reveal = info.reveal;
      if (reveal != null) {
        final nonce = await openReveal(
          keys: preview.keys,
          app: config.appId,
          blob: reveal,
          commit: preview.hello.commit,
        );
        return offerDigits(
          keys: preview.keys,
          hello: preview.helloBlob,
          answer: approval.answer,
          nonce: nonce,
        );
      }
      await _sleep(_pollEvery);
    }
  }

  /// Sends the pool's keys to the new device: writes its member record,
  /// seals the welcome and posts it. Call it only after the person confirmed
  /// that the digits from [confirmationDigits] match the new device's screen;
  /// before that the device may be someone who relayed the code.
  Future<void> admitDevice(OfferApproval approval) async {
    if (_confirmedDigits[approval] == null) {
      throw StateError(
        'Call confirmationDigits and have the person compare the digits first.',
      );
    }
    final preview = approval.preview;
    if (preview.folder) {
      await _admitFolderDevice(approval);
      await _servePeerSnapshot(preview);
      return;
    }
    final p = _requirePool;
    final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    // A welcome must carry every epoch, or the new device could never read
    // records sealed under the ones it missed.
    if (info.currentEpoch > p.keys.currentEpoch) await _fetchWraps();
    final hello = preview.hello;
    // A hello may claim the id of a device already here with other keys.
    // Approving it would replace that device's member record before the
    // server refused, leaving the real device unverified.
    for (final d in info.devices) {
      if (d.id != hello.device.id) continue;
      if (!hello.device.sameKeys(d.signPub, d.boxPub)) {
        throw const ImpostorOfferException();
      }
      if (d.status == 'active') throw const AlreadyInPoolException();
    }
    Future<void> post() => _call(
      (api, t) => _onHead(api, p, t, (head) async {
        // A welcome sealed under an older key would seat the joiner on it, so
        // this device waits for the wrap of the chain's epoch.
        final epoch = p.chain.currentEpoch;
        if (p.keys.currentEpoch < epoch) {
          throw const KodsyncException(
            'This device has not received the current epoch key. Sync, then approve again.',
          );
        }
        final entry = await _entryAfter(
          head,
          p.keys.poolId,
          ChainKind.add,
          ChainPayload.add(
            deviceId: hello.device.id,
            signPub: hello.device.signPub,
            boxPub: hello.device.boxPub,
          ),
        );
        // The welcome names the head after this add, so the joiner can check
        // that its own admission and the inviter's membership are on the chain.
        final welcomeBlob = await sealWelcome(
          keys: preview.keys,
          welcome: Welcome(
            app: config.appId,
            server: originOf(p.server),
            poolId: p.keys.poolId,
            protocol: p.protocol,
            keyword: p.keyword,
            currentEpoch: epoch,
            epochs: await _epochKeys(p.keys, p.chain),
            deviceId: hello.device.id,
            invitedById: _dev.id,
            invitedByName: config.deviceName,
            invitedAtMs: _nowMs,
            chainSeq: head.nextSeq,
            chainHash: await sha512(entry),
          ),
          newDeviceEphPub: hello.ephPub,
          random: _random,
        );
        await api.postWelcome(
          p.keys.poolId,
          preview.keys.offerId,
          t,
          device: _deviceIn(hello.device),
          welcome: welcomeBlob,
          epoch: epoch,
          chain: entry,
        );
      }),
    );

    try {
      try {
        await post();
      } on SyncApiException catch (e) {
        // Another member rotated while this one waited: take the new key and
        // seal again, once.
        if (e.code != 'epoch_conflict') rethrow;
        await _fetchWraps();
        await post();
      }
    } on SyncApiException catch (e) {
      switch (e.code) {
        // A welcome this device posted before, whose response was lost, makes
        // the retry find the offer taken. The device listed with the hello's
        // keys shows the admission landed.
        case 'offer_taken' when await _listsDevice(p, hello.device):
          break;
        case 'offer_taken':
          throw const OfferTakenException();
        case 'offer_gone':
          throw const OfferExpiredException();
        case 'protocol_mismatch':
          throw IncompatibleProtocolException(
            poolProtocol: e.details['poolProtocol'] as int?,
            deviceMin: preview.protocolMin,
            deviceMax: preview.protocolMax,
          );
        default:
          rethrow;
      }
    }
    try {
      await _putMember(
        hello.device.id,
        MemberRecord(
          name: hello.device.name,
          client: hello.device.client,
          library: hello.device.library,
          protocolMin: hello.device.protocolMin,
          protocolMax: hello.device.protocolMax,
        ),
      );
    } on KodsyncException {
      // Cosmetic: the device is a member already; the name lands on a later sync.
    }
  }

  /// Whether the server lists [device] in the pool with the keys its hello
  /// carried, invited or active.
  Future<bool> _listsDevice(_Pool p, DeviceDescriptor device) async {
    final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    return info.devices.any(
      (d) =>
          d.id == device.id &&
          device.sameKeys(d.signPub, d.boxPub) &&
          (d.status == 'invited' || d.status == 'active'),
    );
  }

  /// The member side of a join in one call: reads and answers the scanned
  /// [qrText], passes the six digits to [confirmDigits], and sends the pool's
  /// keys only when it returns true, then waits for the new device to join.
  /// [confirmDigits] shows the digits and returns whether the person said they
  /// match the new device's screen.
  ///
  /// True once the device is active. False when the person refused the
  /// digits, on cancel, expiry, or when the server drops the device, as
  /// [waitForJoin] reports. [readOffer] and [approveOffer] errors, such as
  /// [OfferExpiredException], [OfferTakenException] and
  /// [AlreadyInPoolException], are not caught.
  Future<bool> addDevice(
    String qrText, {
    required FutureOr<bool> Function(String digits) confirmDigits,
    bool Function()? cancelled,
  }) async {
    final preview = await readOffer(qrText);
    final approval = await approveOffer(preview);
    if (!await confirmDigits(await confirmationDigits(approval))) return false;
    await admitDevice(approval);
    return waitForJoin(preview, cancelled: cancelled);
  }

  /// Polls until the invited device is active. False on cancel, expiry or
  /// when the server no longer lists the device.
  Future<bool> waitForJoin(
    OfferPreview preview, {
    bool Function()? cancelled,
  }) async {
    if (preview.folder) {
      return _waitForFolderJoin(preview, cancelled: cancelled);
    }
    final p = _requirePool;
    final deadline = _clock().add(kInviteWindow);
    while (true) {
      if (cancelled?.call() ?? false) return false;
      if (_clock().isAfter(deadline)) return false;
      final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
      final matches = info.devices.where((d) => d.id == preview.deviceId);
      if (matches.isEmpty) return false;
      if (matches.first.status == 'active') return true;
      await _sleep(_pollEvery);
    }
  }

  // ---- pool management ---------------------------------------------------

  /// Unknown age (no receipt time) is not flagged: nothing says the kit is old.
  bool _recoveryKitOld(_Pool p) {
    final setAt = p.chain.kitReceivedAt;
    if (setAt == null) return false;
    final ageSecs = _clock().millisecondsSinceEpoch ~/ 1000 - setAt;
    return ageSecs > kRecoveryKitMaxAge.inSeconds;
  }

  /// The pool's state as this device has verified it. Reads the server once
  /// and advances the verified chain, so it never shows an older head than a
  /// sync already stored. Throws [NotInPoolException] when this device is in no
  /// pool.
  Future<PoolStatus> status() => _exclusive(() async {
    final p = _requirePool;
    if (p.folder) return _folderStatus();
    final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    // Due comes from the chain, so it is read at the server's head.
    await _call((api, t) => _adoptChain(api, p, t));
    final synced = p.lastFullSyncMs;
    return PoolStatus(
      serverWarnings: [
        if (info.currentEpoch != p.verifiedEpoch) 'currentEpoch',
        if (info.rotationDue != p.chain.rotationDue) 'rotationDue',
        if (info.recordHead != p.maxRecordSeq) 'recordHead',
      ],
      recoveryKitOld: _recoveryKitOld(p),
      recoveryKitSpent: p.chain.kitSpent,
      forks: p.forks.values.toList(),
      poolId: p.keys.poolId,
      protocol: info.protocol,
      currentEpoch: p.verifiedEpoch,
      rotationDue: p.chain.rotationDue,
      lastFullSync: synced == null
          ? null
          : DateTime.fromMillisecondsSinceEpoch(synced),
      writesHeld: p.chain.rotationDue,
      refusals: p.folderRefusals,
      silentMembers: p.folderSilentMembers,
      notices: info.notices,
      recordCount: info.recordCount,
      bytes: info.bytes,
      limits: info.limits,
      recoveryAttempt: info.recoveryAttempt,
      singleActiveDevice:
          info.devices.where((d) => d.status == 'active').length == 1,
      members: [
        for (final d in info.devices)
          () {
            final m = _members[d.id];
            final c = p.chain.devices[d.id];
            final verified =
                c != null &&
                c.active &&
                constantTimeEquals(c.signPub, d.signPub) &&
                constantTimeEquals(c.boxPub, d.boxPub);
            return MemberView(
              id: d.id,
              name: verified ? m?.name : null,
              platform: d.platform,
              client: d.client,
              library: d.library,
              protocolMin: d.protocolMin,
              protocolMax: d.protocolMax,
              status: d.status,
              joinedOn: d.joinedOn,
              lastSeenOn: d.lastSeenOn,
              joinedProtocol: d.joinedProtocol,
              joinedLibrary: d.joinedLibrary,
              verified: verified,
              isThisDevice: d.id == _dev.id,
              isOwner: p.chain.owner == d.id,
            );
          }(),
      ],
    );
  });

  /// Replaces this device's own keys after a suspected leak of its secure
  /// storage. Other members keep trusting the device throughout, and the pool
  /// key rotates on the next sync, since the old keys may be in someone else's
  /// hands.
  Future<void> rotateDeviceKeys() => _exclusive(() async {
    final p = _requirePool;
    if (p.folder) return _rekeyFolder();
    final old = _dev;
    final next = await _DeviceKeys.draw(old.id, _random);
    _pendingKeys = next;
    await _persistDevice();
    await _call(
      (api, t) => _onHead(api, p, t, (head) async {
        final payload = await ChainPayload.rekey(
          app: config.appId,
          poolId: p.keys.poolId,
          seq: head.nextSeq,
          prev: head.nextPrev,
          actor: old.id,
          newSigner: next.sign,
          signPub: next.identity.signPub,
          boxPub: next.identity.boxPub,
          fromSeq: 0,
          random: _random,
        );
        final chain = await buildChainEntry(
          app: config.appId,
          poolId: p.keys.poolId,
          seq: head.nextSeq,
          prev: head.nextPrev,
          kind: ChainKind.rekey,
          actor: old.id,
          payload: payload,
          signer: old.sign,
          random: _random,
        );
        await api.rekey(p.keys.poolId, old.id, t, chain: chain);
      }),
    );
    _device = next;
    _pendingKeys = null;
    await _persistDevice();
    await _refreshOwnMember();
  });

  Future<void> _persistDevice() async {
    final d = _dev;
    final next = _pendingKeys;
    await _secrets.write(
      _deviceKey,
      _json({
        'id': d.id,
        'signSeed': b64u(d.signSeed),
        'kemSeed': b64u(d.kemSeed),
        if (next != null)
          'next': {
            'signSeed': b64u(next.signSeed),
            'kemSeed': b64u(next.kemSeed),
          },
      }),
    );
  }

  /// Hands the owner role to another active device. Only the owner may call
  /// it; the server refuses anyone else with `not_permitted`.
  Future<void> transferOwnership(String deviceId) => _exclusive(() async {
    final p = _requirePool;
    if (deviceId == _dev.id) {
      throw ArgumentError.value(deviceId, 'deviceId', 'already the owner');
    }
    if (p.folder) return _transferFolderOwner(deviceId);
    final poolId = p.keys.poolId;
    await _call(
      (api, t) => _onHead(
        api,
        p,
        t,
        (head) async => api.transferOwnership(
          poolId,
          t,
          chain: await _entryAfter(
            head,
            poolId,
            ChainKind.owner,
            ChainPayload.owner(deviceId: deviceId),
          ),
        ),
      ),
    );
  });

  /// Removes another device and tombstones its member record. The key rotates
  /// before this returns when this device can rotate it; otherwise the next
  /// member that syncs does.
  Future<void> removeDevice(String deviceId) => _exclusive(() async {
    final p = _requirePool;
    if (deviceId == _dev.id) {
      throw ArgumentError.value(deviceId, 'deviceId', 'use leavePool');
    }
    if (p.folder) return _removeFolderDevice(deviceId);
    await _removeMember(p, deviceId);
    await _rotateAfterRemoval();
  });

  /// Removes [deviceId] from the chain and drops its member record. The
  /// rotation is the caller's, so several removals can share one.
  Future<void> _removeMember(_Pool p, String deviceId) async {
    await _removeRemote(p, deviceId);
    try {
      await _putMember(deviceId, null);
    } on KodsyncException {
      // Rotation only wraps for devices the server lists.
    }
  }

  /// Rotates at once after a removal, so the next write is sealed under the new
  /// epoch. A device without the current key or the kit cannot rotate; the pool
  /// then stays due and holds writes until a member can.
  Future<void> _rotateAfterRemoval() async {
    final p = _requirePool;
    if (!p.chain.rotationDue) return;
    final info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    if (p.keys.currentEpoch != p.chain.currentEpoch ||
        (_recoveryKit == null && !p.chain.kitSpent)) {
      return;
    }
    if (!await _rotate(info)) {
      throw const KodsyncException(
        'The key rotation did not land. The pool stays due until a member rotates it.',
      );
    }
  }

  /// Leaves the pool. The pool is deleted on the server only when this is the
  /// last device and [deletePoolIfLast] is set. Local data is wiped unless
  /// [wipeLocalData] is false.
  Future<void> leavePool({
    required SyncAdapter adapter,
    bool deletePoolIfLast = false,
    bool wipeLocalData = true,
  }) => _exclusive(() async {
    final p = _pool;
    if (p == null) throw const NotInPoolException();
    if (p.folder) {
      await _leaveFolderPool();
    } else {
      try {
        await _leaveRemote(deleteIfLast: deletePoolIfLast);
      } on DeviceRemovedException {
        // Already removed; the pool is forgotten.
      }
    }
    await _forget();
    if (wipeLocalData) await runAppCallback(() => adapter.wipe());
  });

  /// Deletes everything the library stored for this app on this device: the
  /// device identity, the pool, and the sync state. Works before [open], so an
  /// app can recover from [UnreadableStateException]. No server or folder is
  /// told: other devices still list this one until a member removes it. Local
  /// app data stays. After it, [open] makes a new device identity. Call it
  /// while no other call on this instance is running.
  Future<void> resetDevice() async {
    // Live peer offers, sessions and the peer server belong to the old
    // identity; they stop first.
    for (final id in _peerOffers.keys.toList()) {
      await _endPeerOffer(id);
    }
    for (final peer in _peerSessions.values.toList()) {
      await peer.session.close();
    }
    _peerSessions.clear();
    await _peerServer?.close();
    _peerServer = null;
    // The pool goes before the device key: a reset cut short then leaves an
    // identity with no pool, never a pool that a fresh identity would load.
    for (final name in [
      _poolKey,
      '$_poolKey.a',
      '$_poolKey.b',
      _folderBasesKey,
      _folderPublishKey,
      _admissionKey,
      _peerPortKey,
      _recoverSeenKey,
      _deviceKey,
    ]) {
      await _secrets.delete(name);
    }
    await _state.clear();
    _pool?.keys.dispose();
    _pool = null;
    _poolSlot = null;
    _token = null;
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    _dropPendingEntropy();
    _pendingKeys = null;
    _device = null;
  }

  /// Drops the pool on this device only, with no network or folder access: the
  /// way out when the server or folder is gone for good and [leavePool] cannot
  /// reach it. The other devices still list this one until a member removes it.
  /// Local data stays unless [wipeLocalData] is set, since it may be the only
  /// copy left.
  Future<void> forgetPool({
    required SyncAdapter adapter,
    bool wipeLocalData = false,
  }) => _exclusive(() async {
    if (_pool == null) throw const NotInPoolException();
    await _forget();
    if (wipeLocalData) await runAppCallback(() => adapter.wipe());
  });

  /// Deletes the pool and its records on the server and forgets it here.
  /// Local app data stays: the app wipes it if it wants to.
  Future<void> deletePool() => _exclusive(() async {
    final p = _requirePool;
    if (p.folder) {
      await _deleteFolderPool();
    } else {
      await _deletePoolRemote(p.keys.poolId);
    }
    await _forget();
  });

  // ---- blobs -------------------------------------------------------------

  /// Stores [bytes] in the pool as a blob. A round that fails on a dropped
  /// connection or a server error is tried again, skipping the chunks the
  /// server already holds. Keep the returned [BlobRef] in a record. When the
  /// upload fails for good its chunks are deleted; [onStart] hands the app the
  /// blob id first, so that after a crash mid-upload it can still free them
  /// with [deleteBlobId].
  Future<BlobRef> putBlob(
    Uint8List bytes, {
    Sensitivity sensitivity = Sensitivity.normal,
    void Function(String blobId)? onStart,
  }) async {
    final p = _requirePool;
    final plan = _BlobPlan(_random, blobChunkCount(bytes.length, sensitivity));
    onStart?.call(plan.id);
    await _orDropChunks(p, plan.id, () async {
      var present = <int>{};
      for (var round = 1; ; round++) {
        try {
          if (round > 1) present = await _storedChunks(p, plan);
          for (var i = 0; i < plan.count; i++) {
            if (present.contains(i)) continue;
            final start = min(i * kBlobChunkBytes, bytes.length);
            final end = min(start + kBlobChunkBytes, bytes.length);
            await _putBlobChunk(
              p,
              plan,
              i,
              Uint8List.sublistView(bytes, start, end),
            );
          }
          return;
        } catch (e) {
          if (round >= _blobRounds || !isRetryable(e)) rethrow;
          await _sleep(Duration(milliseconds: 500 * round));
        }
      }
    });
    final hash = BlobHash()..add(bytes);
    return plan.ref(length: bytes.length, sha512: hash.finish());
  }

  /// Like [putBlob] for a [source] of known [length], read once and never held
  /// whole. A failed upload is not resumed: the caller starts again.
  Future<BlobRef> putBlobStream(
    Stream<List<int>> source, {
    required int length,
    Sensitivity sensitivity = Sensitivity.normal,
    void Function(String blobId)? onStart,
  }) async {
    final p = _requirePool;
    final plan = _BlobPlan(_random, blobChunkCount(length, sensitivity));
    onStart?.call(plan.id);
    final hash = BlobHash();
    await _orDropChunks(p, plan.id, () async {
      final pending = BytesBuilder(copy: false);
      var index = 0;
      var total = 0;
      await for (final part in source) {
        total += part.length;
        if (total > length) {
          throw KodsyncException('The stream holds more than $length bytes.');
        }
        hash.add(part);
        pending.add(part);
        while (pending.length >= kBlobChunkBytes) {
          final all = pending.takeBytes();
          await _putBlobChunk(
            p,
            plan,
            index++,
            Uint8List.sublistView(all, 0, kBlobChunkBytes),
          );
          pending.add(Uint8List.sublistView(all, kBlobChunkBytes));
        }
      }
      if (total != length) {
        throw KodsyncException('The stream holds $total bytes, not $length.');
      }
      final rest = pending.takeBytes();
      if (rest.isNotEmpty || index == 0) {
        await _putBlobChunk(p, plan, index++, rest);
      }
      while (index < plan.count) {
        await _putBlobChunk(p, plan, index++, Uint8List(0));
      }
    });
    return plan.ref(length: length, sha512: hash.finish());
  }

  /// The blob's bytes. Each chunk is checked as it arrives and the whole file
  /// against [BlobRef.sha512] at the end; throws [IntegrityException] on any
  /// mismatch.
  Future<Uint8List> getBlob(BlobRef ref) async {
    final out = BytesBuilder(copy: false);
    await for (final part in getBlobStream(ref)) {
      out.add(part);
    }
    return out.takeBytes();
  }

  /// [getBlob] as a stream. Each part is decrypted as it arrives but is
  /// unverified until the stream completes: the whole file is checked against
  /// [BlobRef.sha512] after the last part, and a mismatch throws
  /// [IntegrityException] as the final event. Do not act on the parts, or keep
  /// them, before the stream completes without error.
  Stream<Uint8List> getBlobStream(BlobRef ref) async* {
    final p = _requirePool;
    final hash = BlobHash();
    final chunks = dataChunks(ref.length);
    for (var i = 0; i < chunks; i++) {
      final sealed = p.folder
          ? await _folderBlobChunk(ref.id, i)
          : await _call((api, t) async {
              try {
                return await api.getBlobChunk(
                  p.keys.poolId,
                  t,
                  blobId: ref.id,
                  index: i,
                );
              } on SyncApiException catch (e) {
                if (e.code == 'chunk_not_found') {
                  throw IntegrityException('blob chunk $i is missing');
                }
                rethrow;
              }
            });
      final plain = await openBlobChunk(
        ref: ref,
        app: p.keys.app,
        poolId: p.keys.poolId,
        index: i,
        sealed: sealed,
      );
      final part = Uint8List.sublistView(plain, 0, chunkLength(i, ref.length));
      hash.add(part);
      yield part;
    }
    if (!constantTimeEquals(hash.finish(), ref.sha512)) {
      throw const IntegrityException('blob does not match its hash');
    }
  }

  /// Deletes the blob's chunks from the server and frees their bytes.
  Future<void> deleteBlob(BlobRef ref) => deleteBlobId(ref.id);

  /// Deletes a blob's chunks by id alone: for an upload that never finished,
  /// whose id the app kept from `onStart` but which has no [BlobRef].
  Future<void> deleteBlobId(String blobId) async {
    final p = _requirePool;
    if (p.folder) return _deleteFolderBlob(blobId);
    await _call((api, t) => api.deleteBlob(p.keys.poolId, t, blobId: blobId));
  }

  /// Runs [upload]; when it fails, deletes what it stored before rethrowing,
  /// since no record will ever name those chunks and they count toward the
  /// pool's quota until the pool goes.
  Future<void> _orDropChunks(
    _Pool p,
    String blobId,
    Future<void> Function() upload,
  ) async {
    try {
      await upload();
    } catch (_) {
      try {
        await deleteBlobId(blobId);
      } on Object {
        // The upload's own error matters more; the app can retry the delete
        // with the id it got from onStart.
      }
      rethrow;
    }
  }

  Future<void> _putBlobChunk(
    _Pool p,
    _BlobPlan plan,
    int index,
    Uint8List data,
  ) async {
    final sealed = await sealBlobChunk(
      blobKey: plan.key,
      app: p.keys.app,
      poolId: p.keys.poolId,
      blobId: plan.id,
      index: index,
      count: plan.count,
      data: data,
      random: _random,
    );
    if (p.folder) return _putFolderBlobChunk(plan.id, index, sealed);
    await _call(
      (api, t) => api.putBlobChunk(
        p.keys.poolId,
        t,
        blobId: plan.id,
        index: index,
        sealed: sealed,
        protocol: p.protocol,
      ),
    );
  }

  Future<Set<int>> _blobChunks(_Pool p, String blobId) {
    if (p.folder) return _folderBlobChunks(blobId);
    return _call((api, t) => api.blobChunks(p.keys.poolId, t, blobId: blobId));
  }

  /// The chunks of [plan] the server holds, read back one by one. A retry
  /// skips what is listed, so a listing the server cannot back would leave a
  /// gap that the upload reports as finished.
  Future<Set<int>> _storedChunks(_Pool p, _BlobPlan plan) async {
    final stored = <int>{};
    for (final i in await _blobChunks(p, plan.id)) {
      if (i < 0 || i >= plan.count) {
        throw IntegrityException('server lists chunk $i outside the blob');
      }
      // A folder chunk lands by an atomic write, so a listed one is whole.
      if (p.folder) {
        stored.add(i);
        continue;
      }
      try {
        await _call(
          (api, t) =>
              api.getBlobChunk(p.keys.poolId, t, blobId: plan.id, index: i),
        );
        stored.add(i);
      } on SyncApiException catch (e) {
        if (e.code != 'chunk_not_found') rethrow;
      }
    }
    return stored;
  }

  // ---- data sync ---------------------------------------------------------

  /// Live change notices for this device's pool. Each event means something may
  /// have changed: call [sync] on it. Events carry no content, so an app that
  /// ignores their kind loses nothing, and the stream never needs keys.
  ///
  /// Holds one server-sent event connection. It reconnects with jittered
  /// backoff and emits [PoolChangeKind.resync] on every connection, because
  /// changes made while it was down reach this device only through [sync]. After
  /// 3 attempts in a row that the server or the network
  /// refuses, it emits a resync every [pollEvery] instead, and keeps retrying the
  /// stream on that schedule. A device removed from the pool ends the stream with
  /// [DeviceRemovedException], as [sync] does.
  ///
  /// Cancelling the subscription closes the connection at once.
  Stream<PoolChange> changes({
    Duration pollEvery = const Duration(seconds: 30),
  }) {
    final pool = _requirePool;
    if (pool.folder) return _folderChanges(pollEvery);
    final backoff = ReconnectBackoff(_random);
    late final StreamController<PoolChange> out;
    var refused = 0;
    var protocolRefused = false;
    var stopped = false;
    StreamSubscription<PoolChange>? live;
    Completer<void>? ended;

    Future<void> run() async {
      while (!stopped) {
        var alive = false;
        try {
          final response = await _mapProtocol(
            _call((api, token) => api.openEvents(pool.keys.poolId, token)),
          );
          if (stopped) break;
          out.add(const PoolChange(PoolChangeKind.resync));
          final done = Completer<void>();
          ended = done;
          // A source that failed is still subscribed: it is cancelled here, so its
          // socket closes with the error rather than when the server ends it.
          void finish([Object? error, StackTrace? stack]) {
            final failed = live;
            live = null;
            unawaited(failed?.cancel());
            if (!done.isCompleted) done.complete();
          }

          // Only a complete event counts as a working connection. A server that
          // accepts and closes, or sends bytes with no event, must not reset the
          // backoff, or every reconnect would resync at once.
          live = parseChanges(response.stream).listen(
            (change) {
              alive = true;
              out.add(change);
            },
            onError: finish,
            onDone: finish,
          );
          await done.future;
          ended = null;
          live = null;
        } on DeviceRemovedException catch (error, stack) {
          out.addError(error, stack);
          return;
        } on IncompatibleProtocolException catch (error, stack) {
          // An older app or a server that is behind a newer pool clears this
          // on its own. Report it and keep polling at the slow rate, so the
          // stream does not end for good.
          out.addError(error, stack);
          protocolRefused = true;
        } on NotInPoolException catch (error, stack) {
          out.addError(error, stack);
          return;
        } catch (_) {
          // Refused or dropped: retry below.
        }
        if (stopped) return;
        if (alive) {
          refused = 0;
          protocolRefused = false;
          backoff.reset();
        } else {
          refused++;
        }
        if (refused >= _refusalsBeforePolling || protocolRefused) {
          out.add(const PoolChange(PoolChangeKind.resync));
          await _sleep(pollEvery);
        } else {
          await _sleep(backoff.next());
        }
      }
    }

    out = StreamController<PoolChange>(
      onListen: () => unawaited(run().whenComplete(out.close)),
      onCancel: () async {
        stopped = true;
        final wake = ended;
        ended = null;
        if (wake != null && !wake.isCompleted) wake.complete();
        await live?.cancel();
      },
    );
    return out.stream;
  }

  /// Serves inbound peer sessions of a peer pool, applying what they bring to
  /// [adapter], until the returned [PeerServer] is closed. With no [host] it
  /// finds this device's network addresses itself and listens on every
  /// interface; a [host] listens there alone. With no [port], it listens on
  /// the port this device last used, or a free one; 0 always picks a free
  /// port. Keep it running while the app is in the foreground. See
  /// docs/integration.md.
  Future<PeerServer> servePeers({
    required SyncAdapter adapter,
    String? host,
    int? port,
  }) => serve(adapter: adapter, host: host, port: port);

  /// Syncs the pool with the app's [adapter]: pushes local changes, applies
  /// remote ones and reports the counts. Calls queue, so one sync runs at a time.
  /// Throws [NotInPoolException] when this device is in no pool, and
  /// [DeviceRemovedException] after the pool removed this device; the pool keys
  /// are dropped and the app's data is left to the app.
  Future<SyncReport> sync(SyncAdapter adapter) => _exclusive(() async {
    final p = _requirePool;
    if (p.folder) return _syncPool(adapter);
    if (p.wipePending) await _finishWipe(adapter);
    var info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    // A protocol this build does not support is an "update required" refusal.
    // Nothing is stored, so the next answer that reports a supported protocol
    // clears it.
    if (info.protocol > kProtocolMax) {
      throw IncompatibleProtocolException(
        poolProtocol: info.protocol,
        deviceMin: kProtocolMin,
        deviceMax: kProtocolMax,
      );
    }
    final behind = _refuseRollback(p, info);
    await _call((api, t) => _adoptChain(api, p, t));
    // Checked after the chain is read: a protocol the verified chain moved the
    // pool to is taken there, so only a server that outruns its chain fails.
    if (info.protocol < p.protocol) {
      throw const IntegrityException(
        'The server reports an older protocol than this pool reached.',
      );
    }
    if (info.protocol > p.protocol) {
      throw const IntegrityException(
        'The server reports a newer protocol than the verified chain holds.',
      );
    }
    // The server's list and the chain are read apart, so a disagreement is read
    // again once: only one that holds still pauses sync.
    if (_unlisted(p.chain, info).isNotEmpty || !_kitAgrees(p.chain, info)) {
      info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
      await _call((api, t) => _adoptChain(api, p, t));
    }
    if (p.chain.currentEpoch > p.keys.currentEpoch) await _fetchWraps();
    final hosted = await _hostedInvites(p, info);
    final lapsed = hosted.lapsed;
    _checkChain(
      p.chain,
      info,
      requireKit: false,
      exempt: {...lapsed, ...hosted.unlistedProven},
    );
    // Only the owner removes a lapsed invite. The removal makes the rotation
    // due below, so the epoch moves in this sync when this device can rotate.
    if (lapsed.isNotEmpty && p.chain.owner == _dev.id) {
      for (final id in lapsed) {
        await _removeMember(p, id);
      }
      await _rotateAfterRemoval();
      info = await _call((api, t) => api.poolInfo(p.keys.poolId, t));
    }
    // Due is the chain's word alone. The server's flag and epoch are only
    // compared with it, before this call's own rotation moves the chain on.
    final due = p.chain.rotationDue;
    final claims = [
      ...behind,
      if (hosted.unlistedProven.isNotEmpty) 'unlistedDevice',
      if (info.rotationDue != due) 'rotationDue',
      if (info.currentEpoch != p.verifiedEpoch) 'currentEpoch',
    ];
    var rotated = false;
    // Rotation seals to the kit's wrap key, which only the kit record carries:
    // read the library's own records first.
    // Only the owner and the device that made the pool due may rotate. Any other
    // member waits here, holding writes, and never asks the server to rotate.
    final mayRotate = p.chain.owner == _dev.id || info.rotationDueBy == _dev.id;
    if (due && mayRotate) {
      await _pull(adapter, reservedOnly: true);
      rotated = await _rotate(info);
    }
    // Held from the moment a rotation is due, not after a stall bound: until the
    // epoch lands, a new record sealed now would sit under a key a removed device
    // may still hold.
    // A device whose wrap for the chain's epoch is withheld holds too: sealing
    // under its older key would hand a removed device's epoch the new records.
    final holding =
        (due && !rotated) || p.keys.currentEpoch < p.chain.currentEpoch;
    // Records sealed under older epochs are re-sealed before anything else is
    // pushed. A stalled rotation skips it: re-sealing seals under the key a
    // removed device may still hold.
    if (!holding) await _reseal(adapter);
    final oversized = <({String collection, String id})>[];
    final forks = <ForkEvidence>[];
    var push = (pushed: 0, conflicts: 0);
    if (!holding) push = await _push(adapter, oversized, forks);
    final pull = await _pull(adapter);
    if (!holding && pull.held > 0) {
      // Rows edited during this sync met newer remote versions; settle them
      // now rather than on the next sync.
      final again = await _push(adapter, oversized, forks);
      push = (
        pushed: push.pushed + again.pushed,
        conflicts: push.conflicts + again.conflicts,
      );
    }
    await _refreshOwnMember();
    if (_recoveryUnsent && !holding) {
      final k = _recoveryKit!;
      if (_sameKit(k, p.chain)) {
        await _sendRecovery();
      } else {
        // Another member replaced the kit since; this one is void.
        _recoveryUnsent = false;
        await _persistPool();
      }
    }
    // Keys below the floor are dropped only once the server has raised it: until
    // then a recovery kit may still need them.
    // The server's floor moves a key only when the acks prove it: an unproven
    // floor is reported and the keys stay.
    var unproven = false;
    if (info.recordFloor > p.keys.lowestEpoch) {
      if (await _floorProven(p, info.recordFloor, lapsed)) {
        p.keys.dropBelow(info.recordFloor);
      } else {
        unproven = true;
      }
    }
    final warnings = _raiseCounters(p, info, [
      ...claims,
      if (unproven) 'recordFloor',
    ]);
    p.lastFullSyncMs = _nowMs;
    await _persistPool();
    return SyncReport(
      pushed: push.pushed,
      pulled: pull.pulled,
      conflicts: push.conflicts,
      rotated: rotated,
      unreadable: pull.unreadable,
      oversized: oversized,
      recoveryAttempt: info.recoveryAttempt,
      writesHeld: holding,
      serverWarnings: warnings,
      forks: [...forks, ...pull.forks],
    );
  });

  /// Re-seals, in bounded pages, each record this device can read under an
  /// epoch older than the current one, then acknowledges the current epoch.
  /// Records with a local edit waiting are left for that edit's push, which
  /// seals them under the current epoch. A pass that could not settle every
  /// record starts over on the next sync.
  Future<void> _reseal(SyncAdapter adapter) async {
    final p = _requirePool;
    final target = p.keys.currentEpoch;
    if (p.ackedEpoch >= target) return;
    if (p.resealEpoch != target) {
      p.resealEpoch = target;
      p.resealAfter = 0;
      p.resealDirty = false;
    }
    var more = true;
    for (var pages = 0; more && pages < _resealPagesPerSync; pages++) {
      final from = p.resealAfter;
      final page = await _call(
        (api, t) =>
            api.pullRecords(p.keys.poolId, t, after: from, limit: _pullPage),
      );
      _checkCursor(from, page);
      final writes = <RecordWrite>[];
      for (final r in page.records) {
        final epoch = peekEpoch(r.data);
        if (epoch == null || epoch >= target) continue;
        final OpenedRecord o;
        try {
          o = await openRecordData(keys: p.keys, recordId: r.id, data: r.data);
        } on IntegrityException {
          // No key for it on this device: nothing here can re-seal it.
          continue;
        }
        if (await runAppCallback(
          () => adapter.hasPendingChange(o.collection, o.localId),
        )) {
          p.resealDirty = true;
          continue;
        }
        // Re-publishing is only sound for the head this device stored. A lower
        // rev is a server presenting an older copy as current; a higher one is
        // not pulled yet, and the next pass re-seals it after the pull.
        if (r.rev != await _state.rev(r.id)) {
          p.resealDirty = true;
          continue;
        }
        writes.add(
          RecordWrite(
            id: r.id,
            baseRev: r.rev,
            deleted: o.deleted,
            data: await sealRecordData(
              keys: p.keys,
              collection: o.collection,
              localId: o.localId,
              body: o.deleted ? null : o.body,
              modifiedMs: o.modifiedMs,
              schema: o.schema,
              writerDeviceId: o.writerDeviceId,
              writerHead: o.writerHead,
              random: _random,
              sensitivity: o.sensitivity,
            ),
          ),
        );
      }
      for (var i = 0; i < writes.length; i += _pushBatchSize) {
        final chunk = writes.sublist(i, min(i + _pushBatchSize, writes.length));
        final result = await _call(
          (api, t) => api.pushRecords(
            p.keys.poolId,
            t,
            protocol: p.protocol,
            records: chunk,
          ),
        );
        _checkAccepted({
          for (final w in chunk) w.id: w.baseRev,
        }, result.accepted);
        await _state.setRevs({for (final a in result.accepted) a.id: a.rev});
        if (result.conflicts.isNotEmpty) p.resealDirty = true;
      }
      p.resealAfter = page.cursor;
      more = page.more;
      await _persistPool();
    }
    if (more) return;
    if (p.resealDirty) {
      p.resealAfter = 0;
      p.resealDirty = false;
      await _persistPool();
      return;
    }
    final signature = await wireSign(
      _dev.sign,
      epochAckMessage(p.keys.app, p.keys.poolId, _dev.id, target),
    );
    try {
      await _call(
        (api, t) =>
            api.ackEpoch(p.keys.poolId, t, target, signature: signature),
      );
    } on SyncApiException catch (e) {
      // The pool moved on while this pass ran; the next sync re-seals to it.
      if (e.code == 'epoch_conflict') return;
      rethrow;
    }
    p.ackedEpoch = target;
    p.resealAfter = 0;
    await _persistPool();
  }

  /// Refuses a server answer below the highest epoch this device has verified.
  /// The epoch is exact, so a lower answer hides a rotation the device knows
  /// about. A record head below the highest seq seen is only reported: record
  /// seqs are server-assigned and unsigned, so refusing on them would let one
  /// forged seq lock out every honest answer. Returns that warning, if any.
  List<String> _refuseRollback(_Pool p, PoolInfo info) {
    if (info.currentEpoch < p.maxEpoch) {
      throw const IntegrityException('the server rolled back the epoch');
    }
    return [if (info.recordHead < p.maxRecordSeq) 'recordHead'];
  }

  /// Whether [floor] is proven. This device's own completed pass must have
  /// acked it, and every device the verified chain lists as active must have a
  /// signed ack from [floor] up. The server's word alone never moves a key.
  Future<bool> _floorProven(_Pool p, int floor, Set<String> lapsed) async {
    if (p.ackedEpoch < floor) return false;
    final acks = await _call((api, t) => api.epochAcks(p.keys.poolId, t));
    final byDevice = {for (final a in acks) a.deviceId: a};
    for (final MapEntry(key: id, value: dev) in p.chain.devices.entries) {
      if (!dev.active || lapsed.contains(id)) continue;
      final ack = byDevice[id];
      if (ack == null || ack.epoch < floor) return false;
      final message = epochAckMessage(p.keys.app, p.keys.poolId, id, ack.epoch);
      if (!await wireVerifies(dev.signPub, message, ack.signature)) {
        return false;
      }
    }
    return true;
  }

  /// Raises the record high-water mark from the seq the server gave this
  /// device's own write. The server's word is all there is for own writes, which
  /// are not pulled back; a false seq only makes the head a warning, never a refusal.
  void _raiseRecordSeq(List<Accepted> accepted) {
    final p = _requirePool;
    for (final a in accepted) {
      p.maxRecordSeq = max(p.maxRecordSeq, a.seq);
    }
  }

  /// Raises the epoch counter to what the verified chain and the opened wraps
  /// both hold. Returns the warnings for this sync: [claims], the server
  /// counters that disagree with what this device verified, and a record head
  /// above the highest seen. A claim is reported, never stored.
  List<String> _raiseCounters(_Pool p, PoolInfo info, List<String> claims) {
    p.maxEpoch = max(p.maxEpoch, p.verifiedEpoch);
    return [...claims, if (info.recordHead > p.maxRecordSeq) 'recordHead'];
  }

  Future<void> _fetchWraps() async {
    final p = _requirePool;
    await _call((api, t) => _adoptChain(api, p, t));
    final blobs = await _call(
      (api, t) => api.wraps(p.keys.poolId, t, after: p.keys.currentEpoch),
    );
    blobs.sort((a, b) => a.epoch - b.epoch);
    var next = p.keys.currentEpoch + 1;
    for (final w in blobs) {
      if (w.epoch != next++) {
        throw const IntegrityException('the server withheld a pool key wrap');
      }
      final wrap = await unwrapEpochKey(
        app: config.appId,
        poolId: p.keys.poolId,
        recipient: _dev.id,
        box: _dev.box,
        chain: p.keys.key(w.epoch - 1),
        epoch: w.epoch,
        blob: w.blob,
      );
      await acceptEpoch(
        app: config.appId,
        poolId: p.keys.poolId,
        held: p.keys.epochs,
        wrap: wrap,
        binding: p.chain.epochs[w.epoch],
      );
      p.keys.auths[w.epoch] = wrap.auth;
      _commonNaming(p.keys.naming, wrap.naming);
    }
    if (blobs.isNotEmpty) await _persistPool();
  }

  bool _sameKit(_Kit kit, ChainState chain) =>
      constantTimeEquals(kit.signPub, chain.kitSignPub) &&
      constantTimeEquals(kit.boxPub, chain.kitBoxPub);

  /// Whether the server's record of [d] is what the chain says. A device the
  /// server lists as removed must be inactive in the chain.
  bool _agrees(ChainState chain, PoolDevice d) {
    final mine = chain.devices[d.id];
    if (d.status == 'removed') return !(mine?.active ?? false);
    return mine != null &&
        mine.active &&
        constantTimeEquals(mine.signPub, d.signPub) &&
        constantTimeEquals(mine.boxPub, d.boxPub);
  }

  /// Devices the server lists that the chain does not admit with these keys,
  /// and active chain members the server does not list.
  List<String> _unlisted(ChainState chain, PoolInfo info) {
    final listed = {for (final d in info.devices) d.id};
    return [
      for (final d in info.devices)
        if (!_agrees(chain, d)) d.id,
      for (final id in chain.activeDeviceIds)
        if (!listed.contains(id)) id,
    ];
  }

  bool _kitAgrees(ChainState chain, PoolInfo info) =>
      constantTimeEquals(info.recoverySignPub, chain.kitSignPub) &&
      constantTimeEquals(info.recoveryBoxPub, chain.kitBoxPub);

  /// The active chain devices the server does not list as active, and what
  /// the owner holds as signed proof of join for each. The listing only selects
  /// the devices checked; a proof is a chain entry the device signed or a
  /// verified epoch ack of its own, never the server's word. A device that is
  /// unlisted but proven is reported in [unlistedProven], not removed.
  Future<({Set<String> lapsed, Set<String> unlistedProven})> _hostedInvites(
    _Pool p,
    PoolInfo info,
  ) async {
    final status = {for (final d in info.devices) d.id: d.status};
    final candidates = [
      for (final e in p.chain.devices.entries)
        if (e.value.active &&
            e.value.addedAt != null &&
            (status[e.key] == null || status[e.key] == 'invited'))
          e.key,
    ];
    final lapsed = <String>{};
    final unlistedProven = <String>{};
    if (candidates.isEmpty) {
      return (lapsed: lapsed, unlistedProven: unlistedProven);
    }
    // Proof is kept for every active device, listed or not, so the ack is on
    // hand when the server later stops listing it.
    if (p.chain.devices.entries.any(
      (e) => e.value.active && !e.value.signed && !p.ackProven.contains(e.key),
    )) {
      final acks = await _call((api, t) => api.epochAcks(p.keys.poolId, t));
      for (final ack in acks) {
        final dev = p.chain.devices[ack.deviceId];
        if (dev == null || !dev.active) continue;
        final message = epochAckMessage(
          p.keys.app,
          p.keys.poolId,
          ack.deviceId,
          ack.epoch,
        );
        if (await wireVerifies(dev.signPub, message, ack.signature)) {
          p.ackProven.add(ack.deviceId);
        }
      }
    }
    for (final id in candidates) {
      final dev = p.chain.devices[id]!;
      final proven = dev.signed || p.ackProven.contains(id);
      if (inviteLapsed(
        proven: proven,
        addedAtMs: dev.addedAt! * 1000,
        nowMs: _nowMs,
        window: kInviteWindow,
      )) {
        lapsed.add(id);
      } else if (proven && status[id] == null) {
        unlistedProven.add(id);
      }
    }
    return (lapsed: lapsed, unlistedProven: unlistedProven);
  }

  /// Refuses a server list the chain does not match. Rotation also needs the
  /// kit's wrap key, which only this device's own record carries.
  void _checkChain(
    ChainState chain,
    PoolInfo info, {
    required bool requireKit,
    Set<String> exempt = const {},
  }) {
    final unknown = _unlisted(
      chain,
      info,
    ).where((id) => !exempt.contains(id)).toList();
    if (unknown.isNotEmpty) throw UnknownDeviceException(unknown);
    if (!_kitAgrees(chain, info)) throw const UnknownRecoveryKeyException();
    final kit = _recoveryKit;
    if (requireKit && (kit == null || !_sameKit(kit, chain))) {
      throw const UnknownRecoveryKeyException();
    }
  }

  /// The wrap key of the kit the chain holds, or null once that kit is spent.
  /// The record is sealed, but a member who wrote it could still swap the key;
  /// the chain's commitment makes that visible before any wrap uses the key.
  Future<Uint8List?> _liveKitWrapKey(ChainState chain) async {
    if (chain.kitSpent) return null;
    final kit = _recoveryKit;
    if (kit == null || !_sameKit(kit, chain)) {
      throw const UnknownRecoveryKeyException();
    }
    if (!constantTimeEquals(
      await kitWrapCommitment(kit.wrapKey),
      chain.kitWrapCommit,
    )) {
      throw const IntegrityException(
        'the recovery record wrap key does not match the chain',
      );
    }
    return kit.wrapKey;
  }

  Future<bool> _rotate(PoolInfo info) async {
    final p = _requirePool;
    final current = p.chain.currentEpoch;
    if (p.keys.currentEpoch != current) return false;
    await _refreshOwnMember();
    _checkChain(p.chain, info, requireKit: !p.chain.kitSpent);
    final epoch = current + 1;
    final key = randomBytes(_random, kKeyBytes);
    final previous = p.keys.key(current);
    late Uint8List rotatedAuth;
    Future<RecipientBlob> wrapFor(
      String recipient,
      Uint8List pub,
      Uint8List chain,
      EpochKey epochKey,
    ) async => RecipientBlob(
      recipient,
      await wrapEpochKey(
        app: config.appId,
        poolId: p.keys.poolId,
        recipient: recipient,
        recipientPub: pub,
        chain: chain,
        epochKey: epochKey,
        random: _random,
      ),
    );
    try {
      await _call(
        (api, t) => _onHead(api, p, t, (head) async {
          // Read after the chain is adopted: a kit replaced since the check
          // above must not be wrapped to with the old wrap key.
          final kitWrapKey = await _liveKitWrapKey(p.chain);
          // The auth commits to the head the rotate entry follows, so the entry
          // cannot be moved to another position and still verify.
          final auth = await epochAuth(
            app: config.appId,
            poolId: p.keys.poolId,
            epoch: epoch,
            key: key,
            previousKey: previous,
            chainHead: head.hash,
          );
          rotatedAuth = auth;
          final epochKey = EpochKey(
            epoch: epoch,
            key: key,
            auth: auth,
            naming: p.keys.naming,
          );
          final wraps = [
            for (final id in p.chain.activeDeviceIds)
              await wrapFor(
                id,
                p.chain.devices[id]!.boxPub,
                previous,
                epochKey,
              ),
            // A spent kit gets no wrap: the replacement kit covers this epoch.
            if (kitWrapKey != null)
              await wrapFor(
                kRecoveryRecipient,
                p.chain.kitBoxPub,
                kitWrapKey,
                epochKey,
              ),
          ];
          return api.postEpoch(
            p.keys.poolId,
            t,
            epoch: epoch,
            wraps: wraps,
            recoveryBoxPub: p.chain.kitBoxPub,
            chain: await _entryAfter(
              head,
              p.keys.poolId,
              ChainKind.rotate,
              ChainPayload.rotate(
                epoch: epoch,
                authHash: await epochCommitment(
                  epoch: epoch,
                  key: key,
                  auth: auth,
                ),
              ),
            ),
          );
        }),
      );
    } on SyncApiException catch (e) {
      switch (e.code) {
        case 'epoch_conflict':
          await _fetchWraps();
          return false;
        // A new recovery kit landed after [info] was read. Its record arrives
        // with the next pull; rotation runs again on the next sync.
        case 'recovery_changed':
          return false;
      }
      rethrow;
    }
    p.keys.epochs[epoch] = key;
    p.keys.auths[epoch] = rotatedAuth;
    await _persistPool();
    return true;
  }

  Future<({int pushed, int conflicts})> _push(
    SyncAdapter adapter,
    List<({String collection, String id})> oversized,
    List<ForkEvidence> forks,
  ) async {
    var pushed = 0;
    var conflicts = 0;
    final seen = <String>{};
    while (true) {
      final batch = (await runAppCallback(
        () => adapter.pendingChanges(limit: _pushBatchSize),
      )).take(_pushBatchSize).toList();
      final fresh = [
        for (final c in batch)
          if (seen.add('${c.collection}\u0000${c.id}\u0000${c.modifiedMs}')) c,
      ];
      if (fresh.isEmpty) break;
      final r = await _pushBatch(adapter, fresh, oversized, forks);
      pushed += r.pushed;
      conflicts += r.conflicts;
      if (batch.length < _pushBatchSize) break;
    }
    return (pushed: pushed, conflicts: conflicts);
  }

  Future<({int pushed, int conflicts})> _pushBatch(
    SyncAdapter adapter,
    List<OutgoingChange> changes,
    List<({String collection, String id})> oversized,
    List<ForkEvidence> forks,
  ) async {
    final p = _requirePool;
    var pending = <_Prep>[];
    for (final c in changes) {
      checkRecordName(c.collection, c.id);
      if (isReservedCollection(c.collection)) {
        throw ArgumentError.value(c.collection, 'collection', 'is reserved');
      }
      final id = await p.keys.recordId(c.collection, c.id);
      pending.add(_Prep(c, id, await _state.rev(id)));
    }
    var pushed = 0;
    var conflicts = 0;
    for (
      var round = 0;
      round <= _conflictRounds && pending.isNotEmpty;
      round++
    ) {
      final writes = <RecordWrite>[];
      for (final prep in [...pending]) {
        try {
          writes.add(
            RecordWrite(
              id: prep.id,
              baseRev: prep.baseRev,
              deleted: prep.change.body == null,
              data: await sealRecordData(
                keys: p.keys,
                collection: prep.change.collection,
                localId: prep.change.id,
                body: prep.change.body,
                modifiedMs: prep.change.modifiedMs,
                schema: prep.change.schema,
                writerDeviceId: _dev.id,
                writerHead: p.chain.head,
                random: _random,
                sensitivity: prep.change.sensitivity,
              ),
            ),
          );
        } on RecordTooLargeException catch (e) {
          // One oversized row must not stop every other row from syncing.
          oversized.add((collection: e.collection, id: e.id));
          pending.remove(prep);
        }
      }
      if (writes.isEmpty) break;
      final result = await _call(
        (api, t) => api.pushRecords(
          p.keys.poolId,
          t,
          protocol: p.protocol,
          records: writes,
        ),
      );
      final sentBaseRevs = {for (final w in writes) w.id: w.baseRev};
      _checkAccepted(sentBaseRevs, result.accepted);
      _raiseRecordSeq(result.accepted);
      final byId = {for (final prep in pending) prep.id: prep};
      final done = [for (final a in result.accepted) byId[a.id]!.change];
      if (done.isNotEmpty) {
        await _state.setRevs({for (final a in result.accepted) a.id: a.rev});
        await runAppCallback(() => adapter.markPushed(done));
        pushed += done.length;
      }
      final next = <_Prep>[];
      // The chain is read at most once per batch for the fork checks below.
      var chainRead = false;
      for (final c in result.conflicts) {
        conflicts++;
        final prep = _sent(byId, c.id);
        final current = c.current;
        // A conflict names a head newer than the write's base. Anything else
        // would move this device's stored rev backwards or freeze it.
        if (current != null && current.rev <= prep.baseRev) {
          throw const IntegrityException(
            'The server reports a conflict at a rev that does not follow the write.',
          );
        }
        if (current == null) {
          prep.baseRev = 0;
          next.add(prep);
          continue;
        }
        // The server's rev is stored only once the conflict is settled. If
        // resolving fails, the next push meets the same conflict again
        // instead of overwriting the remote record unseen.
        final OpenedRecord opened;
        try {
          opened = await openRecordData(
            keys: p.keys,
            recordId: current.id,
            data: current.data,
          );
        } on IntegrityException {
          // Nobody can read the stored copy, so the local one replaces it.
          prep.baseRev = current.rev;
          next.add(prep);
          continue;
        }
        // A stored copy written on another chain is not trusted for a merge, so
        // the local change replaces it, as it would an unreadable copy.
        if (!chainRead && opened.writerHead.seq > p.chain.head.seq) {
          await _call((api, t) => _adoptChain(api, p, t));
          chainRead = true;
        }
        final fork = await _forkOf(p, current.id, opened);
        if (fork != null) {
          p.forks[fork.recordId] = fork;
          forks.add(fork);
          prep.baseRev = current.rev;
          next.add(prep);
          continue;
        }
        final remote = IncomingChange(
          collection: opened.collection,
          id: opened.localId,
          body: opened.deleted ? null : opened.body,
          deleted: opened.deleted,
          modifiedMs: opened.modifiedMs,
          schema: opened.schema,
          writerDeviceId: opened.writerDeviceId,
        );
        final choice = await runAppCallback(
          () => adapter.resolve(prep.change, remote),
        );
        switch (choice) {
          case KeepRemote():
            await runAppCallback(() => adapter.applyRemote([remote]));
            await _state.setRevs({c.id: current.rev});
          case KeepLocal():
            prep.baseRev = current.rev;
            next.add(prep);
          case Merged(:final body):
            final ms = max(prep.change.modifiedMs, remote.modifiedMs);
            await runAppCallback(
              () => adapter.applyRemote([
                IncomingChange(
                  collection: remote.collection,
                  id: remote.id,
                  body: body,
                  deleted: false,
                  modifiedMs: ms,
                  schema: prep.change.schema,
                  writerDeviceId: _dev.id,
                ),
              ]),
            );
            next.add(
              _Prep(prep.change.withBody(body, ms), prep.id, current.rev),
            );
        }
      }
      pending = next;
    }
    return (pushed: pushed, conflicts: conflicts);
  }

  /// Pulls every record after the cursor. With [reservedOnly] it reads only the
  /// library's own records (the kit record) and leaves the cursor and the
  /// adapter alone.
  Future<({int pulled, int held, int unreadable, List<ForkEvidence> forks})>
  _pull(SyncAdapter adapter, {bool reservedOnly = false}) async {
    final p = _requirePool;
    var pulled = 0;
    var held = 0;
    var unreadable = 0;
    final forks = <ForkEvidence>[];
    var after = await _state.cursor();
    for (var pages = 0; ; pages++) {
      if (pages >= _maxPullPages) {
        throw const IntegrityException(
          'The pool has more pages than one sync reads.',
        );
      }
      final from = after;
      final page = await _call(
        (api, t) =>
            api.pullRecords(p.keys.poolId, t, after: from, limit: _pullPage),
      );
      _checkCursor(from, page);
      final epochs = [for (final r in page.records) peekEpoch(r.data) ?? 0];
      if (epochs.any((e) => e > p.keys.currentEpoch)) await _fetchWraps();
      final changes = <IncomingChange>[];
      final revs = <String, int>{};
      var membersChanged = false;
      int? parkedAt;
      // The chain is read at most once per page for the fork checks below.
      var chainRead = false;
      for (final r in page.records) {
        // A rev this device already holds was opened here before, or written
        // here, so its seq is one the server really holds.
        if (r.rev <= await _state.rev(r.id)) continue;
        final OpenedRecord o;
        try {
          o = await openRecordData(keys: p.keys, recordId: r.id, data: r.data);
        } on IntegrityException {
          // A record under an epoch the chain carries but this device has not
          // been given yet is read once the wrap arrives: the cursor stops
          // before it, and the rest of the pull waits for the next sync.
          if (_awaitsWrap(p, r.data)) {
            parkedAt = r.seq - 1;
            break;
          }
          // One record nobody can open must not stop every device from
          // syncing. It is skipped, not stored; the cursor moves past it.
          unreadable++;
          continue;
        }
        p.maxRecordSeq = max(p.maxRecordSeq, r.seq);
        // Checked before anything is applied: a record written on another chain
        // is kept as it is, and its rev is not stored, so it is never applied.
        if (!chainRead && o.writerHead.seq > p.chain.head.seq) {
          await _call((api, t) => _adoptChain(api, p, t));
          chainRead = true;
        }
        final fork = await _forkOf(p, r.id, o);
        if (fork != null) {
          forks.add(fork);
          p.forks[fork.recordId] = fork;
          continue;
        }
        if (isReservedCollection(o.collection)) {
          revs[r.id] = r.rev;
          if (o.collection == kRecoveryCollection && o.localId == kRecoveryId) {
            membersChanged = true;
            _recoveryUnsent = false;
            if (o.deleted) {
              _recoveryKit = null;
            } else {
              try {
                final j =
                    jsonDecode(utf8.decode(o.body)) as Map<String, Object?>;
                _recoveryKit = _kitFromJson(j);
              } on Object {
                // Vouches for nothing; rotation stays refused.
                _recoveryKit = null;
                unreadable++;
              }
            }
          }
          if (o.collection == kMemberCollection) {
            membersChanged = true;
            if (o.deleted) {
              _members.remove(o.localId);
            } else {
              MemberRecord? m;
              try {
                m = MemberRecord.fromJson(
                  jsonDecode(utf8.decode(o.body)) as Map<String, Object?>,
                );
              } on Object {
                m = null;
              }
              // A record that does not parse names nobody: the device shows unnamed.
              if (m == null) {
                _members.remove(o.localId);
                unreadable++;
              } else {
                _members[o.localId] = m;
              }
            }
          }
          continue;
        }
        if (reservedOnly) continue;
        if (await runAppCallback(
          () => adapter.hasPendingChange(o.collection, o.localId),
        )) {
          // Applying would drop an edit not pushed yet. Its rev stays old, so
          // the next push meets this as a conflict and resolve decides.
          held++;
          continue;
        }
        revs[r.id] = r.rev;
        changes.add(
          IncomingChange(
            collection: o.collection,
            id: o.localId,
            body: o.deleted ? null : o.body,
            deleted: o.deleted,
            modifiedMs: o.modifiedMs,
            schema: o.schema,
            writerDeviceId: o.writerDeviceId,
          ),
        );
      }
      if (changes.isNotEmpty) {
        await runAppCallback(() => adapter.applyRemote(changes));
      }
      if (revs.isNotEmpty) await _state.setRevs(revs);
      if (membersChanged) await _persistPool();
      pulled += changes.length;
      after = parkedAt ?? page.cursor;
      if (!reservedOnly) await _state.setCursor(after);
      if (parkedAt != null || !page.more) break;
    }
    return (pulled: pulled, held: held, unreadable: unreadable, forks: forks);
  }

  /// Checks the writer head [o] names against this device's verified chain. A
  /// head past this chain is read after a fetch: the server may simply be
  /// ahead of a stale device. Only a head the chain still does not reach, or
  /// one that differs at its sequence, is a fork.
  Future<ForkEvidence?> _forkOf(
    _Pool p,
    String recordId,
    OpenedRecord o,
  ) async {
    final w = o.writerHead;
    if (p.chain.holds(w)) return null;
    return ForkEvidence(
      recordId: recordId,
      writerDeviceId: o.writerDeviceId,
      writerSeq: w.seq,
      writerHash: w.hash,
      ourHash: p.chain.hashAt(w.seq),
    );
  }
}

Map<String, Object?> _forkJson(ForkEvidence f) => {
  'recordId': f.recordId,
  'writerDeviceId': f.writerDeviceId,
  'writerSeq': f.writerSeq,
  'writerHash': b64u(f.writerHash),
  if (f.ourHash case final h?) 'ourHash': b64u(h),
};

ForkEvidence _forkFromJson(Map<String, Object?> j) => ForkEvidence(
  recordId: j['recordId']! as String,
  writerDeviceId: j['writerDeviceId']! as String,
  writerSeq: j['writerSeq']! as int,
  writerHash: unb64u(j['writerHash']! as String),
  ourHash: j['ourHash'] == null ? null : unb64u(j['ourHash']! as String),
);

/// Checks a push answer against the writes sent with it. The server assigns
/// each accepted write its base rev plus one, and it accepts only ids that
/// were sent. An answer that breaks either rule is refused before any rev or
/// pushed mark is stored.
void _checkAccepted(Map<String, int> baseRevs, List<Accepted> accepted) {
  for (final a in accepted) {
    final base = baseRevs[a.id];
    if (base == null || a.rev != base + 1) {
      throw const IntegrityException(
        'The server accepted a write that was not sent, or at a rev it cannot have.',
      );
    }
  }
}

/// Whether [data] is sealed under an epoch the verified chain carries that this
/// device holds no key for yet. Epochs below the held keys were dropped on
/// purpose, so they are not waited for.
bool _awaitsWrap(_Pool p, Uint8List data) {
  final e = peekEpoch(data);
  return e != null &&
      e > p.keys.lowestEpoch &&
      e <= p.chain.currentEpoch &&
      !p.keys.epochs.containsKey(e);
}

/// A page that says more must move the cursor forward. Without that a server
/// that repeats one cursor would keep a sync going forever.
void _checkCursor(int from, PullResult page) {
  if (page.cursor < from || (page.more && page.cursor == from)) {
    throw const IntegrityException(
      'The server did not move the pull cursor forward.',
    );
  }
}

/// The record a conflict answer names must be one this device sent.
T _sent<T>(Map<String, T> sent, String id) {
  final v = sent[id];
  if (v == null) {
    throw const IntegrityException(
      'The server named a record that was not sent.',
    );
  }
  return v;
}
