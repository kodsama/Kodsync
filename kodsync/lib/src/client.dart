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
import 'feed_archive.dart';
import 'feed_epochs.dart';
import 'feed_state.dart';
import 'feed_writer.dart';
import 'kit.dart';
import 'local_discovery.dart';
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
part 'client_peer_steps.dart';

const int _pushBatchSize = 200;
// Bounds a sync that keeps answering more pages: at 500 records a page this
// reads five million records, far past any real pool.
const int _blobRounds = 3;

/// Segments a folder device writes between two snapshots of its feed.
const int kFolderCompactEvery = 32;

/// How often a sync reads every copy of every folder segment and reads back
/// this device's own feed. Between two full checks a sync reads only the
/// segments its archive lacks, so a folder that changes a segment it already
/// served is seen only at the next full check.
const Duration kFullCheckEvery = Duration(hours: 24);

const Duration _pollEvery = Duration(seconds: 2);

/// The shortest interval [Kodsync.changes] polls at.
const Duration kChangesPollMin = Duration(milliseconds: 100);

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

  /// Fresh keys from [random], which production draws from the OS.
  static Future<_DeviceKeys> draw(String id, Random random) =>
      build(id, drawSignSeed(random), drawKemSeed(random));
}

class _Pool {
  _Pool(this.keys, this.server, this.protocol, this.keyword, this.chain);

  /// Where a pool's files live off this device.
  List<PoolRoute> routes = const [];

  /// A pool whose members sync with each other directly.
  bool get peer => routes.any((r) => r is PeersPoolRoute);

  /// This device's own way to some of [routes], such as its own login to a
  /// shared folder. Kept on this device alone.
  Map<PoolRoute, PoolRoute> standIns = const {};

  /// Bytes the last folder read took from the folder.
  int folderBytes = 0;

  final PoolKeys keys;
  final Uri server;
  int protocol;
  final String keyword;

  /// Pools with peers only: where each other member was last reached or said it
  /// serves, newest first, by device id. Learned from pairing and from every
  /// completed session, and dialed in each round, so members find each other
  /// with no server.
  final Map<String, List<String>> peerEndpoints = {};

  /// Members that took this device's departure feed, a leave's removal or a
  /// delete's tombstone, through the seq it names. Such a member has left the
  /// pool and refuses this device, so a retry must not reach it again. Empty
  /// outside a departure.
  final Set<String> departed = {};

  /// The membership chain this device verified, up to the head it holds.
  ChainState chain;

  /// Joined, keys stored, but the old data not yet erased. Finished before
  /// anything else syncs, so a crash mid-join never mixes two pools' data.
  bool wipePending = false;

  /// When this device last read the pool to its end, in epoch milliseconds.
  int? lastFullSyncMs;

  /// Per member, the highest feed seq this device verified and when it first
  /// did, in epoch milliseconds: the source of [MemberView.lastSeen].
  final Map<String, ({int seq, int ms})> memberSeen = {};

  /// When the last full check of the folder ended, in epoch milliseconds. Null
  /// for a pool stored before full checks existed, which checks on its next sync.
  int? lastFullCheckMs;

  /// The pool's feed seq at its newest snapshot, so compaction counts
  /// the segments written since.
  int folderSnapshotSeq = 0;

  PoolMembership membershipOf() => PoolMembership(
    poolId: keys.poolId,
    keyword: keyword,
    protocol: protocol,
    currentEpoch: keys.currentEpoch,
    routes: List.unmodifiable(routes),
  );
}

/// A folder read that settled, kept in memory so [Kodsync.status] can answer
/// while another call holds the lane.
class _SettledRead {
  _SettledRead({
    required this.poolId,
    required this.view,
    required this.recoveryAttempt,
  });

  final String poolId;
  final FeedView view;
  final RecoveryAttempt? recoveryAttempt;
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
  /// keys and must survive restarts. [httpClient] is closed by [close] only when this instance made
  /// it.
  ///
  /// [deviceFolder] is a folder only this device uses, where it keeps its
  /// replica of every pool it is in: no pool works without it. [openFolder]
  /// opens a shared folder from its descriptor: without it this device cannot
  /// be in a pool that lists a shared folder. [joinFolders] are descriptors
  /// of shared folders this device reaches before it is in any pool, such as
  /// the app's iCloud container: a new device writes its offer into each, so
  /// a member of a pool kept there finds it with no network path between the
  /// two. [open] throws [FolderRequiredException] when the stored pool needs
  /// storage this instance was not given.
  ///
  /// [directJoin] false keeps a new device from listening for its offer on
  /// its network addresses: an app whose pools have no peers route opens no
  /// port and raises no local network prompt, and its QR code names no
  /// address.
  ///
  /// [localDiscovery] advertises and finds this app's devices on the local
  /// network, so a new device and the members of a pool with a peers route
  /// meet there with no server. Without it they meet through the QR code's
  /// addresses, the server's rendezvous and the addresses they remember.
  ///
  /// [clock] is the time source and [sleep] the pause between retries.
  /// [random] and [peerHosts] are for tests only: production draws from the
  /// OS and finds this device's addresses itself.
  Kodsync({
    required this.config,
    required this._secrets,
    http.Client? httpClient,
    // Production always draws from the secure source; a test may inject a
    // seeded one to make its keys repeatable.
    @visibleForTesting Random? random,
    Future<void> Function(Duration)? sleep,
    this._deviceFolder,
    this._openFolder,
    this._joinFolders = const [],
    this._directJoin = true,
    this._localDiscovery,
    DateTime Function()? clock,
    // A test listens on loopback only, where production finds the device's
    // network addresses and listens on all of them.
    @visibleForTesting this._peerHosts,
    @visibleForTesting ListenPeer? listen,
    @visibleForTesting this._offerAdmitted,
  }) : _listenPeer = listen ?? listenPeer,
       _clock = clock ?? DateTime.now,
       _random = random ?? const OpenSslRandom(),
       _sleep = sleep ?? Future<void>.delayed,
       // This client reaches only origins the app names: its configured
       // server and the one it passes to [serverMeta]. A server on this
       // machine is the app's own choice there; member-named origins go
       // through [_memberHttp].
       _http =
           httpClient ??
           ProfileHttpClient(
             anchorsPem: config.trustAnchorsPem,
             allowLoopback: true,
           ),
       _memberHttp =
           httpClient ??
           ProfileHttpClient(
             anchorsPem: config.trustAnchorsPem,
             allowLoopback: _peerHosts != null,
           ),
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
  final Random _random;
  final Future<void> Function(Duration) _sleep;

  /// The client for the configured origin, which may be loopback.
  final http.Client _http;

  /// The client for an origin another member supplied. It refuses loopback
  /// unless a test runs its peers on this machine, since a member chooses where
  /// this device dials.
  final http.Client _memberHttp;
  final bool _ownsHttp;
  final Map<String, SyncApi> _apis = {};

  _DeviceKeys? _device;

  /// The storage of the open pool on this device: its replica and archive.
  FolderMode? _folder;

  final FolderMode? _deviceFolder;
  final OpenFolder? _openFolder;
  final List<Map<String, Object?>> _joinFolders;
  final bool _directJoin;
  final LocalDiscovery? _localDiscovery;
  final Future<List<String>> Function()? _peerHosts;

  /// Opens a peer listener on a host and port. A test replaces it.
  final ListenPeer _listenPeer;

  /// Runs once an offer's handshake is admitted and before the offer checks
  /// whether it ended meanwhile. A test holds it to end the offer in that gap.
  final Future<void> Function()? _offerAdmitted;

  /// Whether an endpoint another member supplied may be loopback. Only a test
  /// that runs its peers on this machine sets [_peerHosts], so only then.
  bool get _loopbackPeers => _peerHosts != null;

  /// Keys a rotation made but may not have finished installing. A crash
  /// between the server's switch and ours leaves them here; the next sign-in
  /// that the old keys fail settles which ones the server holds.
  _DeviceKeys? _pendingKeys;

  /// The genesis a folder join follows before the pool is stored: the one
  /// whose chain holds the entry the welcome names. Another genesis planted in
  /// the folder would otherwise leave two with no winner, and the join stalls.
  Uint8List? _joinGenesis;
  _Pool? _pool;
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

  /// The welcomes whose join already changed this device. A second accept of
  /// one would leave the pool it joined and wipe its data, so it is refused.
  final Expando<bool> _welcomeSpent = Expando('spent welcomes');

  /// Member side: the peer session each read offer opened, until the offer is
  /// approved and its snapshot sent, declined, or read again. Its offer files
  /// stay with it: they are no route's business, and a server mailbox would
  /// refuse a hello this device did not open.
  final Map<
    String,
    ({PeerSession session, String endpoint, MemoryFolderStore files})
  >
  _peerSessions = {};

  /// Direct offers whose session dropped before the welcome was fully sent.
  /// The new device is admitted but holds no keys, so a retry of admitDevice
  /// says so instead of returning as if the welcome had gone out.
  final Set<String> _droppedPeerOffers = {};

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
    if (poolBytes == null) return;
    final j = _unjson(poolBytes);
    // A record with no routes list is refused by the read below. One that
    // keeps a shared archive for its folder is a form this build never
    // writes, and its archive would not be where the pool reads it.
    if (j.containsKey('folderArchive')) {
      throw const UnreadableStateException('pool');
    }
    final routes = [
      for (final r in j['routes']! as List<Object?>) PoolRoute.fromJson(r),
    ];
    final standIns = {
      for (final e in (j['standIns'] as List<Object?>?) ?? const [])
        PoolRoute.fromJson((e! as Map<String, Object?>)['route']):
            PoolRoute.fromJson((e as Map<String, Object?>)['by']),
    };
    _folder = await _poolFolder(
      j['poolId']! as String,
      routes,
      standIns: standIns,
    );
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
      orphans: {
        for (final e in (j['orphans']! as Map<String, Object?>).entries)
          int.parse(e.key): [
            for (final k in e.value! as List<Object?>) unb64u(k! as String),
          ],
      },
    );
    _pool =
        _Pool(
            keys,
            Uri.parse(j['server']! as String),
            j['protocol']! as int,
            await keys.keyword(),
            ChainState.fromJson(
              app: config.appId,
              poolId: keys.poolId,
              json: j['chain']! as Map<String, Object?>,
            ),
          )
          ..routes = routes
          ..standIns = standIns
          ..wipePending = j['wipePending'] == true
          ..lastFullSyncMs = j['lastFullSyncMs'] as int?
          ..lastFullCheckMs = j['lastFullCheckMs'] as int?
          ..folderSnapshotSeq = j['folderSnapshotSeq']! as int;
    for (final e
        in ((j['memberSeen'] as Map<String, Object?>?) ?? const {}).entries) {
      final v = e.value! as List<Object?>;
      _pool!.memberSeen[e.key] = (seq: v[0]! as int, ms: v[1]! as int);
    }
    for (final e
        in ((j['peerEndpoints'] as Map<String, Object?>?) ?? const {})
            .entries) {
      _pool!.peerEndpoints[e.key] = List<String>.from(
        e.value! as List<Object?>,
      );
    }
    _pool!.departed.addAll(
      ((j['departed'] as List<Object?>?) ?? const []).cast<String>(),
    );
    _members = {
      for (final e in (j['members']! as Map<String, Object?>).entries)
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

  /// This device's identity. Throws [StateError] before [open].
  DeviceIdentity get device => _dev.identity;

  /// The pool this device belongs to, or null when it is in none. Throws
  /// [StateError] before [open].
  PoolMembership? get pool {
    _requireOpen();
    return _pool?.membershipOf();
  }

  /// What the Kodsync server at [server] says about itself, read over this
  /// instance's TLS: the trust anchors in [SyncConfig.trustAnchorsPem] and the
  /// HTTP client it was given. It tells an app whether a server answers before
  /// a pool call, which a plain HTTP request to `/healthz` cannot when the
  /// server's certificate comes from a private CA.
  ///
  /// It needs no pool and no [open], and does not wait behind the calls that
  /// change this device's pool. It waits [SyncConfig.requestTimeout] at most.
  ///
  /// Throws [RouteUnavailableException] when the server cannot be reached or
  /// does not answer in time, and [SyncApiException] for an answer that is not
  /// 2xx or is not a Kodsync server's. [server] must be `https` with no path,
  /// as [SyncConfig.server] is, or it throws [ArgumentError]. The app names
  /// [server] itself, so the app's client dials it, loopback included.
  Future<ServerMeta> serverMeta(Uri server) => reachRoute(
    'the server',
    () => SyncApi(
      Uri.parse(originOf(server) + server.path),
      client: _http,
      requestTimeout: config.requestTimeout,
    ).meta(),
  );

  /// Stops what this instance runs in the background: the peer server and its
  /// relay listen, the offers this device listens on with their reposts, the
  /// peer sessions it holds, and each [changes] stream, which ends at its next
  /// poll. Then closes the HTTP client this instance made. A client the app
  /// passed in is left open. A [serve] or [openOffer] after this throws.
  Future<void> close() async {
    // First, so that a serve or an offer still starting sees it and stops.
    _closed = true;
    await _stopPeerWork();
    if (_ownsHttp) {
      _http.close();
      _memberHttp.close();
    }
  }

  /// Set by [close]: the background work it stops checks it, and [serve] and
  /// [openOffer] refuse to start once it is set.
  bool _closed = false;

  /// Ends what this device runs for peers: its offers, its peer sessions and
  /// its peer server. With [drain], the server's sessions already running
  /// finish first; see [PeerServer.close].
  Future<void> _stopPeerWork({bool drain = true}) async {
    for (final id in _peerOffers.keys.toList()) {
      await _endPeerOffer(id);
    }
    for (final peer in _peerSessions.values.toList()) {
      await peer.session.close();
    }
    _peerSessions.clear();
    await _peerServer?._close(drain: drain);
    _peerServer = null;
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
    return SyncApi(
      base,
      client: _clientFor(server),
      requestTimeout: config.requestTimeout,
    );
  });

  bool _isConfiguredOrigin(Uri server) =>
      originOf(server) == originOf(config.server);

  http.Client _clientFor(Uri server) =>
      _isConfiguredOrigin(server) ? _http : _memberHttp;

  /// Whether a dial to [server] may reach a loopback address. The configured
  /// origin may; any other comes from a member's record, so only a test whose
  /// peers run on this machine may.
  bool _loopbackAllowedFor(Uri server) =>
      _isConfiguredOrigin(server) || _loopbackPeers;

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
    _laneCalls++;
    final run = _exclusiveQueue.then(
      (_) => runZoned(body, zoneValues: {this: true}),
    );
    _exclusiveQueue = run.then<void>(
      (_) {
        _laneCalls--;
      },
      onError: (Object _) {
        _laneCalls--;
      },
    );
    return run;
  }

  /// Where [_exclusive] queues the calls that change this device's pool state.
  Future<void> _exclusiveQueue = Future<void>.value();

  /// Public calls queued on or running in the lane.
  int _laneCalls = 0;

  /// The last folder read that settled, for [status] to answer from while
  /// the lane is busy.
  _SettledRead? _settled;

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
        'orphans': {
          for (final e in p.keys.orphans.entries)
            '${e.key}': [for (final k in e.value) b64u(k)],
        },
        'auths': {
          for (final e in p.keys.auths.entries) '${e.key}': b64u(e.value),
        },
        'folderSnapshotSeq': p.folderSnapshotSeq,
        'chain': p.chain.toJson(),
        'routes': [for (final r in p.routes) r.toJson()],
        if (p.standIns.isNotEmpty)
          'standIns': [
            for (final e in p.standIns.entries)
              {'route': e.key.toJson(), 'by': e.value.toJson()},
          ],
        if (p.peerEndpoints.isNotEmpty) 'peerEndpoints': p.peerEndpoints,
        if (p.departed.isNotEmpty) 'departed': p.departed.toList(),
        if (p.wipePending) 'wipePending': true,
        if (p.lastFullSyncMs != null) 'lastFullSyncMs': p.lastFullSyncMs,
        if (p.lastFullCheckMs != null) 'lastFullCheckMs': p.lastFullCheckMs,
        if (p.memberSeen.isNotEmpty)
          'memberSeen': {
            for (final e in p.memberSeen.entries)
              e.key: [e.value.seq, e.value.ms],
          },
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
    if (pointer == null) {
      // A forget that stopped after its pointer went leaves bodies with no
      // pointer. They hold pool keys, so they are dropped, not kept.
      await _deleteSlots(keep: null);
      return null;
    }
    final slot = _unjson(pointer)['slot'];
    if (slot is! String) throw const UnreadableStateException('pool pointer');
    _poolSlot = slot;
    final body = await _secrets.read('$_poolKey.$slot');
    if (body == null) throw const UnreadableStateException('pool body');
    // A write that stopped after its pointer moved leaves the body it replaced.
    await _deleteSlots(keep: slot);
    return body;
  }

  /// Deletes the pool body slots other than [keep], which null deletes all of.
  Future<void> _deleteSlots({required String? keep}) async {
    for (final slot in const ['a', 'b']) {
      if (slot != keep) await _secrets.delete('$_poolKey.$slot');
    }
  }

  Future<void> _finishWipe(SyncAdapter adapter) async {
    final p = _requirePool;
    await runAppCallback(() => adapter.wipe());
    await _secrets.delete(_folderBasesKey);
    p.wipePending = false;
    await _persistPool();
  }

  /// Queued behind the body write in flight, so that write cannot restore the
  /// slots this deletes.
  Future<void> _forget() => _queuePoolWrite(_forgetNow);

  /// The keys that belong to one pool on this device: its body and slots, and
  /// the state kept beside it. [resetDevice] clears them with the device key.
  List<String> get _poolScopedKeys => [
    _poolKey,
    '$_poolKey.a',
    '$_poolKey.b',
    ..._poolSideKeys,
  ];

  /// The state kept beside a pool's body. A join that replaces the pool
  /// clears it before the new body is stored, so nothing of the old pool, such
  /// as when it first saw an invite or a recovery, counts in the new one.
  List<String> get _poolSideKeys => [
    _folderBasesKey,
    _folderPublishKey,
    _admissionKey,
    _recoverSeenKey,
    _recoverStartKey,
    _inviteSeenKey,
  ];

  Future<void> _forgetNow() async {
    // The peer work goes first: its server would otherwise keep admitting
    // members under the old pool's adapter and advertise its membership tag.
    // No drain: forget can run inside a session, which would wait on itself.
    await _stopPeerWork(drain: false);
    // Dropped before the first delete: a failed delete then leaves no pool in
    // memory to write back over what the delete removed.
    _pool?.keys.dispose();
    _pool = null;
    _folder = null;
    _settled = null;
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    _dropPendingEntropy();
    _poolSlot = null;
    for (final name in _poolScopedKeys) {
      await _secrets.delete(name);
    }
  }

  /// Maps the server's protocol refusal to [IncompatibleProtocolException], so
  /// apps see one exception type for it.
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

  Future<SessionGrant> _openSessionAs(
    Uri server,
    String poolId,
    _DeviceKeys keys,
  ) => _openSessionFor(server, poolId, keys.id, keys.sign);

  /// Registers a pool with [server] from its genesis [chain]. The request
  /// carries a fresh challenge, signed with this device's key over the pool,
  /// so the server takes the pool only from the device its chain names.
  Future<Session> _createFeedPoolOn(
    Uri server, {
    required String poolId,
    required int protocol,
    required Uint8List chain,
    List<Uint8List> entries = const [],
    String? entitlement,
  }) async {
    final api = _apiFor(server);
    final ch = await api.challenge();
    final signature = await wireSign(
      _dev.sign,
      challengeMessage(
        purpose: 'create-pool',
        app: config.appId,
        challenge: ch.challenge,
        poolId: poolId,
        deviceId: _dev.id,
        origin: originOf(server),
      ),
    );
    return api.createFeedPool(
      poolId: poolId,
      app: config.appId,
      protocol: protocol,
      device: _deviceIn(_descriptor),
      chain: chain,
      challenge: ch.challenge,
      signature: signature,
      entries: entries,
      entitlement: entitlement,
    );
  }

  /// A session on [server] for [id] in pool [poolId], signed with [sign]: a
  /// device's own key, or a recovery kit's as [kKitDevice].
  Future<SessionGrant> _openSessionFor(
    Uri server,
    String poolId,
    String id,
    SignKey sign,
  ) async {
    final api = _apiFor(server);
    final ch = await api.challenge();
    final signature = await wireSign(
      sign,
      challengeMessage(
        purpose: 'session',
        app: config.appId,
        challenge: ch.challenge,
        poolId: poolId,
        deviceId: id,
        origin: originOf(server),
      ),
    );
    return _mapProtocol(
      api.createSession(
        poolId: poolId,
        deviceId: id,
        challenge: ch.challenge,
        signature: signature,
        client: config.client,
        library: kLibraryVersion,
        protocolMin: kProtocolMin,
        protocolMax: kProtocolMax,
      ),
    );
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

  // ---- pool creation and recovery ----------------------------------------

  /// The naming key every wrap of one pool must carry. A wrap that names
  /// another key is refused: the ids of its records would not be this pool's.
  static Uint8List _commonNaming(Uint8List? seen, Uint8List found) {
    if (seen != null && !constantTimeEquals(seen, found)) {
      throw const IntegrityException('wraps carry different naming keys');
    }
    return found;
  }

  /// The epoch keys this device holds, each with the auth value the verified
  /// chain binds it to. Epoch 1 has no rotate entry; its auth is zero. An auth
  /// whose predecessor is gone cannot be recomputed, so it is checked against
  /// the commitment alone.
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
        final form = await commitmentForm(
          binding.authHash,
          epoch: e,
          key: keys.key(e),
          naming: keys.naming,
          auth: auth,
        );
        if (form == null) {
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
    try {
      final report = await _withPeer(
        deviceId,
        endpoints,
        relay,
        (session, {dialed, relayed = false}) => _exchangeOn(
          session,
          adapter,
          endpoint: ownEndpoint,
          dialed: dialed,
          relayed: relayed,
        ),
      );
      return PeerRoundOutcome(deviceId, report: report);
    } on Object catch (e) {
      return PeerRoundOutcome(deviceId, error: e);
    }
  }

  /// Runs [run] on a session with [deviceId]: on the first direct endpoint
  /// whose session opens, else on the relay when [relay] names one. Throws the
  /// last failure when no session opens. Only a dial or handshake that fails
  /// moves on: once a session is open its run is the one attempt, so a member
  /// that holds a session for its whole budget and then breaks it does not
  /// get that budget again on each of its addresses.
  Future<T> _withPeer<T>(
    String deviceId,
    List<String> endpoints,
    Uint8List? relay,
    Future<T> Function(PeerSession session, {String? dialed, bool relayed}) run,
  ) async {
    Object error = const PeerUnreachableException('no endpoint to dial');
    for (final endpoint in endpoints) {
      final PeerSession session;
      try {
        final (host, port) = _splitEndpoint(endpoint);
        session = await openPeerSession(
          await dialPeer(
            host,
            port,
            timeout: kPeerDirectTimeout,
            allowLoopback: _loopbackPeers,
          ),
          initiator: true,
          expectPeer: deviceId,
          // A member's listener drops a handshake not done by then, so a
          // longer wait only holds the round on an address that answers the
          // connect and says nothing.
          timeout: kInboundHandshakeMax,
        );
      } on Object catch (e) {
        error = e;
        continue;
      }
      return run(session, dialed: endpoint);
    }
    if (relay == null) throw error;
    final session = await openPeerSession(
      await dialRelay(
        _requirePool.server,
        relay,
        anchorsPem: config.trustAnchorsPem,
        allowLoopback: _loopbackAllowedFor(_requirePool.server),
      ),
      initiator: true,
      expectPeer: deviceId,
    );
    return run(session, relayed: true);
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

  /// Makes a pool with this device as its first member. Its [routes] are
  /// where its files live off the devices: a Kodsync server
  /// ([PoolRoute.server], the app's by default), shared folders
  /// ([PoolRoute.folder], opened by the constructor's openFolder) and the
  /// members themselves ([PoolRoute.peers]). Every device keeps its own replica
  /// in the constructor's deviceFolder and syncs it with each route it
  /// reaches, so a pool with more than one route goes on when one is down.
  /// Devices that join later follow the pool's routes without choosing;
  /// [addRoute] and [removeRoute] change them later.
  ///
  /// A server that gates pool creation wants an [entitlement] token. The
  /// callback gets the new pool id and the server's origin, and returns the
  /// token the app's own backend signed for both after checking the purchase.
  /// The token names that origin, so it cannot create pools on another server.
  Future<RecoveryKit> createPool({
    List<PoolRoute> routes = const [PoolRoute.server()],
    Future<String> Function(String poolId, String origin)? entitlement,
  }) => _exclusive(() async {
    _requireOpen();
    if (_pool != null) throw const AlreadyInPoolException();
    if (routes.isEmpty) {
      throw ArgumentError.value(routes, 'routes', 'a pool needs a route');
    }
    if (routes.length > kMaxPoolRoutes) {
      throw ArgumentError.value(
        routes,
        'routes',
        'a pool lists at most $kMaxPoolRoutes routes',
      );
    }
    if (entitlement != null && !routes.any((r) => r is ServerPoolRoute)) {
      throw ArgumentError('a pool with no server has no creation to gate');
    }
    return _createFolderPool(routes, entitlement: entitlement);
  });

  /// Adds [route] to this feed pool. Every member learns it at its next
  /// sync, and the new route gets the pool's files from this device's
  /// replica now. A route the app cannot open, such as a folder without an
  /// [OpenFolder], throws before anything is written; one that cannot be
  /// reached throws after it is listed, and catches up on a later sync.
  Future<void> addRoute(PoolRoute route) => _exclusive(() async {
    final p = _requirePool;
    route = _resolveRoute(route);
    if (p.routes.contains(route)) return;
    if (p.routes.length >= kMaxPoolRoutes) {
      throw StateError('the pool lists $kMaxPoolRoutes routes already');
    }
    await _changeRoutes(p, [...p.routes, route], route);
  });

  /// Puts [to] in the place of [from], as when the pool's server moved to a
  /// new address. [to] is set up as [addRoute] sets up a route, and a server
  /// that cannot be reached throws before anything changes; [from] need not
  /// answer. Members learn the move through the pool's other routes. One
  /// that reached the pool only through [from] makes the same move itself.
  Future<void> moveRoute(PoolRoute from, PoolRoute to) => _exclusive(() async {
    final p = _requirePool;
    from = _resolveRoute(from);
    to = _resolveRoute(to);
    if (!p.routes.contains(from)) {
      throw ArgumentError.value(from, 'from', 'not a route of this pool');
    }
    if (from == to) return;
    await _changeRoutes(
      p,
      [
        for (final r in p.routes)
          if (r == from) to else if (r != to) r,
      ],
      to,
      drop: [from],
    );
  });

  /// Lists [next] as the pool's routes and drops [drop]. [added] is set up
  /// first: a folder the person names must open now, and a server must take
  /// the pool, so a route that cannot be set up changes nothing. Every route
  /// then gets the pool's files from this device's replica.
  Future<void> _changeRoutes(
    _Pool p,
    List<PoolRoute> next,
    PoolRoute added, {
    List<PoolRoute> drop = const [],
  }) async {
    // A folder the person adds now must open now; one the pool already lists
    // and this app cannot open is merely skipped when the pool opens.
    if (added case FolderPoolRoute(:final descriptor)) {
      await _openSharedFolder(descriptor);
    }
    final folder = await _folderOf(p, next);
    if (added case ServerPoolRoute(:final origin?)) {
      await _registerOn(origin, p);
    }
    // The record goes out on the new routes: a route being replaced may be
    // the one that answers no more.
    final reached = _folder;
    _folder = folder;
    try {
      await _writeRoutes(next, drop: drop);
    } on Object {
      _folder = reached;
      rethrow;
    }
    p.routes = next;
    await _persistPool();
    final store = folder.store;
    if (store is PoolStore) {
      await store.catchUp(folder.archive, strict: true, self: _dev.id);
    }
  }

  /// Makes the pool known to a server added as a route. The chain entries
  /// show the server that this device is a member and who else may write.
  /// A server that knows the pool already is left as it is.
  Future<void> _registerOn(Uri origin, _Pool p) async {
    final entries = await _chainEntries();
    try {
      await reachRoute(
        'the server',
        () => _createFeedPoolOn(
          origin,
          poolId: p.keys.poolId,
          protocol: p.protocol,
          chain: entries.first,
          entries: entries.sublist(1),
        ),
      );
    } on SyncApiException catch (e) {
      if (e.code != 'pool_exists') rethrow;
    }
  }

  /// Every chain entry the pool's feeds carry, by seq, genesis first. A
  /// server takes the pool only from a device the entries admit, so it is
  /// sent them all; it applies each by the chain's rules and skips the rest.
  Future<List<Uint8List>> _chainEntries() async {
    final store = _requireFolder.store;
    final byHash = <String, ChainEntry>{};
    for (final device in await store.list('feeds')) {
      if (!isFolderDeviceName(device)) continue;
      // A feed the store refuses is skipped, as the sync refuses it; the
      // entries of the feeds that do read still reach the server.
      final names = await listReadable(store, 'feeds/$device');
      if (names == null) continue;
      for (final name in names) {
        if (!name.endsWith('.seg')) continue;
        // The server verifies each entry, so every copy that parses goes up:
        // a copy a route garbled must not stop the honest one from being sent.
        for (final raw in await copiesOf(store, 'feeds/$device/$name')) {
          final Segment segment;
          try {
            segment = Segment.parse(raw);
          } on FormatException {
            continue;
          }
          for (final e in segment.entries) {
            if (e.kind != FeedKind.chain) continue;
            final ChainEntry entry;
            try {
              entry = ChainEntry.parse(e.bytes);
            } on FormatException {
              continue;
            }
            byHash[b64u(await sha512(e.bytes))] = entry;
          }
        }
      }
    }
    final entries = byHash.values.toList()
      ..sort((a, b) => a.seq.compareTo(b.seq));
    if (entries.isEmpty || entries.first.kind != ChainKind.genesis) {
      throw const IntegrityException('the pool holds no genesis entry');
    }
    return [for (final e in entries) e.raw];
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

  /// Draws a kit: entropy for its words, and seeds for its keys, all from the
  /// RBG. Nothing about the keys comes from the words.
  _PendingKit _drawKit() => (
    entropy: randomBytes(_random, kRecoveryEntropyBytes),
    signSeed: drawSignSeed(_random),
    kemSeed: drawKemSeed(_random),
  );

  /// Makes the words of a replacement kit. Nothing is sent to the server: the new kit's
  /// package goes into the chain when [confirmRecoveryKit] makes it live, and
  /// until then the current kit keeps recovering. The words are stored with
  /// the pool first, so a crash after this returns still leaves
  /// [pendingRecoveryKit] to show them again. An unconfirmed kit made before
  /// this one is dropped here.
  Future<RecoveryKit> newRecoveryKit() => _exclusive(() async {
    final p = _requirePool;
    await _folderKitView(p);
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
    final pending = _pendingKit;
    if (pending == null) {
      throw StateError('No pending recovery kit. Call newRecoveryKit first.');
    }
    return _confirmFolderRecoveryKit(pending);
  });

  /// Opens a recovery of the pool the kit belongs to, through [route], where
  /// the pool's files live: its server (the app's by default), a shared
  /// folder, or its peers. Nothing is wiped and no member key is used: the
  /// device waits until [completeRecovery] succeeds after the wait, which a
  /// route's clock measures, and any member may veto the attempt meanwhile.
  Future<RecoveryAttempt> recover({
    required String poolId,
    required String words,
    PoolRoute route = const PoolRoute.server(),
  }) async => _exclusive(() async {
    final r = _resolveRoute(route);
    final at = await _recoveryRoute(poolId, words, r);
    return r is PeersPoolRoute
        ? _startPeerRecovery(at.folder, config.server, at.id, at.kit)
        : _startFolderRecovery(at.folder, at.id, at.kit);
  });

  /// Completes this device's open recovery once the wait has passed, then
  /// joins the pool through the same [route] as [recover]. Wipes this
  /// device's app data and sync state first, like joining by offer.
  Future<PoolMembership> completeRecovery({
    required String poolId,
    required String words,
    required SyncAdapter adapter,
    PoolRoute route = const PoolRoute.server(),
  }) => _exclusive(() async {
    final r = _resolveRoute(route);
    final at = await _recoveryRoute(poolId, words, r);
    if (r is PeersPoolRoute) {
      return _completePeerRecovery(
        at.id,
        at.kit,
        adapter,
        at.folder,
        config.server,
      );
    }
    final membership = await _completeFolderRecovery(
      at.id,
      at.kit,
      adapter,
      at.folder,
      routes: [r],
    );
    // In, this device signs in as itself, no longer as the kit.
    if (r is ServerPoolRoute) await _reopenRoutes();
    return membership;
  });

  /// The pool's files through [route], already resolved, for a recovery by a
  /// device in no pool, and the kit [words] open there.
  Future<({String id, FolderMode folder, _KitKeyRecord kit})> _recoveryRoute(
    String poolId,
    String words,
    PoolRoute route,
  ) async {
    if (_pool != null) throw const AlreadyInPoolException();
    final id = normalizePoolId(poolId);
    if (id == null) throw const InvalidCodeException('Not a pool id.');
    switch (route) {
      case PeersPoolRoute():
        final device = await _poolFolder(id, const [PoolRoute.peers()]);
        return (
          id: id,
          folder: device,
          kit: await _peerKit(words, id, config.server),
        );
      case final FolderPoolRoute folder:
        final shared = await _poolFolder(id, [folder]);
        return (
          id: id,
          folder: shared,
          kit: await _folderKit(await _readFolderView(shared, id), words),
        );
      case final ServerPoolRoute server:
        final kit = await _serverKit(_apiFor(server.origin!), words);
        final store = await _poolFolder(id, [server], kit: kit.sign);
        return (
          id: id,
          folder: store,
          kit: await _folderKit(await _readFolderView(store, id), words),
        );
    }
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
    final chainKitId = (await _exclusive(
      () => _readFolderView(_requireFolder, p.keys.poolId),
    )).chain.kitId;
    return chainKitId != null &&
        constantTimeEquals(await kitIdOf(entropy), chainKitId);
  }

  /// Vetoes the open recovery of [deviceId]. The device is refused, and the
  /// pool's kit is due for replacement: until [confirmRecoveryKit] lands, no
  /// recovery starts, and any active member may replace the kit.
  Future<void> vetoRecovery(String deviceId) => _exclusive(() {
    return _vetoFolderRecovery(deviceId);
  });

  /// Vetoes the open recovery of [deviceId] and makes a replacement kit. Its
  /// words are returned as [newRecoveryKit] does; call [confirmRecoveryKit]
  /// once they are stored.
  Future<RecoveryKit> vetoRecoveryAndReplaceKit(String deviceId) =>
      _exclusive(() async {
        // Checked before the veto: a veto that landed would leave the kit to
        // be replaced, and this device could then fail to make one.
        await _folderKitView(_requirePool);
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

  /// The kit of [words] as the server holds it under the words' id. No
  /// package under that id means the words are not this pool's kit.
  Future<_KitKeyRecord> _serverKit(SyncApi api, String words) async {
    final entropy = await _entropyOf(words);
    final Uint8List package;
    try {
      final kitId = await kitIdOf(entropy);
      package = await reachRoute('the server', () => api.getKit(kitId));
    } on SyncApiException catch (e) {
      if (e.code == 'kit_not_found') throw const WrongRecoveryWordsException();
      rethrow;
    }
    return _openKit(entropy, package);
  }

  /// The kit of [words] as a feed pool's chain names it: the package of the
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

  MemberRecord _ownRecord() {
    final d = _descriptor;
    return MemberRecord(
      name: d.name,
      platform: d.platform,
      client: d.client,
      library: d.library,
      protocolMin: d.protocolMin,
      protocolMax: d.protocolMax,
    );
  }

  // ---- offers: new device ------------------------------------------------

  /// Opens an offer and returns what the screen shows. A new device does not
  /// know which kind of pool it will join, so the offer goes out on every
  /// route this device has, and the member's pool takes the one it uses:
  ///
  /// - posted on [server]'s offer mailbox, the app's server by default;
  /// - served on a listener at this device's network addresses, which the QR
  ///   names, for a member that reaches this device directly, unless the
  ///   constructor's directJoin is false;
  /// - written into each of the constructor's joinFolders, for a pool with that
  ///   folder route.
  ///
  /// A route that fails is left out, so an unreachable server still leaves
  /// the others. Throws the server's error only when no route works.
  ///
  /// With [viaServer] false the offer contacts no server: no mailbox post, no
  /// endpoint post, and the QR names none. Only a member that reaches this
  /// device directly, or shares one of the joinFolders, can answer it. Throws
  /// [DeviceUnreachableException] when neither route is open.
  Future<JoinOffer> openOffer({
    required SyncAdapter adapter,
    Uri? server,
    bool viaServer = true,
  }) => _exclusive(() async {
    if (_closed) throw const KodsyncException('this client is closed');
    final srv = server ?? config.server;
    checkServer(srv);
    final secret = randomBytes(_random, kOfferSecretBytes);
    final keys = await OfferKeys.fromSecret(config.appId, secret);
    final eph = KemKey.fromSeed(drawKemSeed(_random));
    final nonce = randomBytes(_random, kOfferNonceBytes);
    final helloBlob = await _sealOfferHello(adapter, keys, eph, nonce);
    final routes = <OfferRoute>[];
    final owner = b64u(randomBytes(_random, kKeyBytes));
    // The server post and the direct listener start together, so a server
    // that hangs delays the code by one wait at most.
    final serverBox = viaServer ? ServerMailbox(_apiFor(srv), owner) : null;
    final posting = serverBox == null
        ? null
        : writeFolderHello(
            folder: serverBox,
            keys: keys,
            blob: helloBlob,
          ).then<Object>(
            (_) => serverBox,
            onError: (Object e, StackTrace st) => (e, st),
          );
    final mailbox = MemoryFolderStore();
    final peer = _directJoin
        ? await _startPeerOffer(
            keys,
            helloBlob,
            mailbox,
            viaServer ? srv : null,
          )
        : null;
    if (peer != null) routes.add(PeerRoute(mailbox));
    var expiresAt = _clock().add(kInviteWindow);
    Object? serverError;
    StackTrace? serverStack;
    switch (await posting) {
      case final ServerMailbox box:
        routes.add(ServerRoute(srv, box));
      case (final Object e, final StackTrace st):
        serverError = e;
        serverStack = st;
    }
    expiresAt = await _postToJoinFolders(keys, helloBlob, routes) ?? expiresAt;
    if (routes.isEmpty) {
      if (serverError == null) throw const DeviceUnreachableException();
      Error.throwWithStackTrace(serverError, serverStack!);
    }
    return JoinOffer(
      qrText: buildQrText(
        app: config.appId,
        secret: secret,
        server: viaServer ? srv : null,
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

  /// The offer's hello, sealed once: every route carries these bytes, and both
  /// sides hash them into the digits.
  Future<Uint8List> _sealOfferHello(
    SyncAdapter adapter,
    OfferKeys keys,
    KemKey eph,
    Uint8List nonce,
  ) async {
    final p = _pool;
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
    return sealHello(keys: keys, hello: hello, random: _random);
  }

  /// Writes the offer's hello into each joined folder that opens and adds the
  /// folder routes. The time the offer then runs until, when one opened; null
  /// when none did.
  Future<DateTime?> _postToJoinFolders(
    OfferKeys keys,
    Uint8List helloBlob,
    List<OfferRoute> routes,
  ) async {
    DateTime? expiresAt;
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
    return expiresAt;
  }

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
    if (route is PeerRoute) {
      await _endPeerOffer(offer.offerId, removeFiles: true);
    } else {
      await deleteFolderOffer(folder: route.store, keys: offer.keys);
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
  /// A device already in a pool leaves it and loses its synced rows when it
  /// joins another. Then [confirmReplace] gets the current pool's keyword once
  /// the welcome arrives, and the join goes on only when it returns true;
  /// without it such a device is refused at once with
  /// [AlreadyInPoolException], before any offer opens.
  ///
  /// Returns the new membership. Use [openOffer] and [acceptWelcome] directly
  /// to show the welcome's keyword or to choose [deleteOldPoolIfLast].
  Future<PoolMembership?> joinPool({
    required SyncAdapter adapter,
    required FutureOr<void> Function(String qrText) showQr,
    required FutureOr<bool> Function(String digits) confirmDigits,
    FutureOr<bool> Function(String currentKeyword)? confirmReplace,
    Uri? server,
    bool viaServer = true,
    bool Function()? cancelled,
  }) async {
    if (_pool != null && confirmReplace == null) {
      throw const AlreadyInPoolException();
    }
    final offer = await openOffer(
      adapter: adapter,
      server: server,
      viaServer: viaServer,
    );
    try {
      await showQr(offer.qrText);
      var refused = false;
      final welcome = await waitForWelcome(
        offer,
        cancelled: () => refused || (cancelled?.call() ?? false),
        onDigits: (digits) async => refused = !await confirmDigits(digits),
      );
      final replacing = welcome?.replacesPoolKeyword;
      if (welcome == null ||
          refused ||
          (replacing != null && !await confirmReplace!(replacing))) {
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
          if (cancelled?.call() ?? false) return null;
        }
        if (digits != null) {
          final blob = await _routeWelcome(offer, offer.route!);
          if (blob != null) return await _openWelcome(offer, blob, digits);
        }
      } on OfferExpiredException {
        // The server ended the offer on its own clock before this device's.
        return null;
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
      } on OfferExpiredException {
        // The route's offer ended, withdrawn or expired: it answers nobody.
        offer.routes.remove(route);
        read = true;
        continue;
      } on Object catch (e, st) {
        failure ??= e;
        stack ??= st;
      }
    }
    if (!read && failure != null) Error.throwWithStackTrace(failure, stack!);
    return null;
  }

  Future<Uint8List?> _routeAnswer(JoinOffer offer, OfferRoute route) async {
    final answer = await readFolderAnswer(
      folder: route.store,
      keys: offer.keys,
    );
    if (answer == null && route is PeerRoute) {
      _throwPeerOfferFailure(offer.offerId);
    }
    return answer;
  }

  Future<Uint8List?> _routeWelcome(JoinOffer offer, OfferRoute route) async {
    final welcome = await readFolderWelcome(
      folder: route.store,
      keys: offer.keys,
    );
    if (welcome == null && route is PeerRoute) {
      _throwPeerOfferFailure(offer.offerId);
    }
    return welcome;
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
    await writeOnceOrSame(route.store, revealPath(offer.offerId), reveal);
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

  /// Opens [blob] with the offer's one-time key. A welcome that does not open
  /// under it is a re-welcome, sealed to the box key the chain registers for
  /// this device, so that key is tried next. The refusal of the last try is
  /// thrown.
  Future<Welcome> _openSealedWelcome(
    JoinOffer offer,
    Uint8List blob,
    Uint8List signPub,
  ) async {
    try {
      return await openWelcome(
        keys: offer.keys,
        app: config.appId,
        deviceId: _dev.id,
        ephemeral: offer.ephemeral,
        signPub: signPub,
        blob: blob,
      );
    } on IntegrityException catch (first) {
      try {
        return await openWelcome(
          keys: offer.keys,
          app: config.appId,
          deviceId: _dev.id,
          ephemeral: _dev.box,
          signPub: signPub,
          blob: blob,
        );
      } on IntegrityException {
        // The one-time key's refusal says what is wrong with the welcome, such
        // as a signature another key made.
        throw first;
      }
    }
  }

  Future<IncomingWelcome> _openWelcome(
    JoinOffer offer,
    Uint8List blob,
    String digits,
  ) async {
    // Set by _reveal, which the digits come after.
    final from = offer.answerFrom!;
    final welcome = await _openSealedWelcome(offer, blob, from.signPub);
    // The person confirmed digits that cover the answer, and the answer names
    // the pool, the member and the key that welcome. A welcome from anyone else,
    // such as another holder of the QR racing the member, is refused.
    if (welcome.poolId != from.poolId || welcome.invitedById != from.memberId) {
      throw const IntegrityException(
        'the welcome does not come from the member that answered',
      );
    }
    // The epoch keys and their chain bindings are checked in acceptWelcome,
    // where the chain is read. Here only the shape is checked.
    if (!welcome.epochs.containsKey(welcome.currentEpoch)) {
      throw const IntegrityException('welcome epochs are incomplete');
    }
    final route = offer.route!;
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
    final routes = welcome.routes;
    // This device keeps reaching the folder the way it found the offer.
    final standIns = route is FolderRoute
        ? _standIns(routes, route.descriptor)
        : const <PoolRoute, PoolRoute>{};
    // A probe reads the pool's files for the inviter key check and writes
    // nothing. Only an open that passes the check moves the offer's files.
    Future<FolderMode> open({bool probe = false}) async {
      final mailbox = route is PeerRoute && welcome.peer ? route.mailbox : null;
      if (probe && mailbox != null) {
        // The offer's feed files are read where they arrived. The device's
        // replica stays as it was, and it reads as a pool with no clock.
        final device = _deviceFolder ?? (throw const FolderRequiredException());
        return FolderMode(
          store: PoolStore(mailbox, const []),
          archive: _ProbeArchive(scopeToPool(device, welcome.poolId).archive),
          limits: device.limits,
        );
      }
      final folder = await _poolFolder(
        welcome.poolId,
        routes,
        standIns: standIns,
        probe: probe,
      );
      if (mailbox != null) {
        await _movePeerOfferFiles(offer.offerId, mailbox, folder.store);
      }
      return folder;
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
      replacesPoolKeyword: _pool?.keyword,
      compatibility: compatibility,
      digits: digits,
      invitedBySignPub: from.signPub,
      open: open,
      routes: routes,
      standIns: standIns,
    );
  }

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

  /// Joins the pool the welcome names: leaves the old pool, wipes local data and
  /// state, then writes the member record and pulls. A failure before the join
  /// changes this device leaves the old pool and data in place, and the call can
  /// be made again.
  ///
  /// [digits] is what the person read off the screen as matching the
  /// member's. Nothing is accepted without it, so a welcome from someone who
  /// answered the QR first cannot be taken silently.
  ///
  /// A welcome is spent once the join changes this device. A later call with
  /// the same welcome throws [StateError]. When the join landed, [pool] names the
  /// welcome's pool, and the first sync that failed is finished with [sync];
  /// otherwise a new offer starts the join again.
  Future<void> acceptWelcome(
    IncomingWelcome welcome, {
    required String digits,
    required SyncAdapter adapter,
    bool deleteOldPoolIfLast = false,
  }) => _exclusive(() async {
    if (_welcomeSpent[welcome] ?? false) {
      throw StateError(
        _pool?.keys.poolId == welcome.welcome.poolId
            ? 'This welcome was already accepted. Call sync to finish a join '
                  'that landed.'
            : 'This welcome was already accepted and its join did not land. '
                  'Make a new offer.',
      );
    }
    // Six digits give about 20 bits, so a second guess at the same offer would
    // be a real chance to pass. One try per offer; a new offer is a new join.
    final offer = [
      welcome.welcome.poolId,
      welcome.welcome.deviceId,
      welcome.welcome.invitedAtMs,
    ].join('|');
    if (_refusedOffers.contains(offer) ||
        digits.replaceAll(' ', '') != welcome.digits.replaceAll(' ', '')) {
      _refusedOffers.add(offer);
      throw const DigitsMismatchException();
    }
    // Checked again here: the welcome may have been made before this device
    // joined the pool it names.
    if (welcome.compatibility == Compatibility.alreadyMember ||
        _pool?.keys.poolId == welcome.welcome.poolId) {
      throw const AlreadyInPoolException();
    }
    if (welcome.compatibility != Compatibility.ok) {
      throw IncompatibleProtocolException(
        poolProtocol: welcome.protocol,
        deviceMin: kProtocolMin,
        deviceMax: kProtocolMax,
      );
    }
    return _acceptFolderWelcome(
      welcome,
      adapter: adapter,
      deleteOldPoolIfLast: deleteOldPoolIfLast,
    );
  });

  // ---- offers: existing member -------------------------------------------

  /// Reads the QR text a joining device shows and says who is asking. This
  /// offer is read from the server's mailbox or a folder route when the new
  /// device wrote it there, and otherwise from the new device, dialed at the
  /// addresses the QR names. Throws [InvalidCodeException],
  /// [OfferExpiredException], [OfferTakenException] or
  /// [DeviceUnreachableException].
  Future<OfferPreview> readOffer(String qrText) async {
    final p = _requirePool;
    final qr = parseQrText(qrText.trim(), expectedApp: config.appId);
    final keys = await OfferKeys.fromSecret(config.appId, qr.secret);
    // A hello on one of the pool's routes, a shared folder or the server's
    // offer mailbox, needs no network path between the two devices.
    bool inStore;
    try {
      inStore =
          (await _requireFolder.store.read(helloPath(keys.offerId)))
              ?.isNotEmpty ??
          false;
    } on OfferExpiredException {
      // A server mailbox that holds no such offer.
      inStore = false;
    }
    if (inStore) return _readFolderOffer(keys);
    final fingerprint = qr.fingerprint;
    if (fingerprint == null) {
      // A code that names a server this pool does not use reaches this pool
      // only through a route the pool has; none held the hello.
      final named = qr.server;
      if (named != null &&
          !p.routes.any(
            (r) =>
                r is ServerPoolRoute && originOf(r.origin!) == originOf(named),
          )) {
        throw const InvalidCodeException('This offer cannot join this pool.');
      }
      if (p.routes.any((r) => r is! PeersPoolRoute)) {
        throw const OfferExpiredException();
      }
      throw const DeviceUnreachableException();
    }
    return _readPeerOffer(keys, qr.endpoints, fingerprint, p.server);
  }

  /// Whether this pool can take the device that sent [hello].
  Compatibility _offerCompatibility(Hello hello, _Pool p) {
    if (hello.app != config.appId) return Compatibility.appMismatch;
    if (hello.poolId == p.keys.poolId) return Compatibility.alreadyMember;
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
    return _answerFolderOffer(preview);
  }

  /// Waits for the new device's reveal, checks it against the commitment in
  /// its hello, and returns the digits both screens show. The person checks
  /// they match; then call [admitDevice].
  Future<String> confirmationDigits(OfferApproval approval) async {
    final digits = await _confirmFolderDigits(approval);
    _confirmedDigits[approval] = digits;
    return digits;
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
    // The admission is appended to this device's feed, so it waits for a
    // running sync: two appends at once would take the same seq.
    await _exclusive(() => _admitFolderDevice(approval));
    await _servePeerSnapshot(approval.preview);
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
    if (!await confirmDigits(await confirmationDigits(approval))) {
      await _dropPeerSession(preview.keys.offerId);
      return false;
    }
    await admitDevice(approval);
    return waitForJoin(preview, cancelled: cancelled);
  }

  /// Polls until the invited device is active. False on cancel, expiry or
  /// when the server no longer lists the device.
  Future<bool> waitForJoin(
    OfferPreview preview, {
    bool Function()? cancelled,
  }) async {
    return _waitForFolderJoin(preview, cancelled: cancelled);
  }

  // ---- pool management ---------------------------------------------------

  /// Unknown age (no receipt time) is not flagged: nothing says the kit is old.
  bool _recoveryKitOld(_Pool p) {
    final setAt = p.chain.kitReceivedAt;
    if (setAt == null) return false;
    final ageSecs = _clock().millisecondsSinceEpoch ~/ 1000 - setAt;
    return ageSecs > kRecoveryKitMaxAge.inSeconds;
  }

  /// The pool's state as this device has verified it. Reads the folder once
  /// and advances the verified chain, so it never shows an older head than a
  /// sync already stored. Throws [NotInPoolException] when this device is in no
  /// pool.
  ///
  /// While another call holds the lane (a sync, a poll, a write), the answer is
  /// the last folder read that settled, with the pool's in-memory state, and
  /// the call does not wait. It may then be older than that call's result. With
  /// the lane free, or before any read settled, it reads the folder as usual.
  Future<PoolStatus> status() {
    final busy =
        _laneCalls > 0 && Zone.current[this] == null && !inAppCallback();
    final settled = busy ? _settledStatus() : null;
    if (settled != null) return Future.value(settled);
    return _exclusive(_folderStatus);
  }

  /// Replaces this device's own keys after a suspected leak of its secure
  /// storage. Other members keep trusting the device throughout, and the pool
  /// key rotates on the next sync, since the old keys may be in someone else's
  /// hands.
  Future<void> rotateDeviceKeys() => _exclusive(() async {
    return _rekeyFolder();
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

  /// Removes another device and tombstones its member record. The key rotates
  /// before this returns when this device can rotate it; otherwise the next
  /// member that syncs does. With peers alone the removal is in this device's
  /// feed, and each other member learns it at this device's next exchange with
  /// it, which a sync runs.
  Future<void> removeDevice(String deviceId) => _exclusive(() async {
    if (deviceId == _dev.id) {
      throw ArgumentError.value(deviceId, 'deviceId', 'use leavePool');
    }
    return _removeFolderDevice(deviceId);
  });

  /// Leaves the pool. Any device may, whatever the others do. When no other
  /// device is active and [deletePoolIfLast] is set, the pool is deleted on
  /// every route instead, as by [deletePool].
  /// Throws, keeping the pool, when the removal reaches no route. With peers
  /// alone, the removal reaches the pool when one member takes this device's
  /// feed through it; until one does, this throws and a later call tries
  /// again. Local data is wiped unless [wipeLocalData] is false.
  Future<void> leavePool({
    required SyncAdapter adapter,
    bool deletePoolIfLast = false,
    bool wipeLocalData = true,
  }) => _exclusive(() async {
    if (_pool == null) throw const NotInPoolException();
    await _leaveFolderPool(deleteIfLast: deletePoolIfLast);
    await _wipeThenForget(adapter, wipeLocalData);
  });

  /// Wipes the app's data when [wipe] is set, then forgets the pool. The wipe
  /// is marked pending in the stored pool first, as a join marks it, so a
  /// crash before the wipe ends leaves the pool stored and the next sync
  /// finishes the wipe.
  Future<void> _wipeThenForget(SyncAdapter adapter, bool wipe) async {
    if (wipe) {
      _requirePool.wipePending = true;
      await _persistPool();
      await runAppCallback(() => adapter.wipe());
    }
    await _forget();
  }

  /// Deletes everything the library stored for this app on this device: the
  /// device identity, the pool, and the sync state. Works before [open], so an
  /// app can recover from [UnreadableStateException]. No server or folder is
  /// told: other devices still list this one until a member removes it. Local
  /// app data stays. After it, [open] makes a new device identity. Call it
  /// while no other call on this instance is running.
  Future<void> resetDevice() async {
    // Live peer offers, sessions and the peer server belong to the old
    // identity; they stop first.
    await _stopPeerWork();
    // The pool goes before the device key: a reset cut short then leaves an
    // identity with no pool, never a pool that a fresh identity would load.
    // Behind any pool write in flight, which would otherwise restore the slots.
    await _queuePoolWrite(() async {
      for (final name in [..._poolScopedKeys, _peerPortKey, _deviceKey]) {
        await _secrets.delete(name);
      }
      _pool?.keys.dispose();
      _pool = null;
      _folder = null;
      _poolSlot = null;
      _members = {};
      _recoveryKit = null;
      _recoveryUnsent = false;
      _dropPendingEntropy();
    });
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
    await _wipeThenForget(adapter, wipeLocalData);
  });

  /// Deletes the pool's files on every route, for every device, and forgets
  /// it here. Any active member may. Throws, keeping the pool, while any route
  /// cannot be reached; a route that is down is found before anything is
  /// written. With peers alone, every other active member must take the
  /// tombstone before this device forgets the pool, and a member that takes it
  /// forgets the pool too. A retry reaches the members still missing it. Local
  /// app data stays: the app wipes it if it wants to.
  Future<void> deletePool() => _exclusive(() async {
    await _deleteFolderPool();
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
          if (round > 1) present = await _storedChunks(plan, bytes.length);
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
      final sealed = await _folderBlobChunk(p, ref, i);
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

  /// Deletes the blob's chunks from the pool's routes and this device's
  /// replica, and frees their bytes. In a pool with peers alone, another
  /// member's copy stays until that device deletes it too.
  Future<void> deleteBlob(BlobRef ref) => deleteBlobId(ref.id);

  /// Deletes a blob's chunks by id alone: for an upload that never finished,
  /// whose id the app kept from `onStart` but which has no [BlobRef].
  Future<void> deleteBlobId(String blobId) async {
    return _deleteFolderBlob(blobId);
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
    return _putFolderBlobChunk(plan.id, index, sealed);
  }

  /// The chunks of [plan] the server holds, read back one by one. A retry
  /// skips what reads back whole; a listed name the server cannot back would
  /// otherwise leave a gap that the upload reports as finished.
  Future<Set<int>> _storedChunks(_BlobPlan plan, int length) async {
    final stored = <int>{};
    final store = _requireFolder.store;
    final dir = _folderBlobDir(plan.id);
    // Opening a chunk reads only the ref's id, key and count.
    final probe = plan.ref(length: length, sha512: Uint8List(kHashBytes));
    for (final i in _chunkIndices(await store.list(dir))) {
      if (i < 0 || i >= plan.count) {
        throw IntegrityException('server lists chunk $i outside the blob');
      }
      // A listing is not proof, nor is a full size: a chunk counts only once
      // it opens under this blob's key at its index. Another writer's bytes
      // under the name are uploaded again, which the write-once check refuses.
      final sealed = await store.read('$dir/$i.chunk');
      if (sealed == null) continue;
      try {
        await openBlobChunk(
          ref: probe,
          app: config.appId,
          poolId: _requirePool.keys.poolId,
          index: i,
          sealed: sealed,
        );
        stored.add(i);
      } on IntegrityException {
        continue;
      }
    }
    return stored;
  }

  // ---- data sync ---------------------------------------------------------

  /// Live change notices for this device's pool. Each event means something may
  /// have changed: call [sync] on it. Events carry no content, so an app that
  /// ignores their kind loses nothing, and the stream never needs keys.
  ///
  /// Reads the pool's routes every [pollEvery] and reports what changed: a
  /// membership change or new records. It starts with a resync. A deleted
  /// pool ends the stream with [NotInPoolException].
  ///
  /// Cancelling the subscription stops the polling at once. [close] ends the
  /// stream at its next poll. A [pollEvery] under [kChangesPollMin] throws
  /// [ArgumentError]: each poll reads the routes under the app's lane, so a
  /// shorter one would keep the lane busy.
  Stream<PoolChange> changes({
    Duration pollEvery = const Duration(seconds: 30),
  }) {
    if (pollEvery < kChangesPollMin) {
      throw ArgumentError.value(
        pollEvery,
        'pollEvery',
        'must be at least $kChangesPollMin',
      );
    }
    return _folderChanges(pollEvery);
  }

  /// Serves inbound peer sessions of a pool with a peers route, applying what they bring to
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
    return _syncPool(adapter);
  });
}
