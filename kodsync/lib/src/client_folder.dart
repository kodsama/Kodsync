part of 'client.dart';

/// A stored read of a folder's feeds: the segments the sync reads, the feeds
/// whose folder copy differs from the archive, the refusals, and the bytes the
/// folder holds for them.
typedef _FolderListing = ({
  List<Uint8List> segments,
  Map<String, List<int>> changed,
  List<FolderRefusal> refusals,
  int bytes,
});

/// Refuses an admission or re-welcome made from a read this device refused. The
/// read may show less than the chain the pool adopted, so a retry after a sync
/// is the right next step.
const _staleAdmission = KodsyncException(
  'the folder shows less than this device adopted; sync, then try again',
);

/// The writes a chain entry gets to land: a write that a concurrent entry beat
/// at its seq is written again at the head the read shows.
const _chainWrites = 3;

/// The folder path of [Kodsync]: every pool, whose sealed records, membership
/// chain and epoch wraps live in its replica and routes as signed device feeds
/// (`docs/modes.md`).
extension _FolderPools on Kodsync {
  // Every path that sets the pool opens its folder first, so a missing folder
  // is a pool that was never joined, or was left or removed.
  FolderMode get _requireFolder =>
      _folder ?? (throw const NotInPoolException());

  /// The shared folder [descriptor] names, opened by the app's [OpenFolder].
  Future<FolderMode> _openSharedFolder(Map<String, Object?> descriptor) async {
    final open = _openFolder ?? (throw const FolderRequiredException());
    return open(descriptor);
  }

  /// [route] with the app's server filled in where it names none.
  PoolRoute _resolveRoute(PoolRoute route) =>
      route is ServerPoolRoute && route.origin == null
      ? PoolRoute.server(config.server)
      : route;

  /// The id of [route]'s record: a hash of its canonical JSON, so every
  /// device names the same route alike and nothing of the descriptor shows.
  Future<String> _routeId(PoolRoute route) async => b64u(
    (await sha512(_json(_canonical(route.toJson())! as Map<String, Object?>)))
        .sublist(0, 16),
  );

  static Object? _canonical(Object? v) => switch (v) {
    final Map<String, Object?> m => {
      for (final k in m.keys.toList()..sort()) k: _canonical(m[k]),
    },
    final List<Object?> l => [for (final e in l) _canonical(e)],
    _ => v,
  };

  /// Writes a record for each of [keep] and a delete for each of [drop], each
  /// over the heads it replaces, into this device's feed.
  Future<void> _writeRoutes(
    List<PoolRoute> keep, {
    List<PoolRoute> drop = const [],
  }) async {
    final p = _requirePool;
    final view = await _readFolderView(_requireFolder, p.keys.poolId);
    final entries = <FeedEntry>[];
    for (final (route, live) in [
      for (final r in keep) (r, true),
      for (final r in drop) (r, false),
    ]) {
      final id = await _routeId(route);
      final recordId = await p.keys.recordId(kRouteCollection, id);
      final version = await _folderVersion(
        p.keys,
        kRouteCollection,
        id,
        live ? _json(route.toJson()) : null,
        modifiedMs: _nowMs,
        parents: [
          for (final n in view.heads[recordId] ?? const <VersionNode>[]) n.id,
        ],
      );
      entries.add(FeedEntry(FeedKind.record, version.encode()));
    }
    await _folderWriter(p.keys.poolId).append(entries);
  }

  /// Takes the route changes the feeds hold: a route with a live record is
  /// added, and a held route goes only when its own record is deleted. A
  /// member that writes a record naming one route therefore cannot drop the
  /// others silently; removing one takes a delete each member reads. Returns
  /// whether the list changed, so the sync opens the new routes when it ends.
  Future<bool> _adoptRoutes(Map<String, Uint8List?> records) async {
    final p = _requirePool;
    final next = [
      for (final r in p.routes)
        if (!records.containsKey(await _routeId(r)) ||
            records[await _routeId(r)] != null)
          r,
    ];
    // Past the cap, the routes held stay and new ones are taken in record id
    // order, so every device that reads the same records keeps the same ones.
    for (final id in records.keys.toList()..sort()) {
      final body = records[id];
      if (body == null) continue;
      if (next.length >= kMaxPoolRoutes) break;
      final PoolRoute route;
      try {
        route = PoolRoute.fromJson(jsonDecode(utf8.decode(body)));
      } on FormatException {
        // A route this build cannot read is left out, as an unknown record is.
        continue;
      }
      if (!next.contains(route)) next.add(route);
    }
    // A delete of every route would leave the pool nowhere to sync; the
    // devices keep what they hold until a route is listed again.
    if (next.isEmpty) return false;
    if (next.length == p.routes.length &&
        next.every((r) => p.routes.contains(r))) {
      return false;
    }
    p.routes = next;
    await _persistPool();
    return true;
  }

  /// Opens the routes the pool now lists, keeping the same replica.
  Future<void> _reopenRoutes() async {
    final p = _requirePool;
    _folder = await _folderOf(p, p.routes);
  }

  /// [_poolFolder] for pool [p] as this device keeps it, over [routes].
  Future<FolderMode> _folderOf(_Pool p, List<PoolRoute> routes) =>
      _poolFolder(p.keys.poolId, routes, standIns: p.standIns);

  /// One sync of a feed pool: the peers first when the pool has them, then
  /// the feed engine over the replica and its routes, then each route that
  /// missed something catches up. A route that fails is reported, not thrown.
  Future<SyncReport> _syncPool(SyncAdapter adapter) async {
    // Every pool this device opens reads through a PoolStore (_poolFolder).
    final store = _requireFolder.store as PoolStore;
    store
      ..reset()
      ..syncing = true;
    final SyncReport report;
    try {
      report = _requirePool.peer
          ? await _syncPeer(adapter)
          : await _syncFolder(adapter);
      await store.catchUp(_requireFolder.archive, self: _dev.id);
      // A route's removal claim took only that route down. A proven one ends
      // the pool whichever route made it; an unproven one, or any refusal, is
      // thrown only when no route answered.
      for (final r in store.routes) {
        if (r.error case RemovalClaim(:final entry)
            when await _provesRemoval(entry)) {
          await _removedBy(entry);
        }
      }
      store.requireOneRoute(refusals: true);
    } on RemovalClaim catch (claim) {
      await _removedBy(claim.entry);
    } finally {
      store.syncing = false;
    }
    if (_routesMoved) {
      _routesMoved = false;
      await _reopenRoutes();
    }
    return report.withRoutes([
      for (final r in store.routes) RouteOutcome(r.route, error: r.error),
      for (final e in store.unopened.entries)
        RouteOutcome(e.key, error: e.value),
    ]);
  }

  /// Ends the pool on a removal [entry] proves, and throws
  /// [DeviceRemovedException]. One that proves nothing keeps the keys and
  /// throws `removal_unproven`.
  Future<Never> _removedBy(Uint8List? entry) async {
    if (!await _provesRemoval(entry)) {
      throw const IntegrityException(
        'a server reports this device removed, but no removal in the '
        'chain proves it; the pool keys are kept',
        code: 'removal_unproven',
      );
    }
    await _forget();
    throw const DeviceRemovedException();
  }

  /// A session on [origin] for pool [poolId]: this device's own, or during a
  /// recovery the [kit]'s until the recovery lets this device in.
  Future<SessionGrant> _serverSession(
    Uri origin,
    String poolId,
    SignKey? kit,
  ) async {
    if (kit == null) return _openSessionAs(origin, poolId, _dev);
    try {
      return await _openSessionAs(origin, poolId, _dev);
    } on SyncApiException catch (e) {
      if (e.code != 'signature_invalid') rethrow;
      return _openSessionFor(origin, poolId, kKitDevice, kit);
    }
  }

  /// Whether [raw] is a removal of this device, signed by a member active in
  /// the chain this device verified. A removed device keeps its key, so a
  /// signature alone would let it end the pool on any member a route it
  /// controls answers. Its seq and prev are not checked: this device's head
  /// may be an entry that lost a fork, and the removal then extends the
  /// winner, which this device has not read.
  Future<bool> _provesRemoval(Uint8List? raw) async {
    if (raw == null) return false;
    final p = _requirePool;
    final ChainEntry entry;
    try {
      entry = ChainEntry.parse(raw);
      if (entry.kind != ChainKind.remove ||
          ChainBody.parse(entry.kind, entry.payload).deviceId != _dev.id) {
        return false;
      }
    } on FormatException {
      return false;
    }
    final actor = p.chain.devices[entry.actor];
    return actor != null &&
        actor.active &&
        await entry.verify(
          app: config.appId,
          poolId: p.keys.poolId,
          actorSignPub: actor.signPub,
        );
  }

  /// The files of pool [poolId] as the feed engine sees them: this device's
  /// replica, kept in step with each of [routes] that is a store. A route
  /// whose folder the app cannot open throws [FolderRequiredException].
  Future<FolderMode> _poolFolder(
    String poolId,
    List<PoolRoute> routes, {
    Map<PoolRoute, PoolRoute> standIns = const {},
    SignKey? kit,
    bool probe = false,
  }) async {
    final device = _deviceFolder ?? (throw const FolderRequiredException());
    final replica = scopeToPool(device, poolId);
    final opened = <OpenRoute>[];
    final unopened = <PoolRoute, Object>{};
    for (final route in routes) {
      final reach = standIns[route] ?? route;
      if (reach is ServerPoolRoute) {
        final origin = reach.origin ?? config.server;
        opened.add(
          OpenRoute(
            route,
            ServerStore(
              _apiFor(origin),
              poolId,
              () async =>
                  (await _serverSession(origin, poolId, kit)).session.token,
            ),
          ),
        );
      } else if (reach is FolderPoolRoute) {
        // A folder this app cannot open is left out: the device syncs through
        // the pool's other routes, as a device off that network would. The sync
        // reports it, so the lost redundancy is not unseen.
        final FolderMode shared;
        try {
          shared = await _openSharedFolder(reach.descriptor);
        } on Object catch (error) {
          unopened[route] = error;
          continue;
        }
        opened.add(OpenRoute(route, shared.store));
      }
    }
    if (opened.isEmpty && !routes.any((r) => r is PeersPoolRoute)) {
      throw const FolderRequiredException();
    }
    return FolderMode(
      store: PoolStore(replica.store, opened, unopened: unopened),
      archive: probe ? _ProbeArchive(replica.archive) : replica.archive,
      limits: replica.limits,
    );
  }

  /// The folder's verified chain as the [ChainState] the key helpers take.
  ChainState _folderChain(ChainView chain, String poolId) =>
      ChainState.fromVerifiedView(chain, app: config.appId, poolId: poolId);

  FeedWriter _folderWriter(String poolId) {
    final folder = _requireFolder;
    return FeedWriter(
      app: config.appId,
      poolId: poolId,
      deviceId: _dev.id,
      archive: folder.archive,
      folder: folder.store,
      signer: _dev.sign,
      random: _random,
      marker: PublishMarker(_secrets, _folderPublishKey),
    );
  }

  /// One record version sealed under the pool's current epoch. An edit names
  /// the heads it replaces as parents, which is what ends a conflict.
  Future<RecordVersion> _folderVersion(
    PoolKeys keys,
    String collection,
    String localId,
    Uint8List? body, {
    required int modifiedMs,
    required List<Uint8List> parents,
    int schema = 0,
    Sensitivity sensitivity = Sensitivity.normal,
  }) => sealRecordVersion(
    keys: keys,
    collection: collection,
    localId: localId,
    body: body,
    modifiedMs: modifiedMs,
    schema: schema,
    writerDeviceId: _dev.id,
    parents: parents,
    writerHead: _requirePool.chain.head,
    random: _random,
    sensitivity: sensitivity,
  );

  Future<FeedEntry> _folderRecord(
    PoolKeys keys,
    String collection,
    String localId,
    Uint8List body,
  ) async {
    final version = await _folderVersion(
      keys,
      collection,
      localId,
      body,
      modifiedMs: _nowMs,
      parents: const [],
    );
    return FeedEntry(FeedKind.record, version.encode());
  }

  /// The genesis entry of pool [poolId]: this device as its first member, and
  /// the kit it made with its sealed package.
  Future<Uint8List> _genesisEntry(
    String poolId,
    _Kit kit,
    Uint8List package,
  ) async => buildChainEntry(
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
      kitSignPub: kit.signPub,
      kitId: kit.kitId,
      kitPackage: package,
      kitBoxPub: kit.boxPub,
      kitWrapCommit: await kitWrapCommitment(kit.wrapKey),
    ),
    signer: _dev.sign,
    random: _random,
  );

  /// Registers a new pool with each server route. A server takes files only
  /// for a pool it knows, from the genesis entry that names who may write.
  Future<void> _registerFeedPool(
    List<PoolRoute> routes,
    String poolId,
    Uint8List genesis,
    Future<String> Function(String poolId, String origin)? entitlement,
  ) async {
    for (final r in routes.whereType<ServerPoolRoute>()) {
      final origin = r.origin!;
      final token = await entitlement?.call(poolId, origin.origin);
      await reachRoute(
        'the server',
        () => _createFeedPoolOn(
          origin,
          poolId: poolId,
          protocol: kProtocolVersion,
          chain: genesis,
          entitlement: token,
        ),
      );
    }
  }

  /// The entries of a new pool's first segment: the genesis, the kit record,
  /// this device's member record and one record per route.
  Future<List<FeedEntry>> _firstSegment(
    PoolKeys keys,
    _Kit kit,
    List<PoolRoute> routes,
    Uint8List genesis,
  ) async => [
    FeedEntry(FeedKind.chain, genesis),
    await _folderRecord(
      keys,
      kRecoveryCollection,
      kRecoveryId,
      _json({
        'kitId': b64u(kit.kitId),
        'signPub': b64u(kit.signPub),
        'boxPub': b64u(kit.boxPub),
        'wrapKey': b64u(kit.wrapKey),
        'madeBy': _dev.id,
        'madeAtMs': _nowMs,
      }),
    ),
    await _folderRecord(
      keys,
      kMemberCollection,
      _dev.id,
      _json(_ownRecord().toJson()),
    ),
    for (final route in routes)
      await _folderRecord(
        keys,
        kRouteCollection,
        await _routeId(route),
        _json(route.toJson()),
      ),
  ];

  /// Makes a pool with this device as its first member: the kit's
  /// epoch-1 wrap first, then the genesis entry, the member record and the kit
  /// record in this device's first segment. The wrap is written before any
  /// segment names the chain, so a reader never sees a pool without its wrap.
  Future<RecoveryKit> _createFolderPool(
    List<PoolRoute> routes, {
    Future<String> Function(String poolId, String origin)? entitlement,
  }) async {
    routes = [for (final r in routes) _resolveRoute(r)];
    final poolId = newPoolId(_random);
    final folder = await _poolFolder(poolId, routes);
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
      ChainState.empty(app: config.appId, poolId: poolId),
      floor: 1,
      pending: _drawKit(),
    );
    final kit = recovery.kit;
    final genesis = await _genesisEntry(poolId, kit, recovery.package);
    await _registerFeedPool(routes, poolId, genesis, entitlement);
    final kitWrap = recovery.wraps.single;
    if (!await folder.store.writeOnce(
      wrapPath(kitWrap.epoch, null, kRecoveryRecipient),
      kitWrap.blob,
    )) {
      throw const KodsyncException('a route already holds this pool');
    }
    await _secrets.delete(_folderBasesKey);
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    final keyword = await keys.keyword();
    _folder = folder;
    _pool = _Pool(
      keys,
      config.server,
      kProtocolVersion,
      keyword,
      ChainState.fromVerifiedView(
        await evaluateChain(app: config.appId, poolId: poolId, raw: [genesis]),
        app: config.appId,
        poolId: poolId,
        kitReceivedAt: _nowSec,
      ),
    )..routes = routes;
    // Nothing is stored until the first segment lands. A failure before that
    // forgets the pool here, so a retry makes a new one instead of finding a
    // pool that has no kit.
    try {
      await _folderWriter(poolId)
          .append(await _firstSegment(keys, kit, routes, genesis));
    } on Object {
      await _forget();
      rethrow;
    }
    _recoveryKit = kit;
    _members = {_dev.id: _ownRecord()};
    await _persistPool();
    return RecoveryKit(
      poolId: formatPoolId(poolId),
      words: recovery.words,
      keyword: keyword,
    );
  }

  /// Whether the folder has no feed while this device's archive holds one.
  Future<bool> _folderEmptied(FolderMode folder) async =>
      (await folder.store.list('feeds')).isEmpty &&
      await folder.archive.highestSeq(_dev.id) != null;

  /// Whether the folder holds a delete that this device's chain settles. A delete
  /// carries a copy of the chain it extends (see [_deleteEntries]), so a device
  /// that never read the deleter's admission still reads the delete. The folder
  /// is tombstoned when that read is deleted and holds this device's genesis.
  /// Segments read here go through [fetched], so the read that follows does not
  /// download them again.
  Future<bool> _folderTombstoned(
    FolderMode folder,
    _Pool p,
    Map<String, List<Uint8List>> fetched,
  ) async {
    final listed = await _listFolderSegments(folder, fetched: fetched);
    if (!listed.segments.any(_holdsDelete)) return false;
    final store = folder.store;
    final asPeer = store is PoolStore ? !store.hasClock : p.peer;
    final view = await _readListed(
      folder,
      p.keys.poolId,
      listed,
      stored: p,
      asPeer: asPeer,
    );
    final genesis = p.chain.hashes.firstOrNull;
    final held = view.chain.entryHashes[0];
    return view.chain.deleted &&
        genesis != null &&
        held != null &&
        constantTimeEquals(held, genesis);
  }

  /// Whether [raw] is a segment that carries a delete entry.
  static bool _holdsDelete(Uint8List raw) {
    final Segment segment;
    try {
      segment = Segment.parse(raw);
    } on FormatException {
      return false;
    }
    for (final e in segment.entries) {
      if (e.kind != FeedKind.chain) continue;
      try {
        if (ChainEntry.parse(e.bytes).kind == ChainKind.delete) return true;
      } on FormatException {
        continue;
      }
    }
    return false;
  }

  /// Stores the verified view of a folder read as the pool's chain, unless the
  /// view drops a stored entry that no fork of the read settled (see
  /// [ChainState.admits]). A device that stored the loser of a fork follows the
  /// winner, whichever kind of entry it was. Returns whether the view was
  /// stored.
  Future<bool> _adoptView(_Pool p, FeedView view) async {
    final chain = view.chain;
    if (chain.head == null || !await p.chain.admits(chain)) return false;
    final acks = mergeFeedAcks(p.chain.acks, view.acks);
    // The feeds carry no time, so the kit's age counts from the first read
    // that showed this device the kit.
    final sameKit =
        chain.kitId != null && constantTimeEquals(p.chain.kitId, chain.kitId!);
    p.chain = ChainState.fromVerifiedView(
      chain,
      app: config.appId,
      poolId: p.keys.poolId,
      kitReceivedAt: sameKit ? p.chain.kitReceivedAt : _nowSec,
      acks: acks,
      confirmed: ChainState.confirmedAfter(
        held: p.chain,
        view: chain,
        acks: acks,
      ),
    );
    return true;
  }

  /// Reads [listed] and the loose recovery files of [folder] as the feeds of
  /// [poolId]. [stored] is the pool's stored chain, null before the pool is
  /// stored. Every read of a folder goes through here with the same inputs, so
  /// two reads settle a fork the same way.
  Future<FeedView> _readListed(
    FolderMode folder,
    String poolId,
    _FolderListing listed, {
    required _Pool? stored,
    required bool asPeer,
  }) async {
    final store = folder.store;
    final loose = await _looseChain(folder, poolId: poolId);
    return readFeeds(
      app: config.appId,
      poolId: poolId,
      segments: listed.segments,
      archive: folder.archive,
      changedSegments: listed.changed,
      listingRefusals: [...listed.refusals, ...loose.refusals],
      signatures: _signatures,
      loose: loose.entries,
      genesis: stored?.chain.hashes.firstOrNull ?? _joinGenesis,
      knownMembers: stored?.chain.devices.keys ?? const [],
      knownChain: stored?.chain.hashes ?? const [],
      acks: stored?.chain.acks ?? const {},
      confirmed: stored?.chain.confirmed ?? const {},
      recoveryElapsed: asPeer
          ? null
          : folderRecoveryClock(
              store: store,
              random: _random,
              wait: kRecoveryMinWait,
            ),
      recoveryContested: asPeer ? null : folderWritesAfterStart(store),
    );
  }

  /// Every segment in the folder, verified against the pool's chain and the
  /// archive. The chain is read from the feeds, not from genesis alone. Only
  /// the segments the archive lacks are read from the folder, unless [full]:
  /// see [_listFolderSegments].
  Future<FeedView> _readFolderView(
    FolderMode folder,
    String poolId, {
    bool peer = false,
    bool full = false,
    Map<String, List<Uint8List>>? fetched,
  }) async {
    // A pool with peers alone has no store clock: its recovery completes only with a
    // member's countersign.
    final store = folder.store;
    final asPeer = store is PoolStore
        ? !store.hasClock
        : peer || (_pool?.peer == true && _pool!.keys.poolId == poolId);
    // A delete keeps its tombstone segment, so an empty feed listing means the
    // folder was emptied by someone else. The archive still holds the feeds
    // this device verified, so the emptying is refused, not read as a rollback.
    if (await _folderEmptied(folder)) {
      throw const KodsyncException('the folder was emptied; nothing was read');
    }
    final listed = await _listFolderSegments(
      folder,
      full: full,
      fetched: fetched,
    );
    final view = await _readListed(
      folder,
      poolId,
      listed,
      stored: _pool?.keys.poolId == poolId ? _pool : null,
      asPeer: asPeer,
    );
    final settled = await _settleFolderView(view, poolId, listed.bytes);
    if (store is PoolStore) await store.fillFrom(folder.archive, settled.seen);
    _settled = _SettledRead(
      poolId: poolId,
      view: settled,
      recoveryAttempt: await _folderRecoveryAttempt(folder, settled.chain),
    );
    return settled;
  }

  /// The feeds a folder lists, read within the sync's caps, with the bytes of
  /// the segments they hold. A feed the caps or a read refuse is taken as the
  /// archive holds it, so the refusal does not read as a rollback.
  ///
  /// A segment the archive holds was verified when it was stored, and segments
  /// are written once, so it is taken from the archive and not read from the
  /// folder. Only the segments the archive lacks are read, from every copy.
  /// [full] reads every folder copy of every segment. A copy that differs from
  /// the archive is reported as changed, and goes to the engine with the
  /// archived copy.
  Future<_FolderListing> _listFolderSegments(
    FolderMode folder, {
    bool full = false,
    Map<String, List<Uint8List>>? fetched,
  }) async {
    final store = folder.store;
    final limits = folder.limits;
    final segments = <Uint8List>[];
    final changed = <String, List<int>>{};
    final refusals = <FolderRefusal>[];
    var files = 0;
    var bytes = 0;

    // A refused feed is not read from the folder, so it is read as the archive
    // holds it. Leaving it out would look like a rollback to the chain check.
    Future<void> refuseFeed(String device, FolderRefusalKind kind) async {
      refusals.add(FolderRefusal(kind: kind, deviceId: device));
      final high = await folder.archive.highestSeq(device);
      if (high == null) return;
      for (var seq = 0; seq <= high; seq++) {
        final archived = await folder.archive.segment(device, seq);
        if (archived != null) segments.add(archived);
      }
    }

    for (final device in await store.list('feeds')) {
      if (!isFolderDeviceName(device)) {
        refusals.add(const FolderRefusal(kind: FolderRefusalKind.malformed));
        continue;
      }
      // Over the sync's byte or file budget, the remaining feeds are refused
      // unread; each is refused alone, so the rest of the folder still applies.
      if (bytes >= limits.bytesPerSync || files >= limits.filesPerSync) {
        await refuseFeed(device, FolderRefusalKind.overLimit);
        continue;
      }
      final feed = <Uint8List>[];
      final feedChanged = <int>[];
      try {
        final names = await store.list('feeds/$device');
        if (names.length > limits.filesPerFeed ||
            files + names.length > limits.filesPerSync) {
          throw FolderLimitException(
            'feed $device lists ${names.length} files',
          );
        }
        for (final name in names) {
          if (!isSafeEntryName(name)) {
            refusals.add(
              FolderRefusal(
                kind: FolderRefusalKind.malformed,
                deviceId: device,
              ),
            );
            continue;
          }
          final seq = segmentSeqOf(name);
          final archived = seq == null
              ? null
              : await folder.archive.segment(device, seq);
          if (archived != null && !full) {
            feed.add(archived);
            continue;
          }
          // Every distinct copy goes to the engine, which keeps the one that
          // verifies: a route's junk must not stand in for the honest copy.
          final path = 'feeds/$device/$name';
          final copies = fetched == null
              ? await copiesOf(store, path)
              : fetched[path] ??= await copiesOf(store, path);
          files++;
          for (final raw in copies) {
            bytes += raw.length;
          }
          if (bytes > limits.bytesPerSync) {
            throw FolderLimitException(
              'the sync read over ${limits.bytesPerSync} bytes',
            );
          }
          // A segment is written once, so a folder copy that differs from the
          // archive was overwritten, torn, or signed twice. The archived copy
          // stays first. The engine drops a differing copy that does not verify
          // and refuses the feed when one does: a second signed copy is
          // equivocation, and every device must see it, not only the ones that
          // lack the archive.
          if (archived != null) {
            final differing = [
              for (final raw in copies)
                if (!constantTimeEquals(archived, raw)) raw,
            ];
            if (differing.isNotEmpty) feedChanged.add(seq!);
            feed.add(archived);
            feed.addAll(differing);
          } else {
            feed.addAll(copies);
          }
        }
      } on FolderLimitException {
        // The feed is refused whole: a partial feed would read as a gap that
        // this device did not verify.
        await refuseFeed(device, FolderRefusalKind.overLimit);
        continue;
      } on KodsyncException {
        // A link or a name the store refuses: that feed alone, never the sync.
        await refuseFeed(device, FolderRefusalKind.malformed);
        continue;
      }
      segments.addAll(feed);
      if (feedChanged.isNotEmpty) changed[device] = feedChanged;
    }
    return (
      segments: segments,
      changed: changed,
      refusals: refusals,
      // The folder's size as the view holds it, for the quota. The bytes read
      // above only meter the sync.
      bytes: segments.fold(0, (n, s) => n + s.length),
    );
  }

  /// Settles a verified view: refuses a rollback, adopts the chain it proves,
  /// and keeps the byte count for status. Folder reads and peer reads both end
  /// here, so a peer's segments meet the same checks as the folder's.
  Future<FeedView> _settleFolderView(
    FeedView view,
    String poolId,
    int bytes, {
    bool folderRead = true,
  }) async {
    // Every refusal only drops that feed. A rollback of this device's own feed
    // is the folder showing less than it verified, so it throws. Another device's rollback is only reported: a
    // removed device's newest segment, deleted by anyone, must not lock the pool.
    if (view.refused[_dev.id] == FeedRefusal.rollback) {
      throw const IntegrityException(
        'the folder rolled back this device\'s own feed',
        code: 'rolled_back',
      );
    }
    // A read before the pool exists has no stored chain to adopt into.
    final pool = _pool;
    var result = view;
    if (pool != null && pool.keys.poolId == poolId) {
      final before = pool.chain;
      if (!await _adoptView(pool, view)) {
        result = view.withRefusal(
          const FolderRefusal(kind: FolderRefusalKind.staleChain),
        );
      }
      if (!pool.chain.sameAs(before)) await _persistPool();
    }
    // A peer exchange sees only the peer's segments, so its byte count would
    // overwrite the status of the last folder read.
    if (folderRead) _pool?.folderBytes = bytes;
    return result;
  }

  /// A pool's status, from the feed read this call makes. The server fields
  /// have no feed source: server warnings stay empty, and
  /// the device details the chain does not carry are blank or zero.
  Future<PoolStatus> _folderStatus() async {
    final p = _requirePool;
    final folder = _requireFolder;
    if (await _folderEmptied(folder)) {
      return PoolStatus(
        recoveryKitOld: _recoveryKitOld(p),
        recoveryKitSpent: false,
        poolId: p.keys.poolId,
        protocol: p.protocol,
        currentEpoch: p.keys.currentEpoch,
        rotationDue: false,
        recordCount: 0,
        bytes: 0,
        members: const [],
        recoveryAttempt: null,
        singleActiveDevice: false,
        lastFullSync: null,
        writesHeld: false,
        refusals: const [FolderRefusal(kind: FolderRefusalKind.emptied)],
      );
    }
    final view = await _readFolderView(folder, p.keys.poolId);
    final chain = view.chain;
    if (chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    return _statusOf(p, view, await _folderRecoveryAttempt(folder, chain));
  }

  /// The status of the last folder read that settled, or null when none did.
  /// Reads nothing: the call that holds the lane may be inside the store.
  PoolStatus? _settledStatus() {
    final s = _settled;
    final p = _pool;
    if (s == null || p == null || s.poolId != p.keys.poolId) return null;
    return _statusOf(p, s.view, s.recoveryAttempt);
  }

  /// The status a folder read shows, from that read and the pool's in-memory
  /// state. Reads nothing.
  PoolStatus _statusOf(
    _Pool p,
    FeedView view,
    RecoveryAttempt? recoveryAttempt,
  ) {
    final chain = view.chain;
    final synced = p.lastFullSyncMs;
    return PoolStatus(
      recoveryKitOld: _recoveryKitOld(p),
      recoveryKitSpent: chain.kitSpent,
      recoveryKitPending: _pendingKit != null,
      poolId: p.keys.poolId,
      protocol: p.protocol,
      currentEpoch: min(chain.epoch, p.keys.currentEpoch),
      rotationDue: p.chain.rotationDue,
      recordCount: view.heads.length,
      bytes: p.folderBytes,
      members: [
        for (final id in chain.members.keys.toList()..sort())
          _folderMember(id, chain.members[id]!),
      ],
      recoveryAttempt: recoveryAttempt,
      singleActiveDevice:
          chain.members.values.where((m) => m.active).length == 1,
      lastFullSync: synced == null
          ? null
          : DateTime.fromMillisecondsSinceEpoch(synced),
      writesHeld: _writesHeld(view),
      refusals: view.refusals,
      silentMembers: view.silentMembers,
    );
  }

  /// Dates each member feed whose verified seq grew in [view] with now, and
  /// forgets devices the chain no longer names.
  void _noteMemberSeen(_Pool p, FeedView view) {
    for (final MapEntry(key: id, value: seq) in view.seen.entries) {
      if (seq > (p.memberSeen[id]?.seq ?? -1)) {
        p.memberSeen[id] = (seq: seq, ms: _nowMs);
      }
    }
    p.memberSeen.removeWhere((id, _) => !view.chain.members.containsKey(id));
  }

  /// A member the chain admitted. Only the chain's keys verify a member, so a
  /// removed device is never shown as verified.
  MemberView _folderMember(String id, FeedMember m) {
    final record = _members[id];
    return MemberView(
      id: id,
      name: m.active ? record?.name : null,
      platform: record?.platform ?? '',
      client: record?.client ?? '',
      library: record?.library ?? '',
      protocolMin: record?.protocolMin ?? 0,
      protocolMax: record?.protocolMax ?? 0,
      status: m.active ? 'active' : 'removed',
      joinedProtocol: null,
      joinedLibrary: null,
      verified: m.active,
      isThisDevice: id == _dev.id,
      lastSeen: switch (_requirePool.memberSeen[id]) {
        final s? => DateTime.fromMillisecondsSinceEpoch(s.ms),
        null => null,
      },
    );
  }

  /// The open recovery the chain names. Its start time is the folder's time
  /// for the anchor file, the same clock the recovery wait reads.
  Future<RecoveryAttempt?> _folderRecoveryAttempt(
    FolderMode folder,
    ChainView chain,
  ) async {
    final pending = chain.pendingRecovery;
    final start = chain.pendingRecoveryStart;
    if (pending == null || start == null) return null;
    // A folder that lost the anchor reports the start as unknown, not as now,
    // so the wait cannot look shorter than it is.
    final startedMs =
        await folder.store.modifiedMs(recoverStartPath(start)) ?? 0;
    final startedAt = DateTime.fromMillisecondsSinceEpoch(startedMs);
    return RecoveryAttempt(
      deviceId: pending.id,
      // The recover-start entry names only the device and its keys.
      client: null,
      platform: null,
      startedAt: startedAt,
      completesAt: startedAt.add(kRecoveryMinWait),
    );
  }

  /// A read of the pool for the change poll. It is queued like the other calls,
  /// so it cannot mark the routes of a running sync. The route failures this
  /// read met come back with the view, since the poll reports them.
  Future<(FeedView, Object?)> _pollFolderView() => _exclusive(() async {
    final folder = _requireFolder;
    final poolId = _requirePool.keys.poolId;
    final store = folder.store as PoolStore;
    store.reset();
    final view = await _readFolderView(folder, poolId);
    final failed = store.routes.map((r) => r.error).nonNulls.firstOrNull;
    return (view, failed);
  });

  /// Changes are polled from the routes every [pollEvery]. The first read only sets the baseline; later reads report a
  /// membership or record change that differs from the last read.
  Stream<PoolChange> _folderChanges(Duration pollEvery) {
    late final StreamController<PoolChange> out;
    var stopped = false;

    Future<void> run() async {
      out.add(const PoolChange(PoolChangeKind.resync));
      String? membership;
      String? records;
      while (!stopped && !_closed) {
        try {
          final (view, routeError) = await _pollFolderView();
          if (routeError != null) out.addError(routeError);
          final active = [
            for (final e in view.chain.members.entries)
              if (e.value.active) e.key,
          ]..sort();
          final nextMembership =
              '${view.chain.epoch}|${view.chain.rotationDue}|${active.join(',')}';
          final heads = [
            for (final e in view.heads.entries)
              '${e.key}=${(e.value.map((n) => b64u(n.id)).toList()..sort()).join(',')}',
          ]..sort();
          final nextRecords = heads.join(';');
          if (membership != null && nextMembership != membership) {
            out.add(const PoolChange(PoolChangeKind.membership));
          }
          if (records != null && nextRecords != records) {
            out.add(const PoolChange(PoolChangeKind.records));
          }
          membership = nextMembership;
          records = nextRecords;
        } on NotInPoolException catch (error, stack) {
          out.addError(error, stack);
          return;
        } catch (error, stack) {
          // A refused or unreadable folder is reported and polled again, as a
          // refused server connection is.
          out.addError(error, stack);
        }
        if (stopped || _closed) return;
        await _sleep(pollEvery);
      }
    }

    out = StreamController<PoolChange>(
      onListen: () => unawaited(run().whenComplete(out.close)),
      onCancel: () => stopped = true,
    );
    return out.stream;
  }

  /// Writes this device's own member record into its feed.
  Future<void> _writeOwnFolderMember() async {
    final p = _requirePool;
    final record = _ownRecord();
    await _folderWriter(p.keys.poolId).append([
      await _folderRecord(
        p.keys,
        kMemberCollection,
        _dev.id,
        _json(record.toJson()),
      ),
    ]);
    _members = {_dev.id: record};
    await _persistPool();
  }

  /// New device: the offer's hello as the folder holds it, read with the
  /// offer secret. Nothing is written.
  Future<OfferPreview> _readFolderOffer(OfferKeys keys) async {
    final p = _requirePool;
    final store = _offerFiles(keys.offerId);
    final read = await readFolderHello(
      folder: store,
      keys: keys,
      app: config.appId,
      now: DateTime.fromMillisecondsSinceEpoch(_nowMs),
    );
    // A member answered already: only that answer may welcome the device. A
    // retry approves the preview it already holds.
    if (await store.read(answerPath(keys.offerId)) != null) {
      throw const OfferTakenException();
    }
    return OfferPreview(
      hello: read.hello,
      helloBlob: read.blob,
      keys: keys,
      currentPoolKeyword: read.hello.poolKeyword,
      currentPoolIsThisPool: read.hello.poolId == p.keys.poolId,
      compatibility: _offerCompatibility(read.hello, p),
    );
  }

  /// Member: answers the offered device. The answer file is written once; a
  /// second member finds it taken. A peer offer carries it over the session.
  Future<OfferApproval> _answerFolderOffer(OfferPreview preview) async {
    final p = _requirePool;
    final view = await _readFolderView(_requireFolder, p.keys.poolId);
    // A refused read may show less than the adopted chain, such as a removal
    // the route withholds. Nothing is welcomed from it.
    if (_staleRead(view)) throw _staleAdmission;
    // An active device with its own keys is welcomed again: it lost the keys a
    // welcome sent it before they arrived. A device already in this pool is
    // refused earlier, since its hello names the pool. The adopted chain says
    // who is a member, not the read.
    final prior = p.chain.devices[preview.hello.device.id];
    if (prior != null) {
      if (!preview.hello.device.sameKeys(prior.signPub, prior.boxPub)) {
        throw const ImpostorOfferException();
      }
      if (!prior.active) {
        throw const KodsyncException('this device was removed from the pool');
      }
    }
    // Kept on the preview: a retry after a failed write sends the same bytes.
    final answer = preview.answer ??= await sealAnswer(
      keys: preview.keys,
      app: config.appId,
      poolId: p.keys.poolId,
      memberId: _dev.id,
      signPub: _dev.sign.publicKey,
      random: _random,
    );
    await publishFolderAnswer(
      folder: _offerFiles(preview.keys.offerId),
      keys: preview.keys,
      answer: answer,
    );
    await _sendPeerAnswer(preview.keys.offerId, answer);
    return OfferApproval(preview: preview, answer: answer);
  }

  /// Member: admits the offered device once the person confirmed the digits.
  /// The welcome is written first, because it names the chain entry that
  /// admits the device; the admission follows in the same segment as the
  /// device's member record. A retry after a failed write completes the same
  /// admission instead of sealing a second one. A device the chain already
  /// admits is welcomed again, naming the chain head, and nothing is appended.
  Future<void> _admitFolderDevice(OfferApproval approval) async {
    final preview = approval.preview;
    final p = _requirePool;
    final folder = _requireFolder;
    final hello = preview.hello;
    // A route that missed an earlier try's segment gets it first: the new
    // device reads its admission from the route it waits on.
    final store = folder.store;
    if (store is PoolStore) {
      await store.catchUp(_requireFolder.archive, strict: true, self: _dev.id);
    }
    // A segment whose write failed is rewritten first, as a sync does, so the
    // read below does not take this device's own feed for a rollback.
    await _folderWriter(p.keys.poolId).repair();
    final view = await _readFolderView(folder, p.keys.poolId);
    final head = view.chain.head;
    if (head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    if (_staleRead(view)) throw _staleAdmission;
    // A welcome carries the epoch keys this device holds. Keys behind the chain
    // would welcome the new device without the rotation it must open.
    if (p.keys.currentEpoch != view.chain.epoch) throw _staleAdmission;
    if (approval.folderAdmission != null) {
      return _resumeAdmission(approval, view.chain, head);
    }
    // The person may confirm after the offer ended, or after the new device
    // gave up and removed its offer: admitting then would make a member that
    // never receives its keys. The hello read again says the offer still runs.
    await readFolderHello(
      folder: _offerFiles(preview.keys.offerId),
      keys: preview.keys,
      app: config.appId,
      now: DateTime.fromMillisecondsSinceEpoch(_nowMs),
    );
    final prior = p.chain.devices[hello.device.id];
    if (prior != null) {
      if (!hello.device.sameKeys(prior.signPub, prior.boxPub)) {
        throw const ImpostorOfferException();
      }
      if (!prior.active) {
        throw const KodsyncException('this device was removed from the pool');
      }
      final chainHash = view.chain.entryHashes[head.seq]!;
      // Sealed to the box key the chain registers for this device: a hello
      // only names the keys, so the hello's ephemeral key proves nothing.
      final blob = await _sealAdmissionWelcome(
        preview,
        view.chain,
        head.seq,
        chainHash,
        prior.boxPub,
      );
      approval.folderAdmission = (
        seq: head.seq,
        chainHash: chainHash,
        entry: null,
        welcome: blob,
      );
      await writeFolderWelcome(
        folder: _offerFiles(preview.keys.offerId),
        keys: preview.keys,
        welcome: blob,
      );
      return;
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
    final chainHash = await sha512(entry);
    final blob = await _sealAdmissionWelcome(
      preview,
      view.chain,
      head.nextSeq,
      chainHash,
      hello.ephPub,
    );
    approval.folderAdmission = (
      seq: head.nextSeq,
      chainHash: chainHash,
      entry: entry,
      welcome: blob,
    );
    await writeFolderWelcome(
      folder: _offerFiles(preview.keys.offerId),
      keys: preview.keys,
      welcome: blob,
    );
    // The admitting device starts the invite window now, not at its next read.
    final seen = await _readInviteSeen();
    seen.putIfAbsent(hello.device.id, () => _nowMs);
    await _secrets.write(_inviteSeenKey, _json(seen));
    await _appendAdmission(p, hello, entry);
  }

  /// A retried admission: the welcome sealed on the first try is written
  /// again, and its entry is appended if it has not landed yet.
  Future<void> _resumeAdmission(
    OfferApproval approval,
    ChainView chain,
    ChainHead head,
  ) async {
    final sealed = approval.folderAdmission!;
    final preview = approval.preview;
    await writeFolderWelcome(
      folder: _offerFiles(preview.keys.offerId),
      keys: preview.keys,
      welcome: sealed.welcome,
    );
    // A welcome that names an entry the chain already holds has nothing to
    // append. The chain only grows, so that entry stays where it is.
    final entry = sealed.entry;
    if (entry == null || chain.hasEntry(sealed.seq, sealed.chainHash)) return;
    // Another entry took the seq the welcome names: this admission can no
    // longer land, and the welcome already written cannot be replaced.
    if (head.nextSeq != sealed.seq) {
      throw const KodsyncException(
        'Another change reached the pool first. Make a new offer on the new device.',
      );
    }
    await _appendAdmission(_requirePool, preview.hello, entry);
  }

  /// Member: the welcome for the offered device, sealed to [recipientPub], the
  /// one-time key of a new device's hello or the registered box key of a
  /// device the chain already admits. Names the chain entry at [chainSeq] with
  /// [chainHash].
  Future<Uint8List> _sealAdmissionWelcome(
    OfferPreview preview,
    ChainView chain,
    int chainSeq,
    Uint8List chainHash,
    Uint8List recipientPub,
  ) async {
    final p = _requirePool;
    final welcome = Welcome(
      app: config.appId,
      server: originOf(p.server),
      poolId: p.keys.poolId,
      protocol: p.protocol,
      keyword: p.keyword,
      currentEpoch: p.keys.currentEpoch,
      epochs: await _epochKeys(p.keys, _folderChain(chain, p.keys.poolId)),
      deviceId: preview.hello.device.id,
      invitedById: _dev.id,
      invitedByName: config.deviceName,
      invitedAtMs: _nowMs,
      chainSeq: chainSeq,
      chainHash: chainHash,
      routes: p.routes,
    );
    return sealWelcome(
      keys: preview.keys,
      welcome: welcome,
      newDeviceEphPub: recipientPub,
      signer: _dev.sign,
      random: _random,
    );
  }

  /// Appends the add [entry] with the new device's member record, in one
  /// segment.
  Future<void> _appendAdmission(_Pool p, Hello hello, Uint8List entry) async {
    await _folderWriter(p.keys.poolId).append([
      FeedEntry(FeedKind.chain, entry),
      await _folderRecord(
        p.keys,
        kMemberCollection,
        hello.device.id,
        _json(
          MemberRecord(
            name: hello.device.name,
            platform: hello.device.platform,
            client: hello.device.client,
            library: hello.device.library,
            protocolMin: hello.device.protocolMin,
            protocolMax: hello.device.protocolMax,
          ).toJson(),
        ),
      ),
    ]);
  }

  /// Member: the digits once the new device has revealed its nonce. The
  /// person has one deadline, as the server's offer expiry gives one.
  Future<String> _confirmFolderDigits(OfferApproval approval) async {
    final preview = approval.preview;
    await _receivePeerReveal(preview.keys.offerId);
    final deadline = _clock().add(kInviteWindow);
    while (true) {
      final digits = await memberFolderDigits(
        folder: _offerFiles(preview.keys.offerId),
        keys: preview.keys,
        app: config.appId,
        hello: preview.hello,
        helloBlob: preview.helloBlob,
        answerBlob: approval.answer,
      );
      if (digits != null) return digits;
      if (_clock().isAfter(deadline)) throw const OfferExpiredException();
      await _sleep(_pollEvery);
    }
  }

  Future<bool> _waitForFolderJoin(
    OfferPreview preview, {
    bool Function()? cancelled,
  }) async {
    final p = _requirePool;
    final folder = _requireFolder;
    final deadline = _clock().add(kInviteWindow);
    while (true) {
      if (cancelled?.call() ?? false) return false;
      if (_clock().isAfter(deadline)) return false;
      final view = await _exclusive(
        () => _readFolderView(folder, p.keys.poolId),
      );
      // Admitted, and the device's own first segment is on a route: it took
      // the welcome and wrote its member record. A pool of peers alone hears
      // from the device only at a later exchange, so admission is enough.
      final viaPeers = (folder.store as PoolStore).routes.isEmpty;
      if (view.chain.isActive(preview.deviceId) &&
          (viaPeers || view.seen.containsKey(preview.deviceId))) {
        return true;
      }
      await _sleep(_pollEvery);
    }
  }

  /// Reads the folder until the admission the welcome names shows, for up to
  /// [kInviteWindow]: the member writes the welcome before its admission entry,
  /// so the welcome can be visible first. Then the chain must hold the welcome's
  /// entry, list [invitedBySignPub], the key the answer named, as the active
  /// key of the inviter, and admit this device.
  Future<FeedView> _admittedView(
    FolderMode folder,
    Welcome w,
    Uint8List invitedBySignPub,
  ) async {
    _joinGenesis = null;
    var view = await _readJoinView(folder, w);
    final deadline = _clock().add(kInviteWindow);
    while (!_admissionVisible(view, w) && _clock().isBefore(deadline)) {
      await _sleep(_pollEvery);
      view = await _readJoinView(folder, w);
    }
    final head = view.chain.head;
    if (head == null || head.seq < w.chainSeq) {
      throw const IntegrityException(
        'the folder chain does not reach the welcome',
      );
    }
    if (!await _holdsWelcomeEntry(view.chain, w)) {
      throw const IntegrityException(
        'the folder chain does not hold the entry the welcome names',
      );
    }
    final inviter = view.chain.members[w.invitedById];
    if (inviter == null ||
        !inviter.active ||
        !constantTimeEquals(inviter.signPub, invitedBySignPub)) {
      throw const IntegrityException(
        'the inviter was not a member under the key that answered',
      );
    }
    final admitted = view.chain.members[_dev.id];
    if (admitted == null ||
        !admitted.active ||
        !_descriptor.sameKeys(admitted.signPub, admitted.boxPub)) {
      throw const IntegrityException(
        'the folder chain does not admit this device',
      );
    }
    return view;
  }

  /// The epoch keys a welcome carries, each bound to the chain's rotation of
  /// its epoch, with the naming key they share. The keys run without a gap from
  /// the oldest one any record is still sealed under up to the current epoch.
  Future<
    ({Map<int, Uint8List> held, Map<int, Uint8List> auths, Uint8List naming})
  >
  _welcomeKeys(Welcome w, FeedView view) async {
    final held = <int, Uint8List>{};
    final auths = <int, Uint8List>{};
    Uint8List? naming;
    var bound = false;
    for (final e in w.epochs.keys.toList()..sort()) {
      bound =
          await acceptEpoch(
            app: config.appId,
            poolId: w.poolId,
            held: held,
            wrap: w.epochs[e]!,
            binding: view.chain.rotations[e],
            requireBound: bound,
          ) ||
          bound;
      auths[e] = w.epochs[e]!.auth;
      naming = Kodsync._commonNaming(naming, w.epochs[e]!.naming);
    }
    // The member keeps the keys from the oldest epoch any record is still
    // sealed under: once every member passed a rotation, the records were
    // sealed again and the older keys dropped.
    final oldest = held.isEmpty ? 0 : held.keys.reduce(min);
    if (naming == null ||
        !held.containsKey(w.currentEpoch) ||
        held.length != w.currentEpoch - oldest + 1) {
      throw const IntegrityException('welcome epochs are incomplete');
    }
    // The first key names the pool's record ids. A wrong naming key would
    // leave every record unreadable with no error, so it is refused here, as
    // the feed reads refuse it. A member that dropped epoch 1 after every
    // record was sealed again has no first key to check it against.
    final first = held[1];
    if (first != null &&
        !constantTimeEquals(
          naming,
          await poolNaming(config.appId, w.poolId, first),
        )) {
      throw const IntegrityException('epoch 1 names another pool key');
    }
    return (held: held, auths: auths, naming: naming);
  }

  /// New device: admitted by the folder's chain with the keys it holds, and
  /// the welcome's epochs bound to that chain. Only then is the pool kept.
  ///
  /// The welcome is spent once the old pool is left: from there a failure
  /// leaves the join partly done, and [acceptWelcome] refuses the welcome
  /// again. A failed leave comes before that and leaves the welcome usable.
  Future<void> _acceptFolderWelcome(
    IncomingWelcome incoming, {
    required SyncAdapter adapter,
    bool deleteOldPoolIfLast = false,
  }) async {
    final w = incoming.welcome;
    final probe = await incoming.open!(probe: true);
    final view = await _admittedView(probe, w, incoming.invitedBySignPub);
    final keys = await _welcomeKeys(w, view);
    // Opening the folder for real moves the offer's files, so it waits for the
    // checks above.
    final folder = await incoming.open!();
    final replaced = _pool;
    if (replaced != null) {
      // Leaves the old pool before this one is kept. A failed leave keeps the
      // welcome usable, so the join can be retried.
      await _leaveFolderPool(deleteIfLast: deleteOldPoolIfLast);
      for (final name in _poolSideKeys) {
        await _secrets.delete(name);
      }
    }
    _welcomeSpent[incoming] = true;
    _folder = folder;
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    _pool =
        _Pool(
            PoolKeys(
              app: config.appId,
              poolId: w.poolId,
              naming: keys.naming,
              epochs: keys.held,
              auths: keys.auths,
            ),
            config.server,
            w.protocol,
            w.keyword,
            ChainState.fromVerifiedView(
              view.chain,
              app: config.appId,
              poolId: w.poolId,
              acks: view.acks,
              confirmed: ChainState.confirmedAfter(
                held: null,
                view: view.chain,
                acks: view.acks,
              ),
            ),
          )
          ..routes = incoming.routes
          ..standIns = incoming.standIns
          ..wipePending = true;
    replaced?.keys.dispose();
    await _persistPool();
    await _finishWipe(adapter);
    await _writeOwnFolderMember();
    // The new member reads the pool now, so the app has its data when the
    // join returns.
    await _syncPool(adapter);
  }

  /// The record heads this device last applied, by record id, kept in the
  /// secret store. A record whose heads in the folder differ from these has
  /// changed since this device read it.
  Future<Map<String, Set<String>>> _readFolderBases() async {
    final raw = await _secrets.read(_folderBasesKey);
    if (raw == null) return {};
    final j = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
    return {
      for (final e in j.entries)
        e.key: {for (final h in e.value! as List<Object?>) h! as String},
    };
  }

  Future<void> _writeFolderBases(Map<String, Set<String>> bases) =>
      _secrets.write(
        _folderBasesKey,
        _json({for (final e in bases.entries) e.key: e.value.toList()..sort()}),
      );

  /// Whether this sync runs a full check: every folder copy read, changed
  /// segments reported, and this device's own feed read back. A pool that has
  /// never had one checks now. A clock that ran backwards checks too, since
  /// its interval cannot be trusted.
  bool _fullCheckDue(_Pool p) {
    final last = p.lastFullCheckMs;
    if (last == null) return true;
    final age = _nowMs - last;
    return age < 0 || age >= kFullCheckEvery.inMilliseconds;
  }

  /// Folder sync: reads and verifies the feeds, then pushes this device's
  /// pending changes and applies the remote changes it has not seen. A record
  /// edited here and changed in the folder goes through the app's resolve.
  ///
  /// Membership, keys and rotation are decided from the chain this device has
  /// adopted, never from a read it refused: a route can show less than that
  /// chain. A refused read holds the sync's writes, as a due rotation does.
  Future<SyncReport> _syncFolder(SyncAdapter adapter) async {
    final p = _requirePool;
    if (p.wipePending) await _finishWipe(adapter);
    final folder = _requireFolder;
    // Checked before the repair below, which would write this device's feed
    // back into the emptied folder.
    if (await _folderEmptied(folder)) {
      return SyncReport(
        pushed: 0,
        pulled: 0,
        conflicts: 0,
        rotated: false,
        refusals: const [FolderRefusal(kind: FolderRefusalKind.emptied)],
      );
    }
    // The copies this sync downloads, by path, so a segment is fetched once.
    final fetched = <String, List<Uint8List>>{};
    // The pool is gone: the keys go and the app decides what to do with its
    // data.
    if (await _folderTombstoned(folder, p, fetched)) {
      await _forget();
      throw const DeviceRemovedException();
    }
    // A failed PUT leaves an archived segment of this device missing from the
    // folder. Rewriting it first keeps the read below from taking the device's
    // own feed for a rollback, which would stop every later sync. A full check
    // also reads back this device's own segments and the folder's copies.
    final full = _fullCheckDue(p);
    await _folderWriter(p.keys.poolId).repair(full: full);
    var view = await _readFolderView(
      folder,
      p.keys.poolId,
      full: full,
      fetched: fetched,
    );
    if (view.chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    if (full) p.lastFullCheckMs = _nowMs;
    await _adoptPendingFolderKey();
    // Only the adopted chain removes this device: a read that lacks its add
    // entry leaves the keys in place.
    if (!p.chain.isActive(_dev.id)) {
      await _forget();
      throw const DeviceRemovedException();
    }
    if (!_staleRead(view)) {
      await _openFolderEpochs(view);
      await _adoptFolderKit(view);
    }
    final written = await _writeFolderChainEntries(folder, view);
    // A delete by a member that lost its fork was applied here: the pool is gone.
    if (written.deleted) {
      await _forget();
      throw const DeviceRemovedException();
    }
    view = written.view;
    final stale = _staleRead(view);
    if (!stale) await _countersignFolder(view);
    final merged = await mergeFeedRecords(
      keys: p.keys,
      view: view,
      adapter: adapter,
      isWriter: stale ? p.chain.isActive : null,
    );
    if (!stale && await _adoptRoutes(merged.routes)) _routesMoved = true;
    if (!stale) _members = await _folderMembers(view);
    await _persistPool();
    // From the moment the chain says a rotation is due until the rotate entry
    // lands, a record sealed now would sit under a key a removed device may
    // still hold. A refused read holds writes the same way. Local edits wait in
    // the adapter.
    final holding = _writesHeld(view);
    final (:pushed, :conflicts, :pulled, :oversized) =
        await _exchangeFolderRecords(adapter, view, merged.records, holding);
    if (!stale) {
      // The seen vector follows the re-seal, so a member that reads it has
      // already re-sealed what it authored under the rotation it passed.
      await _publishFolderSeen(view);
      await _dropFolderKeys(view, written.lapsed);
      await _dropOrphanKeys(view);
      await _compactFolder();
      p.lastFullSyncMs = _nowMs;
      _noteMemberSeen(p, view);
      await _persistPool();
    }
    return SyncReport(
      pushed: pushed,
      pulled: pulled,
      conflicts: conflicts,
      rotated: written.rotated,
      unreadable: merged.unreadable,
      oversized: oversized,
      changedSegments: view.changedSegments,
      refusals: view.refusals,
      writesHeld: holding,
    );
  }

  /// Pushes this device's edits, re-seals what a rotation left behind and
  /// applies what the folder changed, unless [holding] keeps writes back. A
  /// held device still reads, unless an unpushed edit would be replaced.
  Future<
    ({
      int pushed,
      int conflicts,
      int pulled,
      List<({String collection, String id})> oversized,
    })
  >
  _exchangeFolderRecords(
    SyncAdapter adapter,
    FeedView view,
    List<MergedRecord> records,
    bool holding,
  ) async {
    final p = _requirePool;
    final remote = <String, MergedRecord>{};
    for (final m in records) {
      remote[await p.keys.recordId(m.collection, m.localId)] = m;
    }
    final bases = await _readFolderBases();
    final handled = <String>{};
    final oversized = <({String collection, String id})>[];
    final (:pushed, :conflicts) = holding
        ? (pushed: 0, conflicts: 0)
        : await _pushFolderChanges(
            adapter,
            view,
            remote,
            bases,
            handled,
            oversized,
          );
    var unapplied = const <String, ({Set<String> heads, Set<String> after})>{};
    if (!holding) {
      // Records a rotation left under an older epoch are sealed again first, so
      // the incoming pass below sees them as this device's own.
      unapplied = await _resealFolder(view, handled, bases);
    }
    // Held devices still read. Only an unpushed local edit blocks the incoming
    // pass, since a remote version applied over it would replace that edit.
    final editWaits =
        holding &&
        (await runAppCallback(() => adapter.pendingChanges(limit: 1)))
            .isNotEmpty;
    // Records with a local edit were settled above; the rest apply only what
    // the folder changed since this device last read them.
    var pulled = 0;
    if (!editWaits) {
      pulled = await _applyHeadChanges(adapter, view, remote, bases, handled);
    }
    // A re-sealed record the incoming pass applied is based on its new
    // version, so the next read does not apply the same content again.
    for (final MapEntry(:key, :value) in unapplied.entries) {
      if (_sameHeads(bases[key] ?? const {}, value.heads)) {
        bases[key] = value.after;
      }
    }
    await _writeFolderBases(bases);
    return (
      pushed: pushed,
      conflicts: conflicts,
      pulled: pulled,
      oversized: oversized,
    );
  }

  /// Whether writes wait: a refused read, a due rotation, or keys behind the
  /// chain's epoch. A record sealed under keys behind the chain would be
  /// sealed under an epoch a removed device may still hold, and the next
  /// rotation would not re-seal it.
  bool _writesHeld(FeedView view) {
    final p = _requirePool;
    return _staleRead(view) ||
        p.chain.rotationDue ||
        p.keys.currentEpoch != p.chain.currentEpoch;
  }

  /// Whether [view] is a read this device refused to adopt: its chain is not
  /// the pool's stored chain. Its membership, epochs and rotations are not
  /// acted on.
  bool _staleRead(FeedView view) =>
      view.refusals.any((r) => r.kind == FolderRefusalKind.staleChain);

  /// The chain entries this device owes before it reads the records: the
  /// most senior member's removal of lapsed invites, then the rotation the
  /// adopted chain makes due. A read the chain refused owes none, since it is
  /// not the chain those entries would extend. Returns the view after the
  /// writes, whether a rotation ran, the lapsed invites, and whether the pool
  /// was deleted here.
  Future<({FeedView view, bool rotated, Set<String> lapsed, bool deleted})>
  _writeFolderChainEntries(FolderMode folder, FeedView view) async {
    final p = _requirePool;
    var rotated = false;
    if (!_staleRead(view)) {
      final exits = await _applyLostExits(folder, view);
      if (exits.deleted) {
        return (
          view: exits.view,
          rotated: false,
          lapsed: const <String>{},
          deleted: true,
        );
      }
      view = exits.view;
    }
    final lapsed = _staleRead(view)
        ? const <String>{}
        : await _lapsedFolderInvites(folder, view);
    // The removal of a lapsed invite rotates the epoch itself.
    if (!_staleRead(view) &&
        view.chain.senior == _dev.id &&
        lapsed.isNotEmpty) {
      for (final id in lapsed) {
        await _removeFolderDevice(id);
      }
      rotated = true;
      view = await _readFolderView(folder, p.keys.poolId);
    }
    // Any active member rotates a due pool that it holds the epoch key of and
    // the chain's kit. Two members that rotate at once fork, and the fork rules
    // pick one; the other adopts that rotation's key in _rotateFolder.
    if (!_staleRead(view) &&
        p.chain.rotationDue &&
        p.chain.isActive(_dev.id) &&
        await _mayRotate(view.chain) &&
        p.keys.currentEpoch == p.chain.currentEpoch) {
      await _rotateFolder(view);
      rotated = true;
      view = await _readFolderView(folder, p.keys.poolId);
    }
    return (view: view, rotated: rotated, lapsed: lapsed, deleted: false);
  }

  /// Applies a leave or a delete that lost its fork while its member stays
  /// active. A member that left, or deleted, forgot the pool, so nothing else
  /// finishes its write. The senior active member other than the losers applies
  /// it: a removal, when that member holds the kit, and a delete, which the pool
  /// then goes without. Returns the view after the writes, and whether the pool
  /// was deleted here.
  Future<({FeedView view, bool deleted})> _applyLostExits(
    FolderMode folder,
    FeedView view,
  ) async {
    final p = _requirePool;
    final chain = view.chain;
    final leavers = <String>{};
    final deleters = <String>{};
    for (final fork in chain.forks) {
      final winner = fork.winner;
      if (winner == null) continue;
      for (final raw in fork.entries) {
        if (constantTimeEquals(raw, winner)) continue;
        // Every fork entry parsed when the read listed it.
        final entry = ChainEntry.parse(raw);
        if (!chain.isActive(entry.actor)) continue;
        if (entry.kind == ChainKind.delete) {
          deleters.add(entry.actor);
        } else if (entry.kind == ChainKind.remove &&
            ChainBody.parse(entry.kind, entry.payload).deviceId ==
                entry.actor) {
          leavers.add(entry.actor);
        }
      }
    }
    if (leavers.isEmpty && deleters.isEmpty) {
      return (view: view, deleted: false);
    }
    final applier = _seniorExcept(chain, {...leavers, ...deleters});
    if (applier != _dev.id) return (view: view, deleted: false);
    var current = view;
    if (leavers.isNotEmpty && (_recoveryKit != null || chain.kitSpent)) {
      for (final id in leavers) {
        await _removeFolderDevice(id);
      }
      current = await _readFolderView(folder, p.keys.poolId);
    }
    if (deleters.isNotEmpty && !current.chain.deleted) {
      await _deleteFolderPool();
      return (view: current, deleted: true);
    }
    return (view: current, deleted: false);
  }

  /// The most senior active member not in [except], or null when none is.
  static String? _seniorExcept(ChainView chain, Set<String> except) {
    FeedMember? first;
    for (final m in chain.members.values) {
      if (!m.active || except.contains(m.id)) continue;
      final f = first;
      if (f == null ||
          m.admittedSeq! < f.admittedSeq! ||
          (m.admittedSeq == f.admittedSeq && m.id.compareTo(f.id) < 0)) {
        first = m;
      }
    }
    return first?.id;
  }

  /// The member records of the chain's members, read from the verified heads.
  /// Member records are reserved, so the record merge leaves them out; the
  /// member view and the upgrade blockers hold what each device published.
  Future<Map<String, MemberRecord>> _folderMembers(FeedView view) async {
    final p = _requirePool;
    final members = <String, MemberRecord>{};
    for (final MapEntry(key: id, value: member) in view.chain.members.entries) {
      final recordId = await p.keys.recordId(kMemberCollection, id);
      // Only the device itself, or the member that admitted it, describes it:
      // another member could otherwise rename it or change the protocol range
      // the upgrade reads.
      final heads = [
        for (final h in view.heads[recordId] ?? const <VersionNode>[])
          if (h.deviceId == id || h.deviceId == member.addedBy) h,
      ]..sort((x, y) => compareDerBytes(x.id, y.id));
      if (heads.isEmpty) continue;
      try {
        final o = await openRecordData(
          keys: p.keys,
          recordId: recordId,
          data: heads.first.version.envelope,
        );
        if (o.deleted) continue;
        members[id] = MemberRecord.fromJson(
          jsonDecode(utf8.decode(o.body)) as Map<String, Object?>,
        );
      } on Object {
        // A record that does not open or parse names nobody.
        continue;
      }
    }
    return members;
  }

  /// Pushes the adapter's pending changes in batches, refusing any in a
  /// collection the library reserves.
  Future<({int pushed, int conflicts})> _pushFolderChanges(
    SyncAdapter adapter,
    FeedView view,
    Map<String, MergedRecord> remote,
    Map<String, Set<String>> bases,
    Set<String> handled,
    List<({String collection, String id})> oversized,
  ) async {
    var pushed = 0;
    var conflicts = 0;
    // A batch that markPushed left dirty comes back with a new modifiedMs; the
    // seen set stops one that stays dirty from looping forever.
    final seen = <String>{};
    var limit = _pushBatchSize;
    while (true) {
      final raw = await runAppCallback(
        () => adapter.pendingChanges(limit: limit),
      );
      if (raw.isEmpty) break;
      final batch = [
        for (final c in raw)
          if (seen.add('${c.collection}\u0000${c.id}\u0000${c.modifiedMs}')) c,
      ];
      if (batch.isNotEmpty) {
        // The library's own collections are written by the library alone: an
        // app record there would stand in for a member, kit or route record.
        for (final c in batch) {
          checkRecordName(c.collection, c.id);
          if (isReservedCollection(c.collection)) {
            throw ArgumentError.value(
              c.collection,
              'collection',
              'is reserved for the library',
            );
          }
        }
        final r = await _folderPush(
          adapter,
          batch,
          view,
          remote,
          bases,
          handled,
          oversized,
        );
        pushed += r.pushed;
        conflicts += r.conflicts;
      }
      if (raw.length < limit) break;
      // Rows this sync already saw and left dirty, such as oversized ones, come
      // back first. Asking for that many more keeps a full batch of new rows.
      limit = _pushBatchSize + (raw.length - batch.length);
    }
    return (pushed: pushed, conflicts: conflicts);
  }

  /// Seals again each record whose heads all sit under an epoch older than the
  /// current one, as one new version in this device's feed that names every
  /// head. A device re-seals what it authored, and the most senior active member
  /// re-seals what a removed device authored, since only that member is sure to
  /// still have the keys to read it. A library record with several heads (a
  /// member record the senior member and the member both wrote at the join) is
  /// folded by the senior member alone, to the head that sorts first. Any other
  /// conflict is left for a local edit. A record is re-sealed only where its
  /// writer is the device whose feed carries it.
  ///
  /// Each head that opens only under an orphaned key (see [PoolKeys.orphans])
  /// is sealed again alone under the current epoch, naming that head as its
  /// parent, by the same devices: its writer, or the senior member for a
  /// removed writer. A conflicted record's other heads stay, so the conflict is
  /// still the app's to settle, but every head opens under a key members hold.
  ///
  /// Returns the re-sealed records another device authored whose heads the app
  /// has not applied yet, with those heads and the heads after the re-seal: the
  /// incoming pass still applies them.
  Future<Map<String, ({Set<String> heads, Set<String> after})>> _resealFolder(
    FeedView view,
    Set<String> handled,
    Map<String, Set<String>> bases,
  ) async {
    final p = _requirePool;
    final current = p.keys.currentEpoch;
    final isSenior = view.chain.senior == _dev.id;
    final entries = <FeedEntry>[];
    final unapplied = <String, ({Set<String> heads, Set<String> after})>{};
    for (final e in view.heads.entries) {
      if (handled.contains(e.key)) continue;
      final heads = [...e.value]..sort((x, y) => compareDerBytes(x.id, y.id));
      if (heads.any(
        (h) => (peekEpoch(h.version.envelope) ?? current) >= current,
      )) {
        continue;
      }
      final List<OpenedRecord> opened;
      try {
        opened = [
          for (final h in heads)
            await openRecordData(
              keys: p.keys,
              recordId: e.key,
              data: h.version.envelope,
            ),
        ];
      } on IntegrityException {
        continue;
      }
      // A head's writer must be the device whose feed carries it. A removed
      // device's feed can hold a record that names another device, and that
      // device must not re-seal it as its own.
      final carried = opened.indexed.every(
        (h) => h.$2.writerDeviceId == heads[h.$1].deviceId,
      );
      if (!carried) continue;
      final first = opened.first;
      final OpenedRecord o;
      if (heads.length == 1) {
        if (!_resealsFor(view.chain, first.writerDeviceId)) continue;
        o = first;
      } else {
        if (!isSenior || !isReservedCollection(first.collection)) continue;
        o = first;
      }
      final version = await _folderVersion(
        p.keys,
        o.collection,
        o.localId,
        o.deleted ? null : o.body,
        modifiedMs: o.modifiedMs,
        schema: o.schema,
        parents: [for (final h in heads) h.id],
      );
      entries.add(FeedEntry(FeedKind.record, version.encode()));
      final sealed = b64u(await version.id());
      final headIds = {for (final h in heads) b64u(h.id)};
      if (o.writerDeviceId != _dev.id &&
          !_sameHeads(headIds, bases[e.key] ?? const {})) {
        unapplied[e.key] = (heads: headIds, after: {sealed});
        continue;
      }
      bases[e.key] = {sealed};
      handled.add(e.key);
    }
    // A head sealed under an orphaned key is sealed again alone under the
    // current epoch, so the version names exactly the head it replaces. In a
    // conflicted record the other heads stay as they are.
    for (final e in view.heads.entries) {
      if (handled.contains(e.key)) continue;
      final headIds = {for (final node in e.value) b64u(node.id)};
      final after = {...headIds};
      var foreign = false;
      for (final node in e.value) {
        if (!_resealsFor(view.chain, node.deviceId)) continue;
        final epoch = peekEpoch(node.version.envelope);
        if (epoch == null || p.keys.orphanCount(epoch) == 0) continue;
        if (await _openable(p.keys, e.key, node)) continue;
        final o = await _openedUnderOrphan(p.keys, e.key, node);
        if (o == null || o.writerDeviceId != node.deviceId) continue;
        final version = await _folderVersion(
          p.keys,
          o.collection,
          o.localId,
          o.deleted ? null : o.body,
          modifiedMs: o.modifiedMs,
          schema: o.schema,
          parents: [node.id],
        );
        entries.add(FeedEntry(FeedKind.record, version.encode()));
        after
          ..remove(b64u(node.id))
          ..add(b64u(await version.id()));
        if (o.writerDeviceId != _dev.id) foreign = true;
      }
      if (_sameHeads(after, headIds)) continue;
      if (foreign && !_sameHeads(headIds, bases[e.key] ?? const {})) {
        unapplied[e.key] = (heads: headIds, after: after);
        continue;
      }
      bases[e.key] = after;
      // A record that keeps a conflict is still the incoming pass's to apply.
      if (after.length == 1) handled.add(e.key);
    }
    await _appendFolderEntries(entries);
    return unapplied;
  }

  /// Drops each orphaned key that no head this device still needs: a head it
  /// seals again (see [_resealsFor]) that opens under it and under no current
  /// key. The view is the one this sync read, so a head sealed again in this
  /// sync is dropped by the next sync.
  Future<void> _dropOrphanKeys(FeedView view) async {
    final p = _requirePool;
    if (p.keys.orphans.isEmpty) return;
    final needed = <(int, int)>{};
    for (final e in view.heads.entries) {
      for (final node in e.value) {
        if (!_resealsFor(view.chain, node.deviceId)) continue;
        final epoch = peekEpoch(node.version.envelope);
        if (epoch == null || p.keys.orphanCount(epoch) == 0) continue;
        if (await _openable(p.keys, e.key, node)) continue;
        for (var i = 0; i < p.keys.orphanCount(epoch); i++) {
          if (await _openable(p.keys, e.key, node, orphan: i)) {
            needed.add((epoch, i));
          }
        }
      }
    }
    var dropped = false;
    for (final epoch in p.keys.orphans.keys.toList()) {
      // Highest index first, so the indices still to check keep their place.
      for (var i = p.keys.orphanCount(epoch) - 1; i >= 0; i--) {
        if (needed.contains((epoch, i))) continue;
        p.keys.dropOrphan(epoch, i);
        dropped = true;
      }
    }
    if (dropped) await _persistPool();
  }

  /// Appends [entries] as one or more segments, each within the byte budget and
  /// the entry cap of a segment, so a large batch is split rather than refused.
  Future<void> _appendFolderEntries(List<FeedEntry> entries) async {
    final writer = _folderWriter(_requirePool.keys.poolId);
    var chunk = <FeedEntry>[];
    var bytes = 0;
    for (final e in entries) {
      final size = e.encode().length;
      if (chunk.isNotEmpty &&
          (bytes + size > kFeedEntryBudget ||
              chunk.length == kFeedMaxEntries)) {
        await writer.append(chunk);
        chunk = [];
        bytes = 0;
      }
      chunk.add(e);
      bytes += size;
    }
    if (chunk.isNotEmpty) await writer.append(chunk);
  }

  /// Publishes this device's verified vector and the chain head it adopted when
  /// either differs from the last one it published. A compaction elsewhere reads
  /// the vector, and the members read the head as this device's ack.
  Future<void> _publishFolderSeen(FeedView view) async {
    final p = _requirePool;
    // Only called once the view is adopted, so the chain has a head.
    final head = view.chain.head!;
    final published = view.seenBy[_dev.id] ?? const <String, int>{};
    final ack = view.acks[_dev.id]?.head;
    final headMoved =
        ack == null ||
        ack.seq != head.seq ||
        !constantTimeEquals(ack.hash, head.hash);
    final vectorMoved = view.seen.entries.any(
      (e) => e.key != _dev.id && published[e.key] != e.value,
    );
    if (headMoved || vectorMoved) {
      await _folderWriter(p.keys.poolId).publishSeen(head, view.seen);
    }
  }

  /// Whether the rotation that made [epoch] has reached every active member: each
  /// one's latest seen vector covers the segment that carries the rotate entry.
  bool _rotationPassed(FeedView view, int epoch, Set<String> lapsed) {
    final binding = view.chain.rotations[epoch];
    if (binding == null) return false;
    int? rotateSeq;
    for (final e in view.chain.entryHashes.entries) {
      if (constantTimeEquals(e.value, binding.chainHead)) rotateSeq = e.key + 1;
    }
    final at = rotateSeq == null ? null : view.chainAt[rotateSeq];
    if (at == null) return false;
    for (final m in view.chain.members.values) {
      if (!m.active || m.id == _dev.id || lapsed.contains(m.id)) continue;
      final covered = view.seenBy[m.id]?[at.device] ?? -1;
      if (covered < at.seq) return false;
    }
    return true;
  }

  /// Drops every epoch key below the newest rotation that has passed, and only
  /// when no record head is sealed under an epoch below it. A head this device
  /// cannot read blocks the drop, since its epoch is unknown to it.
  Future<void> _dropFolderKeys(FeedView view, Set<String> lapsed) async {
    final p = _requirePool;
    var cap = p.keys.currentEpoch;
    for (final nodes in view.heads.values) {
      for (final n in nodes) {
        final epoch = peekEpoch(n.version.envelope) ?? 0;
        if (epoch < cap) cap = epoch;
      }
    }
    var floor = 1;
    for (final epoch in view.chain.rotations.keys.toList()..sort()) {
      if (epoch <= cap && _rotationPassed(view, epoch, lapsed)) floor = epoch;
    }
    if (floor <= p.keys.lowestEpoch) return;
    p.keys.dropBelow(floor);
    await _persistPool();
  }

  /// Compacts this device's feed once [kFolderCompactEvery] segments have been
  /// written since its last snapshot. The view is read again: a snapshot made
  /// from the view this sync began with would miss the segments it just wrote.
  Future<void> _compactFolder() async {
    final p = _requirePool;
    final folder = _requireFolder;
    final high = await folder.archive.highestSeq(_dev.id);
    if (high == null || high - p.folderSnapshotSeq < kFolderCompactEvery) {
      return;
    }
    final view = await _readFolderView(folder, p.keys.poolId);
    if (_staleRead(view)) return;
    final active = {
      for (final m in view.chain.members.values)
        if (m.active) m.id,
    };
    try {
      await _folderWriter(p.keys.poolId)
          .compact(view: view, activeMembers: active);
    } on SegmentTooLargeException {
      // The live state does not fit one snapshot: the feed keeps its segments.
      return;
    }
    p.folderSnapshotSeq = (await folder.archive.highestSeq(_dev.id)) ?? 0;
    await _persistPool();
  }

  /// Rotates this device's device key. The rekey entry is signed by the old key,
  /// and the new key covers the seqs from the segment after it, so the old key
  /// is closed at that point in the chain (`docs/modes.md`, "Keys and eras").
  Future<void> _rekeyFolder() async {
    final p = _requirePool;
    final folder = _requireFolder;
    final old = _dev;
    final next = await _DeviceKeys.draw(old.id, _random);
    final view = await _readFolderView(folder, p.keys.poolId);
    final head = view.chain.head;
    if (head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    final position = await nextPosition(folder.archive, old.id);
    final fromSeq = position.seq + 1;
    _pendingKeys = next;
    await _persistDevice();
    final payload = await ChainPayload.rekey(
      app: config.appId,
      poolId: p.keys.poolId,
      seq: head.nextSeq,
      prev: head.nextPrev,
      actor: old.id,
      newSigner: next.sign,
      signPub: next.identity.signPub,
      boxPub: next.identity.boxPub,
      fromSeq: fromSeq,
      random: _random,
    );
    final entry = await _entryAfter(
      head,
      p.keys.poolId,
      ChainKind.rekey,
      payload,
    );
    await _folderWriter(p.keys.poolId)
        .append([FeedEntry(FeedKind.chain, entry)]);
    // An entry at the same head can win the fork, and then the chain never
    // records the new key. The new key is kept pending until a read shows the
    // chain records it, and the old key signs until then.
    await _readFolderView(folder, p.keys.poolId);
    await _adoptPendingFolderKey();
    if (_pendingKeys != null) {
      throw const KodsyncException(
        'the folder chain does not record the new device key; the old key is kept',
      );
    }
  }

  /// Switches to the pending device key once the adopted chain records it.
  /// Called on every read before this device writes, so a rekey that lands
  /// late is adopted before any segment the new key must sign.
  Future<void> _adoptPendingFolderKey() async {
    final pending = _pendingKeys;
    if (pending == null) return;
    final recorded = _requirePool.chain.devices[_dev.id];
    if (recorded == null ||
        !recorded.active ||
        !constantTimeEquals(recorded.signPub, pending.identity.signPub)) {
      return;
    }
    _device = pending;
    _pendingKeys = null;
    await _persistDevice();
  }

  /// Writes one batch of local changes as one segment. The segment is archived
  /// and published before the adapter hears that the changes went out.
  Future<({int pushed, int conflicts})> _folderPush(
    SyncAdapter adapter,
    List<OutgoingChange> batch,
    FeedView view,
    Map<String, MergedRecord> remote,
    Map<String, Set<String>> bases,
    Set<String> handled,
    List<({String collection, String id})> oversized,
  ) async {
    final p = _requirePool;
    final entries = <FeedEntry>[];
    final applied = <IncomingChange>[];
    final done = <OutgoingChange>[];
    // Bases move only once the writes they describe have landed. A crash before
    // that leaves the old bases, so the next sync resolves the record again.
    final remoteWins =
        <({String id, MergedRecord record, Set<String> heads})>[];
    final pushedBases = <String, Set<String>>{};
    var conflicts = 0;
    for (final c in batch) {
      final appliedBefore = applied.length;
      final id = await p.keys.recordId(c.collection, c.id);
      handled.add(id);
      final nodes = view.heads[id] ?? const <VersionNode>[];
      final current = {for (final n in nodes) b64u(n.id)};
      final theirs = remote[id];
      // A head under an epoch this device lacks holds the record: it may open
      // once the key arrives. An edit pushed now would replace a version nobody
      // here has read, so it waits, still dirty, until then. Heads that fail
      // under a key held here are garbage and do not hold it.
      if (nodes.any(
        (n) => sealedUnderMissingEpoch(
          p.keys,
          n.version.envelope,
          chainEpoch: view.chain.epoch,
        ),
      )) {
        continue;
      }
      var body = c.body;
      var modifiedMs = c.modifiedMs;
      // A crash after the segment append but before the bases write leaves
      // this device's own version as the remote head with the same content;
      // that is not a conflict.
      final converged =
          theirs != null &&
          _sameHeads(current, {for (final h in theirs.heads) b64u(h)}) &&
          _sameBody(theirs.body, c.body);
      if (theirs != null &&
          !converged &&
          !_sameHeads(current, bases[id] ?? const {})) {
        conflicts++;
        final choice = await runAppCallback(
          () => adapter.resolve(_ownWrite(c), _incoming(theirs)),
        );
        switch (choice) {
          case KeepRemote():
            applied.add(_incoming(theirs, settles: c.modifiedMs));
            remoteWins.add((id: id, record: theirs, heads: current));
            continue;
          case KeepLocal():
            break;
          case Merged(body: final merged):
            body = merged;
            modifiedMs = max(c.modifiedMs, theirs.modifiedMs);
            applied.add(
              IncomingChange(
                collection: c.collection,
                id: c.id,
                body: merged,
                deleted: false,
                modifiedMs: modifiedMs,
                schema: c.schema,
                writerDeviceId: _dev.id,
                settles: c.modifiedMs,
              ),
            );
        }
      }
      final RecordVersion version;
      try {
        version = await _folderVersion(
          p.keys,
          c.collection,
          c.id,
          body,
          modifiedMs: modifiedMs,
          schema: c.schema,
          sensitivity: c.sensitivity,
          parents: [
            for (final n in nodes)
              if (await _opens(p.keys, id, n)) n.id,
          ],
        );
      } on RecordTooLargeException {
        // The row stays dirty and is reported; the rest of the batch goes out.
        // A merge made for it is not applied, as it was never sent.
        applied.length = appliedBefore;
        oversized.add((collection: c.collection, id: c.id));
        continue;
      }
      entries.add(FeedEntry(FeedKind.record, version.encode()));
      pushedBases[id] = {b64u(await version.id())};
      done.add(c);
    }
    await _appendFolderEntries(entries);
    if (applied.isNotEmpty) {
      await runAppCallback(() => adapter.applyRemote(applied));
    }
    if (done.isNotEmpty) await runAppCallback(() => adapter.markPushed(done));
    bases.addAll(pushedBases);
    await _advanceBases(adapter, remoteWins, bases);
    await _writeFolderBases(bases);
    return (pushed: done.length, conflicts: conflicts);
  }

  /// Whether this device seals again what [author] wrote: its own records, and
  /// a removed device's when this device is the senior member, since a removed
  /// device never will.
  bool _resealsFor(ChainView chain, String author) =>
      author == _dev.id || (chain.senior == _dev.id && !chain.isActive(author));

  /// Whether the head [node] of record [recordId] opens with [keys], under the
  /// current key of its epoch or an orphaned one. A head that opens with neither
  /// is left standing by a local edit: naming it as a parent would supersede a
  /// version this device cannot read, which may be honest under a key this
  /// device has lost.
  Future<bool> _opens(PoolKeys keys, String recordId, VersionNode node) async =>
      await _openable(keys, recordId, node) ||
      await _openedUnderOrphan(keys, recordId, node) != null;

  /// Whether the head [node] opens under the current key of its epoch, or under
  /// orphan [orphan] of that epoch when one is given.
  Future<bool> _openable(
    PoolKeys keys,
    String recordId,
    VersionNode node, {
    int? orphan,
  }) async {
    try {
      await openRecordData(
        keys: keys,
        recordId: recordId,
        data: node.version.envelope,
        orphan: orphan,
      );
      return true;
    } on IntegrityException {
      return false;
    }
  }

  /// The record [node] opens to under the first orphan of its epoch that opens
  /// it, or null when no orphan of the epoch does.
  Future<OpenedRecord?> _openedUnderOrphan(
    PoolKeys keys,
    String recordId,
    VersionNode node,
  ) async {
    final epoch = peekEpoch(node.version.envelope);
    if (epoch == null) return null;
    for (var i = 0; i < keys.orphanCount(epoch); i++) {
      try {
        return await openRecordData(
          keys: keys,
          recordId: recordId,
          data: node.version.envelope,
          orphan: i,
        );
      } on IntegrityException {
        continue;
      }
    }
    return null;
  }

  /// A pending local change as [SyncAdapter.resolve] sees it. This device wrote
  /// it, so it names itself: a tie in [lastWriterWins] then breaks the same way
  /// on every device, whatever the app passes as the local device id.
  OutgoingChange _ownWrite(OutgoingChange c) => OutgoingChange(
    collection: c.collection,
    id: c.id,
    body: c.body,
    modifiedMs: c.modifiedMs,
    schema: c.schema,
    sensitivity: c.sensitivity,
    writerDeviceId: _dev.id,
  );

  IncomingChange _incoming(MergedRecord m, {int? settles}) => IncomingChange(
    collection: m.collection,
    id: m.localId,
    body: m.body,
    deleted: m.deleted,
    modifiedMs: m.modifiedMs,
    schema: m.schema,
    writerDeviceId: m.writerDeviceId,
    settles: settles,
  );

  /// Applies the records whose folder heads changed since [bases] and that are
  /// not in [skip]. A record the app holds an unpushed edit for is left alone:
  /// its base stays old, so the next push meets the remote head as a conflict
  /// and the app's resolve decides. Each applied record's heads become its base
  /// once [SyncAdapter.applyRemote] has returned, so an unchanged record is not
  /// read again. Returns how many records were applied.
  Future<int> _applyHeadChanges(
    SyncAdapter adapter,
    FeedView view,
    Map<String, MergedRecord> remote,
    Map<String, Set<String>> bases,
    Set<String> skip,
  ) async {
    final incoming = <IncomingChange>[];
    final pulled = <({String id, MergedRecord record, Set<String> heads})>[];
    for (final e in view.heads.entries) {
      if (skip.contains(e.key)) continue;
      final current = {for (final n in e.value) b64u(n.id)};
      if (_sameHeads(current, bases[e.key] ?? const {})) continue;
      final m = remote[e.key];
      if (m == null) continue;
      if (await runAppCallback(
        () => adapter.hasPendingChange(m.collection, m.localId),
      )) {
        continue;
      }
      pulled.add((id: e.key, record: m, heads: current));
      incoming.add(_incoming(m));
    }
    if (incoming.isNotEmpty) {
      await runAppCallback(() => adapter.applyRemote(incoming));
    }
    return _advanceBases(adapter, pulled, bases);
  }

  /// Moves the bases of records whose remote value was written. A record the
  /// app edited after the write was checked is not in the app's store, so its
  /// base stays old and the next sync resolves that edit against the remote.
  /// Returns how many bases moved.
  Future<int> _advanceBases(
    SyncAdapter adapter,
    List<({String id, MergedRecord record, Set<String> heads})> written,
    Map<String, Set<String>> bases,
  ) async {
    var moved = 0;
    for (final w in written) {
      final edited = await runAppCallback(
        () => adapter.hasPendingChange(w.record.collection, w.record.localId),
      );
      if (edited) continue;
      bases[w.id] = w.heads;
      moved++;
    }
    return moved;
  }

  static bool _sameHeads(Set<String> a, Set<String> b) =>
      a.length == b.length && a.containsAll(b);
  static bool _sameBody(Uint8List? a, Uint8List? b) {
    if (a == null || b == null) return a == b;
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// The folder as the join reads it. While no genesis is pinned and the read
  /// finds several, each is tried in turn, and the one whose chain holds the
  /// welcome's entry is pinned: only the member's own chain holds that entry.
  Future<FeedView> _readJoinView(FolderMode folder, Welcome w) async {
    final view = await _readFolderView(folder, w.poolId);
    if (_joinGenesis != null || view.chain.head != null) return view;
    for (final fork in view.chain.forks) {
      if (fork.seq != 0) continue;
      for (final raw in fork.entries) {
        _joinGenesis = await sha512(raw);
        final pinned = await _readFolderView(folder, w.poolId);
        if (await _holdsWelcomeEntry(pinned.chain, w)) return pinned;
      }
    }
    _joinGenesis = null;
    return view;
  }

  /// Whether the welcome's entry is in [chain]. An add that commuted with
  /// another add at its seq is not the head, so it is found among the fork's
  /// entries.
  Future<bool> _holdsWelcomeEntry(ChainView chain, Welcome w) async {
    if (chain.hasEntry(w.chainSeq, w.chainHash)) return true;
    for (final fork in chain.forks) {
      if (fork.seq != w.chainSeq) continue;
      for (final raw in fork.entries) {
        if (constantTimeEquals(await sha512(raw), w.chainHash)) return true;
      }
    }
    return false;
  }

  bool _admissionVisible(FeedView view, Welcome w) {
    final head = view.chain.head;
    return head != null &&
        head.seq >= w.chainSeq &&
        view.chain.isActive(_dev.id);
  }

  /// Opens the epoch wraps this device has not yet, under the pool's persisted
  /// naming key. A rotation this device was not left out of reaches it here.
  Future<void> _openFolderEpochs(FeedView view, {FolderReader? store}) async {
    final p = _requirePool;
    final before = p.keys.currentEpoch;
    final dropped = await _orphanLosingEpochs(view);
    if (view.chain.epoch > p.keys.currentEpoch) {
      await openEpochs(
        app: config.appId,
        poolId: p.keys.poolId,
        chain: view.chain,
        store: store ?? _requireFolder.store,
        recipient: _dev.id,
        box: _dev.box,
        held: p.keys.epochs,
        naming: p.keys.naming,
        auths: p.keys.auths,
      );
    }
    if (dropped || p.keys.currentEpoch != before) await _persistPool();
  }

  /// Moves to the orphans each held epoch key from 2 up that the chain does not
  /// bind to: the chain names no rotate for its epoch, or names another auth for
  /// it. Two members can rotate at one seq, and the fork rules pick one; a
  /// rotate that lost its fork leaves its key here as an orphan, which still
  /// opens what was sealed under it. Each read checks every epoch, since a fork
  /// can settle after this device kept its own key. Returns whether a key moved.
  Future<bool> _orphanLosingEpochs(FeedView view) async {
    final p = _requirePool;
    var moved = false;
    for (final epoch in p.keys.epochs.keys.toList()) {
      if (epoch < 2) continue;
      final binding = view.chain.rotations[epoch];
      if (binding != null &&
          await commitmentForm(
                binding.authHash,
                epoch: epoch,
                key: p.keys.key(epoch),
                naming: p.keys.naming,
                auth: p.keys.authOf(epoch),
              ) !=
              null) {
        continue;
      }
      p.keys.orphanEpoch(epoch);
      moved = true;
    }
    return moved;
  }

  /// The active devices whose invite has lapsed: admitted by an add entry that
  /// this device first read more than [kInviteWindow] ago, by its own clock,
  /// and not proven, since no segment of theirs is in the folder. A route's
  /// file times are the provider's to set, so they would let a provider date
  /// an add back and have a fresh invite removed before it could join.
  Future<Set<String>> _lapsedFolderInvites(
    FolderMode folder,
    FeedView view,
  ) async {
    final lapsed = <String>{};
    final seen = await _readInviteSeen();
    final kept = <String, int>{};
    for (final m in view.chain.members.values) {
      final addSeq = m.addSeq;
      if (!m.active || addSeq == null || view.chainAt[addSeq] == null) {
        continue;
      }
      // A device that has written any segment is proven: its own member record
      // is one. A device whose feed this read refused still proved itself: its
      // verified segments are in the archive.
      final proven =
          view.seen.containsKey(m.id) ||
          await folder.archive.highestSeq(m.id) != null;
      if (proven) continue;
      final firstSeen = kept[m.id] = seen[m.id] ?? _nowMs;
      if (inviteLapsed(
        proven: false,
        addedAtMs: firstSeen,
        nowMs: _nowMs,
        window: kInviteWindow,
      )) {
        lapsed.add(m.id);
      }
    }
    // Only open invites are kept, so the record does not grow with the pool.
    if (!_sameTimes(seen, kept)) {
      await _secrets.write(_inviteSeenKey, _json(kept));
    }
    return lapsed;
  }

  String get _inviteSeenKey => 'kodsync.${config.appId}.invite-seen';

  Future<Map<String, int>> _readInviteSeen() async {
    final raw = await _secrets.read(_inviteSeenKey);
    if (raw == null) return {};
    final j = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
    return {for (final e in j.entries) e.key: e.value! as int};
  }

  static bool _sameTimes(Map<String, int> a, Map<String, int> b) =>
      a.length == b.length && a.entries.every((e) => b[e.key] == e.value);

  /// Removes [deviceId] and tombstones its member record. The removal, its cut
  /// and the tombstone share one segment, written again at the head the read
  /// shows when a concurrent entry took its seq. The rotation follows once the
  /// chain says it is due, so the removed device has no wrap for the epoch that
  /// comes after it.
  Future<void> _removeFolderDevice(String deviceId) async {
    final p = _requirePool;
    final folder = _requireFolder;
    final poolId = p.keys.poolId;
    final view = await _readFolderView(folder, poolId);
    if (view.chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    _requireMember(view.chain);
    if (!view.chain.isActive(deviceId)) {
      throw KodsyncException('device ${shown(deviceId)} is not in the pool');
    }
    // The removal rotates, and the rotation wraps for a live kit. Refused here,
    // before the remove entry lands, so a removal never stays half done.
    if (_recoveryKit == null && !view.chain.kitSpent) {
      throw const IntegrityException('the pool has no recovery kit');
    }
    final landed = await _landChainEntry(
      folder,
      poolId,
      view: view,
      build: (v) => _removalEntries(p, v, deviceId),
      landed: (c) => !c.isActive(deviceId),
    );
    _members.remove(deviceId);
    await _persistPool();
    // A device whose kit was replaced cannot wrap for the chain's kit. Its
    // removal still lands, and the pool stays due for the holder of that kit,
    // which writes are held for until it rotates.
    if (landed.chain.rotationDue && await _mayRotate(landed.chain)) {
      await _rotateFolder(landed);
    }
  }

  /// Writes the entries [build] makes at the head [view] reads, then reads back.
  /// An entry that a concurrent entry beat at its seq leaves its effect out of
  /// the chain, so it is written again at the head the read shows, while the
  /// effect [landed] names is still absent. Throws when [_chainWrites] writes do
  /// not land.
  Future<FeedView> _landChainEntry(
    FolderMode folder,
    String poolId, {
    required FeedView view,
    required Future<List<FeedEntry>> Function(FeedView view) build,
    required bool Function(ChainView chain) landed,
  }) async {
    var current = view;
    for (var write = 0; write < _chainWrites; write++) {
      if (landed(current.chain)) return current;
      await _appendFolderEntries(await build(current));
      current = await _readFolderView(folder, poolId);
    }
    if (landed(current.chain)) return current;
    throw const KodsyncException('the chain entry did not land');
  }

  /// The entries that remove [deviceId] at the head [v] reads: its tombstone
  /// record, its remove entry, and the cut that keeps the records of its feed
  /// counted. A device's own removal cuts at the segment that carries it, so its
  /// records stay counted as they do after another member's removal. Another
  /// member's removal cuts at the last segment of that feed this device verified.
  Future<List<FeedEntry>> _removalEntries(
    _Pool p,
    FeedView v,
    String deviceId,
  ) async {
    final head = v.chain.head!;
    final recordId = await p.keys.recordId(kMemberCollection, deviceId);
    final tombstone = await _folderVersion(
      p.keys,
      kMemberCollection,
      deviceId,
      null,
      modifiedMs: _nowMs,
      parents: [
        for (final n in v.heads[recordId] ?? const <VersionNode>[]) n.id,
      ],
    );
    final self = deviceId == _dev.id;
    final archive = _requireFolder.archive;
    final cutSeq = self
        ? (await nextPosition(archive, _dev.id)).seq
        : v.seen[deviceId];
    // The cut names the segment it ends at, as this device verified it. The
    // archive holds every segment the view applied.
    final cutSegment = self || cutSeq == null
        ? null
        : await archive.segment(deviceId, cutSeq);
    if (!self && cutSeq != null && cutSegment == null) {
      throw StateError('the archive lacks $deviceId at $cutSeq');
    }
    return [
      FeedEntry(FeedKind.record, tombstone.encode()),
      FeedEntry(
        FeedKind.chain,
        await _entryAfter(
          head,
          p.keys.poolId,
          ChainKind.remove,
          ChainPayload.remove(deviceId: deviceId),
        ),
      ),
      if (cutSeq != null)
        FeedEntry(
          FeedKind.cut,
          RemovalCut(
            deviceId: deviceId,
            seq: cutSeq,
            hash: cutSegment == null ? null : await sha512(cutSegment),
          ).encode(),
        ),
    ];
  }

  /// Takes the kit record from the verified heads when it names the chain's
  /// live kit, so a member that did not make the kit, after another member's
  /// replacement, can still wrap for it. A record that does not open
  /// or does not match the chain leaves the held kit as it is.
  Future<void> _adoptFolderKit(FeedView view) async {
    final p = _requirePool;
    final recordId = await p.keys.recordId(kRecoveryCollection, kRecoveryId);
    final heads = [...?view.heads[recordId]]
      ..sort((x, y) => compareDerBytes(x.id, y.id));
    for (final head in heads) {
      final _Kit kit;
      try {
        final o = await openRecordData(
          keys: p.keys,
          recordId: recordId,
          data: head.version.envelope,
        );
        if (o.deleted) continue;
        kit = _kitFromJson(
          jsonDecode(utf8.decode(o.body)) as Map<String, Object?>,
        );
      } on Object {
        continue;
      }
      if (!await _kitIsLive(kit, view.chain)) continue;
      final held = _recoveryKit;
      if (held != null && constantTimeEquals(held.signPub, kit.signPub)) {
        return;
      }
      _recoveryKit = kit;
      await _persistPool();
      return;
    }
  }

  /// Writes one file of a kit. A retry of the same kit lands on a copy already
  /// there, which [ours] accepts; any other copy is refused.
  Future<void> _writeKitFile(
    FolderStore store,
    String path,
    Uint8List bytes,
    Future<bool> Function() ours,
  ) async {
    if (await store.writeOnce(path, bytes) || await ours()) return;
    throw KodsyncException('the folder already holds ${shown(path)}');
  }

  /// Whether this device may make the rotation the chain is due for: the chain
  /// has no live kit, or this device holds the kit the chain names.
  Future<bool> _mayRotate(ChainView chain) async {
    if (chain.kitSpent) return true;
    final kit = _recoveryKit;
    return kit != null && await _kitIsLive(kit, chain);
  }

  /// Whether [kit] is the kit the chain names, wrap key included.
  Future<bool> _kitIsLive(_Kit kit, ChainView chain) async {
    final sign = chain.kitSignPub;
    final box = chain.kitBoxPub;
    final commit = chain.kitWrapCommit;
    return sign != null &&
        box != null &&
        commit != null &&
        constantTimeEquals(kit.signPub, sign) &&
        constantTimeEquals(kit.boxPub, box) &&
        constantTimeEquals(await kitWrapCommitment(kit.wrapKey), commit);
  }

  /// Makes the next epoch over the chain in [view]: the wraps first, one per
  /// active member and one for the kit, then the segment with the rotate entry.
  Future<void> _rotateFolder(FeedView view) async {
    final p = _requirePool;
    final kit = view.chain.kitSpent ? null : _recoveryKit;
    if (kit == null && !view.chain.kitSpent) {
      throw const IntegrityException('the pool has no recovery kit');
    }
    if (kit != null && !await _kitIsLive(kit, view.chain)) {
      throw const IntegrityException(
        'the recovery record wrap key does not match the chain',
      );
    }
    final head = view.chain.head;
    if (head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    // A key kept from a rotate that lost its fork has the chain's epoch number
    // but not its binding. A removal can run before any sync settled that, so
    // the key goes to the orphans here and the bound one is opened: the next
    // epoch is then sealed under the key every member holds.
    if (!_staleRead(view)) await _openFolderEpochs(view);
    final rotation = await rotateEpoch(
      app: config.appId,
      poolId: p.keys.poolId,
      keys: p.keys,
      chain: view.chain,
      kitWrapKey: kit?.wrapKey,
      random: _random,
      kitRecipient: kit == null
          ? kRecoveryRecipient
          : await currentKitRecipient(
              _requireFolder.store,
              kit.signPub,
              app: config.appId,
              poolId: p.keys.poolId,
            ),
    );
    final store = _requireFolder.store;
    for (final w in rotation.wraps.entries) {
      if (!await store.writeOnce(w.key, w.value)) {
        throw KodsyncException('the folder already holds ${w.key}');
      }
    }
    await _folderWriter(p.keys.poolId).append([
      FeedEntry(
        FeedKind.chain,
        await _entryAfter(
          head,
          p.keys.poolId,
          ChainKind.rotate,
          ChainPayload.rotate(
            epoch: rotation.epoch,
            authHash: rotation.authHash,
          ),
        ),
      ),
    ]);
    p.keys.epochs[rotation.epoch] = rotation.key;
    p.keys.auths[rotation.epoch] = rotation.auth;
    await _persistPool();
    // Another member's rotate may have taken this seq. Then the chain names its
    // key for the epoch, and this device orphans its own (see _orphanLosingEpochs).
    final after = await _readFolderView(_requireFolder, p.keys.poolId);
    if (!_staleRead(after)) await _openFolderEpochs(after);
  }

  /// The recovery entries the folder holds that the chain verifies alone: the
  /// kit's recover-start and recover-complete. Member countersigns are not
  /// entries; they are read by [_countersignFor]. The listing and the files
  /// are read within the sync's caps. A read that fails or is over a cap is
  /// reported as a refusal and yields no entries: an entry left out would read
  /// as a recovery that is not open, and the countersign would then be skipped
  /// without a word.
  ///
  /// Only a file named for its own SHA-512 is an entry, so names of any other
  /// form do not count toward the caps, and a file that does not hash to its
  /// name is skipped. The start of a recovery this device saw open in pool
  /// [poolId], and that its stored chain still holds open, is read from the
  /// secret store as well, and written back when the folder lost it: a member
  /// who deletes it cannot hide the recovery from the devices that saw it, nor
  /// from those they sync with.
  Future<({List<Uint8List> entries, List<FolderRefusal> refusals})> _looseChain(
    FolderMode folder, {
    required String poolId,
  }) async {
    final store = folder.store;
    final limits = folder.limits;
    final List<String> listed;
    try {
      listed = await store.list('recover');
    } on FolderLimitException {
      return _refusedLoose(FolderRefusalKind.overLimit);
    } on KodsyncException {
      return _refusedLoose(FolderRefusalKind.malformed);
    }
    final names = [
      for (final name in listed)
        if (_recoverEntryName.hasMatch(name)) name,
    ];
    if (names.length > limits.filesPerSync) {
      return _refusedLoose(FolderRefusalKind.overLimit);
    }
    final out = <Uint8List>[];
    final found = <String>{};
    var bytes = 0;
    for (final name in names) {
      final Uint8List? raw;
      try {
        raw = await store.read('recover/$name');
      } on KodsyncException {
        return _refusedLoose(FolderRefusalKind.malformed);
      }
      if (raw == null) continue;
      bytes += raw.length;
      if (bytes > limits.bytesPerSync) {
        return _refusedLoose(FolderRefusalKind.overLimit);
      }
      final hash = b64u(await sha512(raw));
      if (name.substring(0, name.indexOf('.')) != hash) continue;
      found.add(hash);
      out.add(raw);
    }
    final held = await _heldRecoverStart(poolId);
    final open = _pool?.keys.poolId == poolId
        ? _pool!.chain.pending?.startHash
        : null;
    if (held != null && open != null) {
      final hash = await sha512(held);
      if (constantTimeEquals(hash, open) && !found.contains(b64u(hash))) {
        out.add(held);
        try {
          await store.writeOnce(recoverStartPath(hash), held);
        } on KodsyncException {
          // A device that may not write the folder still reads the start.
        }
      }
    }
    return (entries: out, refusals: const <FolderRefusal>[]);
  }

  static final RegExp _recoverEntryName = RegExp(
    r'^[A-Za-z0-9_-]{86}\.(start|complete)$',
  );

  String get _recoverStartKey => 'kodsync.${config.appId}.recover-start';

  /// The start of the recovery this device last saw open in pool [poolId].
  Future<Uint8List?> _heldRecoverStart(String poolId) async {
    final raw = await _secrets.read(_recoverStartKey);
    if (raw == null) return null;
    final j = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
    return j['pool'] == poolId ? unb64u(j['entry']! as String) : null;
  }

  /// Keeps the start with hash [start] as the folder holds it, so a later
  /// read still finds it after a member deletes the file.
  Future<void> _keepRecoverStart(String poolId, Uint8List start) async {
    final held = await _heldRecoverStart(poolId);
    if (held != null && constantTimeEquals(await sha512(held), start)) return;
    final raw = await _requireFolder.store.read(recoverStartPath(start));
    if (raw == null || !constantTimeEquals(await sha512(raw), start)) return;
    await _secrets.write(
      _recoverStartKey,
      _json({'pool': poolId, 'entry': b64u(raw)}),
    );
  }

  static ({List<Uint8List> entries, List<FolderRefusal> refusals})
  _refusedLoose(FolderRefusalKind kind) =>
      (entries: const [], refusals: [FolderRefusal(kind: kind)]);

  String get _recoverSeenKey => 'kodsync.${config.appId}.recover-seen';

  /// Member: countersigns the open recovery once this device has waited the
  /// recovery wait on its own clock from its first sight of the start. The
  /// first sight is kept in the secret store, so a restart does not restart
  /// the wait (`docs/modes.md`, "Recovery clocks").
  Future<void> _countersignFolder(FeedView view) async {
    final p = _requirePool;
    final start = view.chain.pendingRecoveryStart;
    final pending = view.chain.pendingRecovery;
    if (start == null || pending == null || !view.chain.isActive(_dev.id)) {
      return;
    }
    final key = b64u(start);
    await _keepRecoverStart(p.keys.poolId, start);
    final seen = await _readRecoverSeen();
    final firstSeen = seen[key] ?? _nowMs;
    // Only the pending start is kept: one recovery is open at a time, so the
    // map does not grow with every recovery the pool sees. A start that comes
    // back after another starts its wait again, which only makes it longer.
    if (!seen.containsKey(key) || seen.length > 1) {
      await _secrets.write(_recoverSeenKey, _json({key: firstSeen}));
    }
    final sig = await countersignRecovery(
      key: _dev.sign,
      app: config.appId,
      poolId: p.keys.poolId,
      // The countersign names the device being recovered, as the chain checks.
      deviceId: pending.id,
      startHash: start,
      firstSeenMs: firstSeen,
      nowMs: _nowMs,
      random: _random,
    );
    if (sig == null) return;
    // A signature is hedged, so each call differs: an own countersign that
    // already verifies stands, and a sync does not write another.
    final store = _requireFolder.store;
    final attested = await chainRecoverAttestMessage(
      app: config.appId,
      poolId: p.keys.poolId,
      deviceId: pending.id,
      startHash: start,
    );
    final own = 'recover/$key.attest.${_dev.id}.';
    for (final name in await store.list('recover')) {
      final path = 'recover/$name';
      if (!path.startsWith(own)) continue;
      final held = await store.read(path);
      if (held != null &&
          await wireVerifies(_dev.sign.publicKey, attested, held)) {
        return;
      }
    }
    // The signature hash is in the name, so a planted file under this device's
    // name cannot make the write fail.
    await store.writeOnce(
      'recover/$key.attest.${_dev.id}.${b64u(await sha512(sig))}',
      sig,
    );
  }

  Future<Map<String, int>> _readRecoverSeen() async {
    final raw = await _secrets.read(_recoverSeenKey);
    if (raw == null) return {};
    final j = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
    return {for (final e in j.entries) e.key: e.value! as int};
  }

  /// The first countersign the folder holds for the recovery starting at
  /// [start], from a member the chain admits now and that verifies over this
  /// recovery. Files that do not verify are skipped, so a planted file cannot
  /// stand in for a member's signature.
  Future<({String id, Uint8List sig})?> _countersignFor(
    FolderMode folder,
    String poolId,
    Uint8List start,
    ChainView chain,
  ) async {
    final pending = chain.pendingRecovery;
    if (pending == null) return null;
    final store = folder.store;
    final names = await store.list('recover');
    // Over the sync's file budget, no countersign is read: the recovery waits
    // for a read it can make, which is safe.
    if (names.length > folder.limits.filesPerSync) return null;
    final prefix = 'recover/${b64u(start)}.attest.';
    var bytes = 0;
    for (final name in names) {
      final path = 'recover/$name';
      if (!path.startsWith(prefix)) continue;
      final rest = path.substring(prefix.length);
      // The device id has no dot, so the hash suffix starts at the first one.
      final dot = rest.indexOf('.');
      final id = dot < 0 ? rest : rest.substring(0, dot);
      final member = chain.members[id];
      if (member == null || !member.active) continue;
      final sig = await store.read(path);
      if (sig == null) continue;
      bytes += sig.length;
      if (bytes > folder.limits.bytesPerSync) return null;
      final message = await chainRecoverAttestMessage(
        app: config.appId,
        poolId: poolId,
        deviceId: pending.id,
        startHash: start,
      );
      if (await wireVerifies(member.signPub, message, sig)) {
        return (id: id, sig: sig);
      }
    }
    return null;
  }

  /// The kit's recover-start entry, after the view's head. Its file time is
  /// the recovery clock's anchor, so the wait starts no earlier than the
  /// provider saw it. A spent kit starts nothing: members would refuse the
  /// entry, so the device is told here.
  Future<Uint8List> _recoverStartFor(
    FeedView view,
    String poolId,
    _KitKeyRecord kit,
  ) async {
    final head = view.chain.head;
    if (head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    if (view.chain.kitSpent) {
      throw const KodsyncException(
        'the kit was vetoed or has recovered once: a member must replace it',
        code: 'kit_spent',
      );
    }
    return buildChainEntry(
      app: config.appId,
      poolId: poolId,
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
  }

  Future<RecoveryAttempt> _startFolderRecovery(
    FolderMode folder,
    String poolId,
    _KitKeyRecord kit,
  ) async {
    final view = await _readFolderView(folder, poolId);
    final entry = await _recoverStartFor(view, poolId, kit);
    await publishRecoverStart(folder.store, entry);
    final started = DateTime.fromMillisecondsSinceEpoch(_nowMs);
    return RecoveryAttempt(
      deviceId: _dev.id,
      client: config.client,
      platform: config.platform,
      startedAt: started,
      completesAt: started.add(kRecoveryMinWait),
    );
  }

  /// Member: vetoes the open recovery of [deviceId] with a cancel in its feed.
  Future<void> _vetoFolderRecovery(String deviceId) async {
    final p = _requirePool;
    final folder = _requireFolder;
    final view = await _readFolderView(folder, p.keys.poolId);
    if (view.chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    if (view.chain.pendingRecovery?.id != deviceId) {
      throw KodsyncException(
        'no recovery of $deviceId is open',
        code: 'no_recovery',
      );
    }
    // The read back shows the spent kit, so this device refuses it from now on.
    await _landChainEntry(
      folder,
      p.keys.poolId,
      view: view,
      build: (v) async => [
        FeedEntry(
          FeedKind.chain,
          await _entryAfter(
            v.chain.head!,
            p.keys.poolId,
            ChainKind.recoverCancel,
            ChainPayload.recoverCancel(deviceId: deviceId),
          ),
        ),
      ],
      landed: (c) => c.pendingRecovery?.id != deviceId,
    );
  }

  /// The folder as read now, once it is known that this device is an active
  /// member, which may make a kit.
  Future<FeedView> _folderKitView(_Pool p) async {
    // A segment a crash left in the archive alone is written first, so the
    // read does not take this device's own feed for a rollback.
    await _folderWriter(p.keys.poolId).repair();
    final view = await _readFolderView(_requireFolder, p.keys.poolId);
    if (view.chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    _requireMember(view.chain);
    return view;
  }

  /// Throws unless this device is an active member. Only members write chain
  /// entries, and a removed device's entry would be refused after this device
  /// had already acted on it.
  void _requireMember(ChainView chain) {
    if (!chain.isActive(_dev.id)) {
      throw const KodsyncException(
        'only an active member of the pool may do this',
        code: 'not_permitted',
      );
    }
  }

  /// Whether the wrap at [path] is one this device wrote for [kit] before a
  /// crash: it opens under the kit to this pool's key of [epoch]. A wrap
  /// that does not was planted by another, and the kit is refused.
  Future<bool> _ownKitWrap(
    FolderStore store,
    String path,
    String recipient,
    _Kit kit,
    KemKey box,
    int epoch,
    _Pool p,
  ) async {
    final blob = await store.read(path);
    final key = p.keys.epochs[epoch];
    if (blob == null || key == null) return false;
    try {
      final opened = await unwrapEpochKey(
        app: config.appId,
        poolId: p.keys.poolId,
        recipient: recipient,
        box: box,
        chain: kit.wrapKey,
        epoch: epoch,
        blob: blob,
      );
      return constantTimeEquals(opened.key, key);
    } on IntegrityException {
      return false;
    }
  }

  /// Makes the pending kit live. Its wraps for every epoch the pool
  /// still holds sit under the kit's own tagged name, the kit entry follows in
  /// the feed, and the kit record replaces the old one.
  Future<void> _confirmFolderRecoveryKit(_PendingKit pending) async {
    final p = _requirePool;
    final folder = _requireFolder;
    final poolId = p.keys.poolId;
    final view = await _folderKitView(p);
    // The kit is the same at every write; the wraps follow the epochs the head
    // being written shows, so each write makes them again.
    _Kit? made;
    await _landChainEntry(
      folder,
      poolId,
      view: view,
      build: (v) async {
        // A kit made behind the chain would lack the rotation's wrap, and the
        // old kit is refused once the chain moves on, so the pool could not
        // be recovered.
        if (p.keys.currentEpoch < v.chain.epoch) {
          throw const KodsyncException(
            'this device is behind the pool\'s epoch; sync, then make the kit',
          );
        }
        final recovery = await _makeRecovery(
          p.keys,
          _folderChain(v.chain, poolId),
          floor: p.keys.lowestEpoch,
          pending: pending,
          recipientOf: kitRecipientFor,
        );
        final kit = recovery.kit;
        made = kit;
        final wrapCommit = await kitWrapCommitment(kit.wrapKey);
        final name = await kitRecipientFor(kit.signPub);
        // The floor goes first: a reader that finds any of the kit's wraps then
        // finds the epoch they start at.
        final floorPath = await kitFloorPath(kit.signPub);
        final floorFile = await signKitFloor(
          app: config.appId,
          poolId: poolId,
          floor: p.keys.lowestEpoch,
          sign: SignKey.fromSeed(pending.signSeed),
          random: _random,
        );
        await _writeKitFile(
          folder.store,
          floorPath,
          floorFile,
          () async =>
              await readKitFloor(
                folder.store,
                app: config.appId,
                poolId: poolId,
                kitSignPub: kit.signPub,
              ) ==
              p.keys.lowestEpoch,
        );
        for (final w in recovery.wraps) {
          final authHash = w.epoch == 1
              ? null
              : v.chain.rotations[w.epoch]!.authHash;
          final path = wrapPath(w.epoch, authHash, name);
          await _writeKitFile(
            folder.store,
            path,
            w.blob,
            () => _ownKitWrap(
              folder.store,
              path,
              name,
              kit,
              KemKey.fromSeed(pending.kemSeed),
              w.epoch,
              p,
            ),
          );
        }
        // The package goes up before the chain names its kit, so the chain
        // never points at a kit the folder cannot open.
        final recordId = await p.keys.recordId(
          kRecoveryCollection,
          kRecoveryId,
        );
        final record = await _folderVersion(
          p.keys,
          kRecoveryCollection,
          kRecoveryId,
          _json({
            'kitId': b64u(kit.kitId),
            'signPub': b64u(kit.signPub),
            'boxPub': b64u(kit.boxPub),
            'wrapKey': b64u(kit.wrapKey),
            'madeBy': _dev.id,
            'madeAtMs': _nowMs,
          }),
          modifiedMs: _nowMs,
          parents: [
            for (final n in v.heads[recordId] ?? const <VersionNode>[]) n.id,
          ],
        );
        final kitEntry = await _entryAfter(
          v.chain.head!,
          poolId,
          ChainKind.kit,
          ChainPayload.kit(
            signPub: kit.signPub,
            kitId: kit.kitId,
            kitPackage: recovery.package,
            boxPub: kit.boxPub,
            wrapCommit: wrapCommit,
          ),
        );
        return [
          FeedEntry(FeedKind.chain, kitEntry),
          FeedEntry(FeedKind.record, record.encode()),
        ];
      },
      // A concurrent kit entry at the same seq can win the fork. The kit is
      // written again until the chain names it, and the pending words stay
      // until then.
      landed: (c) {
        final kit = made;
        final sign = c.kitSignPub;
        return kit != null &&
            sign != null &&
            constantTimeEquals(sign, kit.signPub);
      },
    );
    final kit = made!;
    _recoveryKit = kit;
    _recoveryUnsent = false;
    _dropPendingEntropy();
    await _persistPool();
  }

  /// Completes a recovery of this device. A pool with a store route completes once the
  /// recovery wait has passed on the route's clock, with a member countersign
  /// when the folder holds one. Peers alone complete only with a member's
  /// countersign, which a member gives after its own wait. The device then opens
  /// the kit's wraps from the first epoch the folder still holds.
  Future<PoolMembership> _completeFolderRecovery(
    String poolId,
    _KitKeyRecord kit,
    SyncAdapter adapter,
    FolderMode folder, {
    Uri? server,
    bool peer = false,
    required List<PoolRoute> routes,
  }) async {
    // The kit must open before the chain admits this device: a device admitted
    // with no keys has no way back in. A retry after an admission that did not
    // reach the stored pool skips the complete, which the chain already holds.
    final before = await _readFolderView(folder, poolId, peer: peer);
    if (!before.chain.isActive(_dev.id) || !before.chain.kitSpent) {
      await _openKitEpochs(poolId, kit, before.chain, folder);
      await _writeRecoveryComplete(poolId, kit, folder, peer: peer);
    }
    return _openRecoveredFolder(
      poolId,
      kit,
      adapter,
      folder,
      server: server,
      peer: peer,
      routes: routes,
    );
  }

  /// Writes this device's recover-complete into [folder] once the wait and, for
  /// peers alone, a member's countersign allow it. The entry is the kit's, and
  /// the chain decides whether it admits the device.
  Future<void> _writeRecoveryComplete(
    String poolId,
    _KitKeyRecord kit,
    FolderMode folder, {
    required bool peer,
  }) async {
    final view = await _readFolderView(folder, poolId, peer: peer);
    final pending = view.chain.pendingRecovery;
    final start = view.chain.pendingRecoveryStart;
    final head = view.chain.head;
    if (pending == null || start == null || head == null) {
      throw const KodsyncException(
        'no recovery of this device is open',
        code: 'no_recovery',
      );
    }
    if (pending.id != _dev.id) {
      throw const KodsyncException(
        'no recovery of this device is open',
        code: 'no_recovery',
      );
    }
    final chainPackage = view.chain.kitPackage;
    if (chainPackage == null ||
        !constantTimeEquals(kit.package, chainPackage)) {
      throw const IntegrityException(
        'the kit package is not the one the chain names',
      );
    }
    if (!peer) {
      final elapsed = await folderRecoveryClock(
        store: folder.store,
        random: _random,
        wait: kRecoveryMinWait,
      )(start);
      if (!elapsed) {
        throw const KodsyncException(
          'the recovery wait has not passed',
          code: 'recovery_waiting',
        );
      }
    }
    final countersign = await _countersignFor(
      folder,
      poolId,
      start,
      view.chain,
    );
    if (peer && countersign == null) {
      throw const KodsyncException(
        'no member has countersigned this recovery yet',
        code: 'recovery_waiting',
      );
    }
    final entry = await buildChainEntry(
      app: config.appId,
      poolId: poolId,
      seq: head.nextSeq,
      prev: head.nextPrev,
      kind: ChainKind.recoverComplete,
      actor: kKitActor,
      payload: ChainPayload.recoverComplete(
        deviceId: _dev.id,
        attester: countersign?.id ?? '',
        attestSig: countersign?.sig,
      ),
      signer: kit.sign,
      random: _random,
    );
    await folder.store.writeOnce(
      'recover/${b64u(await sha512(entry))}.complete',
      entry,
    );
  }

  /// The epochs the kit's wraps open to under [chain], up to its epoch. A wrap
  /// that is missing, does not open or names another pool key throws, so the
  /// caller can refuse the recovery before the chain admits this device.
  Future<
    ({Map<int, Uint8List> auths, Uint8List naming, Map<int, Uint8List> held})
  >
  _openKitEpochs(
    String poolId,
    _KitKeyRecord kit,
    ChainView chain,
    FolderMode folder,
  ) async {
    final name = await currentKitRecipient(
      folder.store,
      kit.sign.publicKey,
      app: config.appId,
      poolId: poolId,
    );
    // A kit made after pool creation starts at the epoch its maker held lowest,
    // and its signed floor file names that epoch. A kit without one, made
    // before floor files, starts at epoch 1, the only epoch it proves on its
    // own. Starting at the first wrap found would let a route that withholds
    // the early wraps move the recovery past the gap with no error.
    final floor =
        await readKitFloor(
          folder.store,
          app: config.appId,
          poolId: poolId,
          kitSignPub: kit.sign.publicKey,
        ) ??
        1;
    final held = <int, Uint8List>{};
    final auths = <int, Uint8List>{};
    final naming = await openEpochs(
      app: config.appId,
      poolId: poolId,
      chain: chain,
      store: folder.store,
      recipient: name,
      box: kit.box,
      held: held,
      auths: auths,
      kitWrapKey: kit.wrapKey,
      kitRoot: kit.sign.seed,
      from: floor,
    );
    // The app may retry this: a wrap that is not written yet lands later.
    if (naming == null || !held.containsKey(chain.epoch)) {
      throw const IntegrityException(
        'recovery wraps are incomplete',
        code: 'recovery_wraps_incomplete',
      );
    }
    return (held: held, auths: auths, naming: naming);
  }

  /// Opens the kit's wraps from the folder once the chain admits this device,
  /// and makes the pool this device's.
  Future<PoolMembership> _openRecoveredFolder(
    String poolId,
    _KitKeyRecord kit,
    SyncAdapter adapter,
    FolderMode folder, {
    Uri? server,
    bool peer = false,
    required List<PoolRoute> routes,
  }) async {
    final after = await _readFolderView(folder, poolId, peer: peer);
    if (!after.chain.isActive(_dev.id)) {
      // A completion a member still contests leaves the recovery open: the
      // member countersigns once its own wait has run, and a retry completes.
      if (after.chain.pendingRecovery?.id == _dev.id) {
        throw const KodsyncException(
          'a member has not countersigned this recovery yet',
          code: 'recovery_waiting',
        );
      }
      throw const IntegrityException(
        'the folder chain does not admit this device',
        code: 'recovery_not_admitted',
      );
    }
    final opened = await _openKitEpochs(poolId, kit, after.chain, folder);
    final keys = PoolKeys(
      app: config.appId,
      poolId: poolId,
      naming: opened.naming,
      epochs: opened.held,
      auths: opened.auths,
    );
    // Admitted: from here this device writes as itself, not as the kit.
    final store = folder.store;
    if (store is PoolStore) store.renewSessions();
    _folder = folder;
    _members = {};
    _recoveryKit = null;
    _recoveryUnsent = false;
    // The words just used are spent. A replacement is drawn now.
    _dropPendingEntropy();
    _pendingKit = _drawKit();
    _pool =
        _Pool(
            keys,
            server ?? config.server,
            kProtocolVersion,
            await keys.keyword(),
            ChainState.fromVerifiedView(
              after.chain,
              app: config.appId,
              poolId: poolId,
              acks: after.acks,
              confirmed: ChainState.confirmedAfter(
                held: null,
                view: after.chain,
                acks: after.acks,
              ),
            ),
          )
          ..routes = routes
          ..wipePending = true;
    try {
      await _persistPool();
    } on Object {
      // Not kept here, so a retry can admit it again from the chain.
      _pool?.keys.dispose();
      _pool = null;
      _folder = null;
      rethrow;
    }
    await _finishWipe(adapter);
    await _writeOwnFolderMember();
    return _requirePool.membershipOf();
  }

  /// Removes this device from the pool. While other devices are active, the
  /// removal goes in and the pool goes on without it. The last active device
  /// deletes the pool instead when [deleteIfLast] is set. A server refuses a
  /// device once its removal is stored there, which means the leave is done.
  Future<void> _leaveFolderPool({bool deleteIfLast = false}) async {
    try {
      await _leaveFolderPoolNow(deleteIfLast);
    } on RemovalClaim {
      // The removal is stored.
    }
  }

  Future<void> _leaveFolderPoolNow(bool deleteIfLast) async {
    final p = _requirePool;
    final folder = _requireFolder;
    final view = await _readFolderView(folder, p.keys.poolId);
    if (view.chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    // A leave tried again after its removal was written only pushes it on.
    if (view.chain.isActive(_dev.id)) {
      final others = view.chain.members.entries.any(
        (e) => e.key != _dev.id && e.value.active,
      );
      if (deleteIfLast && !others) return _deleteFolderPool();
      await _landChainEntry(
        folder,
        p.keys.poolId,
        view: view,
        build: (v) => _removalEntries(p, v, _dev.id),
        landed: (c) => !c.isActive(_dev.id),
      );
    }
    // The removal must reach a route before this device forgets the pool, or
    // the members would never see it leave. A route that is down is left to
    // any member that reaches it and another route: catch-up carries every
    // feed it holds. With peers alone, a member is the route.
    final store = _requireFolder.store as PoolStore;
    if (store.routes.isNotEmpty) {
      store.reset();
      await store.catchUp(_requireFolder.archive, self: _dev.id);
      store.requireOneRoute();
    } else {
      await _departToPeers(await _ownHighestSeq(), everyMember: false);
    }
    _members.remove(_dev.id);
    await _persistPool();
  }

  /// The seq of this device's newest segment in the archive.
  Future<int> _ownHighestSeq() async =>
      await _requireFolder.archive.highestSeq(_dev.id) ?? -1;

  /// Hands this device's feed, through seq [through], to the members of a
  /// peers-only pool. A leave needs one member to take it; a delete needs every
  /// active member other than this device, since a member that takes the
  /// tombstone forgets the pool and cannot pass it on. A member that holds the
  /// feed through [through] is recorded in [_Pool.departed] at once, so a retry
  /// does not reach it again. Throws when the departure is not complete.
  Future<void> _departToPeers(int through, {required bool everyMember}) async {
    final p = _requirePool;
    if (!everyMember && p.departed.isNotEmpty) return;
    final required = [
      for (final e in p.chain.devices.entries)
        if (e.value.active && e.key != _dev.id) e.key,
    ];
    final server = _peerServer;
    final round = await exchangePresences([
      ...?server?.endpoints,
    ], relay: server?.relayToken);
    final local = await _localEndpoints();
    // Every member the round or the local network names may be dialed, so the
    // cap never cuts a required member short for a device that is no member.
    final targets = _peerTargets(
      round,
      p.peerEndpoints,
      local: local,
      cap: round.peers.length + local.length + p.chain.devices.length,
    );
    for (final t in targets) {
      if (!required.contains(t.id) || p.departed.contains(t.id)) continue;
      try {
        final sent = await _withPeer(
          t.id,
          t.endpoints,
          t.relay,
          (session, {relayed = false, dialed}) => _departOn(
            session,
            endpoint: server?.endpoint ?? '',
            relayed: relayed,
          ),
        );
        if ((sent[_dev.id] ?? -1) >= through) {
          p.departed.add(t.id);
          await _persistPool();
        }
      } on Object {
        // This member is out of reach or refused; the next may take the feed.
      }
    }
    final done = everyMember
        ? required.every(p.departed.contains)
        : required.isEmpty || required.any(p.departed.contains);
    if (done) return;
    throw const PeerUnreachableException(
      'no member took the departure feed of this device',
    );
  }

  /// One departure exchange: both endpoint frames, as a sync sends them, then
  /// this device's feed. The peer's feed is read and dropped, since a device
  /// that leaves keeps nothing of the pool. Returns the highest seq sent of each
  /// device's feed, see [PeerSyncReport.sent].
  Future<Map<String, int>> _departOn(
    PeerSession session, {
    required String endpoint,
    bool relayed = false,
  }) async {
    var active = session;
    try {
      await session.send(Uint8List.fromList(utf8.encode(endpoint)));
      await session.receive();
      if (relayed) active = await _upgradeSession(session);
      final t = await _transferFeeds(active, _requirePool, _requireFolder);
      return t.sent;
    } finally {
      await active.close();
    }
  }

  /// Deletes the pool. The delete goes in as the segments of [_deleteEntries],
  /// which stay as the tombstone: a device that reads them wipes. Every other
  /// file of the folder is removed, so a folder with the tombstone alone still
  /// reads as deleted, and a fully emptied folder is refused as such. A delete
  /// that a concurrent entry beat is written again before any file goes.
  Future<void> _deleteFolderPool() async {
    final p = _requirePool;
    final folder = _requireFolder;
    final poolId = p.keys.poolId;
    final view = await _readFolderView(folder, poolId);
    if (view.chain.head == null) {
      throw const IntegrityException('the pool has no genesis entry');
    }
    _requireMember(view.chain);
    final store = folder.store as PoolStore;
    final before = await _ownHighestSeq();
    // A delete tried again after a member was missed already wrote its
    // tombstone, so it only delivers it on.
    final wrote = !view.chain.deleted;
    if (wrote) {
      // Every route must be reachable before the tombstone is written: a route
      // that misses it keeps the pool for the members that read it alone, and
      // this device forgets the pool right after.
      if (store.routes.isNotEmpty) {
        await store.catchUp(
          _requireFolder.archive,
          strict: true,
          self: _dev.id,
        );
      }
      await _landChainEntry(
        folder,
        poolId,
        view: view,
        build: (v) => _deleteEntries(p, v),
        landed: (c) => c.deleted,
      );
    }
    final tombstone = await _ownHighestSeq();
    // With peers alone, every member must take the tombstone before the files
    // go: a member that is missed keeps the pool until a retry reaches it.
    if (store.routes.isEmpty) {
      await _departToPeers(tombstone, everyMember: true);
    }
    for (final device in await store.list('feeds')) {
      // A tombstone another member wrote stays whole, with the feed that holds it.
      var holdsTombstone = false;
      if (!wrote) {
        for (final name in await store.list('feeds/$device')) {
          final raw = await store.read('feeds/$device/$name');
          if (raw != null && _holdsDelete(raw)) holdsTombstone = true;
        }
      }
      for (final name in await store.list('feeds/$device')) {
        final seq = segmentSeqOf(name);
        final ownTombstone =
            wrote &&
            device == _dev.id &&
            seq != null &&
            seq > before &&
            seq <= tombstone;
        if (ownTombstone || holdsTombstone) continue;
        await store.delete('feeds/$device/$name');
      }
    }
    for (final dir in const ['wraps', 'recover', 'blobs', 'offers', 'clock']) {
      await store.delete(dir);
    }
  }

  /// The entries of a delete at the head [v] reads: a copy of every chain entry
  /// it holds, genesis first, then this device's delete entry. A device applies
  /// the delete on the chain those copies carry, so it needs no entry it never
  /// read.
  Future<List<FeedEntry>> _deleteEntries(_Pool p, FeedView v) async {
    final head = v.chain.head!;
    final raws = await _chainRawByHash(v);
    final entries = <FeedEntry>[];
    for (var seq = 0; seq <= head.seq; seq++) {
      final raw =
          raws[b64u(v.chain.entryHashes[seq]!)] ??
          (throw IntegrityException('the chain entry at seq $seq is not held'));
      entries.add(FeedEntry(FeedKind.chain, raw));
    }
    entries.add(
      FeedEntry(
        FeedKind.chain,
        await _entryAfter(
          head,
          p.keys.poolId,
          ChainKind.delete,
          ChainPayload.delete(),
        ),
      ),
    );
    return entries;
  }

  /// The raw bytes of the chain entries [v] names, by the base64url of their
  /// SHA-512. They come from the forks, the loose recovery files, and the
  /// verified segments of every member's feed.
  Future<Map<String, Uint8List>> _chainRawByHash(FeedView v) async {
    final folder = _requireFolder;
    final raws = <String, Uint8List>{};
    Future<void> add(Uint8List raw) async {
      raws[b64u(await sha512(raw))] = raw;
    }

    for (final fork in v.chain.forks) {
      for (final raw in fork.entries) {
        await add(raw);
      }
    }
    for (final raw in (await _looseChain(
      folder,
      poolId: _requirePool.keys.poolId,
    )).entries) {
      await add(raw);
    }
    for (final device in {...v.chain.members.keys, ...v.seen.keys}) {
      final high = await folder.archive.highestSeq(device);
      if (high == null) continue;
      for (var seq = 0; seq <= high; seq++) {
        final raw = await folder.archive.segment(device, seq);
        if (raw == null) continue;
        for (final e in Segment.parse(raw).entries) {
          if (e.kind == FeedKind.chain) await add(e.bytes);
        }
      }
    }
    return raws;
  }

  // ---- blobs -------------------------------------------------------------

  /// Chunks live at `blobs/<blobId>/<index>.chunk` (`docs/modes.md`). The id
  /// comes from a record, so it must be one folder entry before it names a path.
  String _folderBlobDir(String blobId) {
    if (!isSafeEntryName(blobId)) {
      throw IntegrityException('not a blob id: $blobId');
    }
    return 'blobs/$blobId';
  }

  Future<void> _putFolderBlobChunk(
    String blobId,
    int index,
    Uint8List sealed,
  ) async {
    final store = _requireFolder.store;
    final path = '${_folderBlobDir(blobId)}/$index.chunk';
    if (await store.writeOnce(path, sealed)) return;
    // Write once: a chunk already in place must hold these bytes, or the folder
    // holds another writer's chunk under this name.
    final held = await store.read(path);
    if (held == null || !constantTimeEquals(held, sealed)) {
      throw IntegrityException('blob chunk $index is held with other bytes');
    }
  }

  /// The device's replica. A chunk fetched from a member is kept here: it
  /// came from no route, and a pool with peers alone keeps its blobs here.
  FolderStore get _replica => (_requireFolder.store as PoolStore).replica;

  /// Chunk [index] of the blob as this device holds it: on a route, or
  /// in its replica.
  Future<Uint8List?> _heldBlobChunk(String blobId, int index) async {
    final path = '${_folderBlobDir(blobId)}/$index.chunk';
    return await _requireFolder.store.read(path) ?? await _replica.read(path);
  }

  /// Chunk [index] of [ref]. A pool with peers first fetches the chunks it
  /// lacks from its members.
  Future<Uint8List> _folderBlobChunk(_Pool p, BlobRef ref, int index) async {
    final held = await _heldBlobChunk(ref.id, index);
    if (held != null) return held;
    if (!p.peer) {
      throw IntegrityException(
        'blob chunk $index is missing',
        code: 'blob_missing',
      );
    }
    await _fetchPeerBlob(ref, index, dataChunks(ref.length));
    return await _heldBlobChunk(ref.id, index) ??
        (throw const BlobUnavailableException());
  }

  /// Deletes the chunks on every route and the copies in the replica.
  Future<void> _deleteFolderBlob(String blobId) async {
    final dir = _folderBlobDir(blobId);
    await _requireFolder.store.delete(dir);
    await _replica.delete(dir);
  }
}

final RegExp _chunkName = RegExp(r'^(0|[1-9]\d*)\.chunk$');

/// The chunk indices among the names of a blob's directory. Any member may
/// write under blobs/, so a name too long for an int is skipped, not thrown on.
Set<int> _chunkIndices(List<String> names) => {
  for (final n in names)
    if (_chunkName.firstMatch(n) case final m?) ?int.tryParse(m.group(1)!),
};

/// A feed archive that answers reads from [_inner] and keeps nothing. A welcome
/// is read through it before its inviter key is checked, so a refused welcome
/// leaves the device's archive as it was.
class _ProbeArchive implements FeedArchive {
  _ProbeArchive(this._inner);

  final FeedArchive _inner;

  @override
  Future<int?> highestSeq(String deviceId) => _inner.highestSeq(deviceId);

  @override
  Future<Uint8List?> segment(String deviceId, int seq) =>
      _inner.segment(deviceId, seq);

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) async {}
}
