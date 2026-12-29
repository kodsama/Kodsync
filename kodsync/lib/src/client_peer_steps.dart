part of 'client.dart';

/// Peer and recovery steps the library runs inside its public calls, kept
/// apart so tests can drive them one at a time. They are not part of the app
/// contract: tests reach them through `src/client.dart`, and no export of
/// `package:kodsync/kodsync.dart` shows them.
extension KodsyncPeerSteps on Kodsync {
  /// A peer session on [channel]. A dialer pins [expectPeer]'s device key from
  /// the chain and gives the handshake [timeout]. A listener accepts only an
  /// active member, which it names by its key. Throws [PeerException] for any
  /// refusal.
  Future<PeerSession> openPeerSession(
    PeerChannel channel, {
    required bool initiator,
    String? expectPeer,
    Duration timeout = kPeerTimeout,
  }) async {
    final p = _requirePool;
    if (initiator) {
      final id = expectPeer;
      final member = id == null ? null : p.chain.devices[id];
      if (id == null || id == _dev.id || member == null || !member.active) {
        await channel.close();
        throw const PeerException('peer is not an active member');
      }
      final tls = await dialMemberTls(
        channel,
        memberKey: member.signPub,
        identity: _deviceTls,
        timeout: timeout,
      );
      return PeerSession(tls, peerKey: tls.peerPublicKey, peerDeviceId: id);
    }
    final tls = await _acceptTls(channel);
    final id = _memberIdOf(p, tls.peerPublicKey);
    if (id == null || id == _dev.id) {
      await tls.close();
      throw const PeerException('peer is not an active member');
    }
    return PeerSession(tls, peerKey: tls.peerPublicKey, peerDeviceId: id);
  }

  /// Sends the segments the peer lacks, feed by feed, up to the folder's caps,
  /// then their count. Returns the highest seq sent of each device.
  Future<Map<String, int>> _sendSegments(
    PeerSession session,
    FolderMode folder,
    Map<String, int> local,
    Map<String, int> remote,
  ) async {
    final limits = folder.limits;
    var sentFiles = 0;
    var sentBytes = 0;
    var stopped = false;
    final sentHigh = <String, int>{};
    for (final device in local.keys) {
      final high = local[device]!;
      for (
        var seq = (remote[device] ?? -1) + 1;
        seq <= high && !stopped;
        seq++
      ) {
        final raw = await folder.archive.segment(device, seq);
        if (raw == null) break;
        if (raw.length > kMaxFileBytes ||
            sentFiles >= limits.filesPerSync ||
            sentBytes + raw.length > limits.bytesPerSync) {
          // A feed stops at the first segment it cannot send, so the peer
          // never reads a gap it did not see.
          stopped = true;
          break;
        }
        await session.send(
          cat([
            [_tagSegment],
            raw,
          ]),
        );
        sentFiles++;
        sentBytes += raw.length;
        sentHigh[device] = seq;
      }
      if (stopped) break;
    }
    await session.send(
      cat([
        [_tagEnd],
        u32(sentFiles),
      ]),
    );
    return sentHigh;
  }

  /// Sends the epoch wraps the peer lacks, from this folder's copy under the
  /// paths the epoch chain reads, then their count. The peer opens them against
  /// its verified chain.
  Future<void> _sendWraps(PeerSession session, _Pool p, int peerEpoch) async {
    var sentWraps = 0;
    // The receiver takes at most kPeerWrapsMax, so the next epochs go out in
    // that many; a peer further behind catches up over the following syncs.
    final last = min(p.chain.currentEpoch, peerEpoch + kPeerWrapsMax);
    for (var e = peerEpoch + 1; e <= last; e++) {
      final binding = p.chain.epochs[e];
      if (e > 1 && binding == null) continue;
      final blob = await _requireFolder.store.read(
        wrapPath(e, binding?.authHash, session.peerDeviceId),
      );
      if (blob == null) continue;
      await session.send(
        cat([
          [_tagWrap],
          u32(e),
          blob,
        ]),
      );
      sentWraps++;
    }
    await session.send(
      cat([
        [_tagWrapEnd],
        u32(sentWraps),
      ]),
    );
  }

  /// Receives the peer's segments up to its count, within the folder's caps.
  /// Returns the ones this device's chain signs, with their total bytes and the
  /// refusals of the rest. Each segment is checked as it arrives, so a peer
  /// cannot make this device hold bytes no member signed. Bytes it drops still
  /// count against the byte cap, so a peer that sends them uses its budget.
  Future<(List<Uint8List>, int, List<FolderRefusal>)> _receiveSegments(
    _Pool p,
    PeerSession session,
    FolderLimits limits,
  ) async {
    final received = <Uint8List>[];
    final refusals = <FolderRefusal>[];
    var count = 0;
    var inBytes = 0;
    while (true) {
      final frame = await session.receive();
      if (frame.isEmpty) throw const PeerException('empty answer frame');
      if (frame[0] == _tagEnd) {
        if (frame.length != 5 ||
            ByteData.sublistView(frame, 1).getUint32(0) != count) {
          throw const PeerException('answer count does not match');
        }
        return (received, inBytes, refusals);
      }
      if (frame[0] != _tagSegment) {
        throw const PeerException('unknown answer frame');
      }
      if (count >= limits.filesPerSync) {
        throw const PeerException('answer over the file cap');
      }
      count++;
      inBytes += frame.length - 1;
      if (inBytes > limits.bytesPerSync) {
        throw const PeerException('answer over the byte cap');
      }
      final raw = Uint8List.sublistView(frame, 1);
      final Segment seg;
      try {
        seg = Segment.parse(raw);
      } on FormatException {
        refusals.add(const FolderRefusal(kind: FolderRefusalKind.malformed));
        continue;
      }
      // A device this chain does not admit yet may be admitted by a segment of
      // this same answer. Its segments are dropped now and asked for again by
      // the next sync, which reads them under the chain that admits it.
      final device = p.chain.devices[seg.deviceId];
      if (device == null) continue;
      if (!await segmentSignedByAnyKey(seg, device, _signatures)) {
        refusals.add(
          FolderRefusal(
            kind: FolderRefusalKind.badSignature,
            deviceId: seg.deviceId,
            seq: seg.seq,
          ),
        );
        continue;
      }
      received.add(raw);
    }
  }

  /// Receives the peer's epoch wraps up to its count. Their bytes count against
  /// the sync budget after [segmentBytes], so a peer cannot buffer wraps outside
  /// it.
  Future<List<({int epoch, Uint8List blob})>> _receiveWraps(
    PeerSession session,
    FolderLimits limits,
    int segmentBytes,
  ) async {
    final wraps = <({int epoch, Uint8List blob})>[];
    var wrapBytesIn = 0;
    while (true) {
      final frame = await session.receive();
      if (frame.isEmpty) throw const PeerException('empty answer frame');
      if (frame[0] == _tagWrapEnd) {
        if (frame.length != 5 ||
            ByteData.sublistView(frame, 1).getUint32(0) != wraps.length) {
          throw const PeerException('wrap count does not match');
        }
        return wraps;
      }
      if (frame[0] != _tagWrap || frame.length < 5) {
        throw const PeerException('unknown wrap frame');
      }
      if (wraps.length >= kPeerWrapsMax) {
        throw const PeerException('answer over the wrap cap');
      }
      final epoch = ByteData.sublistView(frame, 1, 5).getUint32(0);
      if (wraps.any((w) => w.epoch == epoch)) {
        throw const PeerException('answer repeats an epoch wrap');
      }
      // A wrap is a few kilobytes. Its bytes count against the sync budget, so
      // a peer cannot buffer wraps outside it.
      final wrapBytes = frame.length - 5;
      if (wrapBytes > kPeerWrapBytesMax) {
        throw const PeerException('wrap over its cap');
      }
      wrapBytesIn += wrapBytes;
      if (segmentBytes + wrapBytesIn > limits.bytesPerSync) {
        throw const PeerException('answer over the byte cap');
      }
      wraps.add((epoch: epoch, blob: Uint8List.sublistView(frame, 5)));
    }
  }

  /// Exchanges feed segments with a peer over [session]. Each side sends the
  /// highest seq it holds per device, then the segments the other lacks, and
  /// the answer is capped by this folder's limits. What arrives goes through
  /// the same read as a folder's: verified, refused where it fails, and
  /// archived. Only then are the records it changes applied. Needs a folder
  /// pool, since the feeds live in its archive.
  Future<PeerSyncReport> syncWithPeer(
    PeerSession session,
    SyncAdapter adapter,
  ) async => _exclusive(() async {
    final p = _requirePool;
    final folder = _requireFolder;
    final before = p.chain;
    final t = await _transferFeeds(session, p, folder);

    final view = await _peerFeedView(
      p,
      folder,
      t.local,
      t.received,
      t.refusals,
    );
    final settled = await _settleFolderView(
      view,
      p.keys.poolId,
      t.inBytes,
      folderRead: false,
    );
    // An exchange that brings this device's removal, or a delete by any member,
    // ends the pool here, as a folder read does.
    if ((before.isActive(_dev.id) && !p.chain.isActive(_dev.id)) ||
        (!before.deleted && p.chain.deleted)) {
      await _forget();
      throw const DeviceRemovedException();
    }
    if (p.peer) await _keepReceivedSegments(folder, t.received);
    await _importPeerWraps(p, settled, t.wraps);

    final merged = await mergeFeedRecords(
      keys: p.keys,
      view: settled,
      adapter: adapter,
      isWriter: _staleRead(settled) ? p.chain.isActive : null,
    );
    final byId = <String, MergedRecord>{};
    for (final m in merged.records) {
      byId[await p.keys.recordId(m.collection, m.localId)] = m;
    }
    final bases = await _readFolderBases();
    final applied = await _applyHeadChanges(
      adapter,
      settled,
      byId,
      bases,
      const {},
    );
    await _writeFolderBases(bases);
    await _persistPool();
    return PeerSyncReport(
      received: t.received.length,
      applied: applied,
      refusals: settled.refusals,
      sent: t.sent,
    );
  });

  /// Both sides send their seen vector, then the segments and epoch wraps the
  /// other lacks, while each reads what the other sends. Nothing is verified
  /// here: the caller does that. Returns what arrived, the highest seq this side
  /// sent of each device, and the local heads. The peer's own vector is only a
  /// claim, so nothing here counts it as held.
  Future<
    ({
      Map<String, int> local,
      Map<String, int> sent,
      List<Uint8List> received,
      List<FolderRefusal> refusals,
      int inBytes,
      List<({int epoch, Uint8List blob})> wraps,
    })
  >
  _transferFeeds(PeerSession session, _Pool p, FolderMode folder) async {
    final local = await _localHeads(p, folder);
    await session.send(encodePeerVector(local, p.keys.currentEpoch));
    final peer = decodePeerVector(await session.receive());
    final remote = peer.seen;

    // Both sides send while they read: a side that sent everything first would
    // block on a peer doing the same once either socket buffer fills.
    late Map<String, int> sent;
    final sending = () async {
      sent = await _sendSegments(session, folder, local, remote);
      await _sendWraps(session, p, peer.epoch);
    }();
    final receiving = () async {
      final (received, inBytes, refusals) = await _receiveSegments(
        p,
        session,
        folder.limits,
      );
      final wraps = await _receiveWraps(session, folder.limits, inBytes);
      return (received, refusals, inBytes, wraps);
    }();
    await Future.wait<Object?>([sending, receiving]);
    final (received, refusals, inBytes, wraps) = await receiving;
    return (
      local: local,
      sent: sent,
      received: received,
      refusals: refusals,
      inBytes: inBytes,
      wraps: wraps,
    );
  }

  /// The highest seq this device holds of each member's feed, by device id,
  /// -1 for a member with none.
  Future<Map<String, int>> _localHeads(_Pool p, FolderMode folder) async {
    final local = <String, int>{};
    for (final id in p.chain.devices.keys) {
      local[id] = await folder.archive.highestSeq(id) ?? -1;
    }
    return local;
  }

  /// The feeds a peer exchange verifies: the segments it received, with this
  /// device's own archived ones.
  Future<FeedView> _peerFeedView(
    _Pool p,
    FolderMode folder,
    Map<String, int> local,
    List<Uint8List> received,
    List<FolderRefusal> refusals,
  ) async {
    final segments = <Uint8List>[...received];
    for (final device in local.keys) {
      for (var seq = 0; seq <= local[device]!; seq++) {
        final raw = await folder.archive.segment(device, seq);
        if (raw != null) segments.add(raw);
      }
    }
    // The stored acks and confirmed seqs settle forks as the folder read does,
    // so a peer exchange that lacks an ack's segment picks the same winner.
    return readFeeds(
      app: config.appId,
      poolId: p.keys.poolId,
      segments: segments,
      archive: folder.archive,
      listingRefusals: refusals,
      signatures: _signatures,
      knownChain: p.chain.hashes,
      acks: p.chain.acks,
      confirmed: p.chain.confirmed,
    );
  }

  /// With peers alone the replica is this device's own, so a verified segment
  /// that came from a peer is written there too. Without it the next folder
  /// read would see the archive ahead of the folder and refuse it as a
  /// rollback.
  Future<void> _keepReceivedSegments(
    FolderMode folder,
    List<Uint8List> received,
  ) async {
    for (final raw in received) {
      final seg = Segment.parse(raw);
      final archived = await folder.archive.segment(seg.deviceId, seg.seq);
      if (archived != null && constantTimeEquals(archived, raw)) {
        await folder.store.writeOnce(segmentPath(seg.deviceId, seg.seq), raw);
      }
    }
  }

  /// Opens the epoch wraps a peer sent, when the verified chain has a newer
  /// epoch than this device holds.
  Future<void> _importPeerWraps(
    _Pool p,
    FeedView settled,
    List<({int epoch, Uint8List blob})> wraps,
  ) async {
    if (wraps.isEmpty || settled.chain.epoch <= p.keys.currentEpoch) return;
    final store = _WrapStore();
    for (final w in wraps) {
      final binding = settled.chain.rotations[w.epoch];
      store.put(wrapPath(w.epoch, binding?.authHash, _dev.id), w.blob);
    }
    await _openFolderEpochs(settled, store: store);
  }

  /// Dials up to [cap] of the peers [round] names, in device id order, and runs
  /// one exchange with each. A peer that no endpoint reaches, or that refuses,
  /// is reported as its outcome; the next peer still runs.
  ///
  /// Members the round or the local network names come first, so the cap goes
  /// to devices known to be online, and [remembered] members fill what is left.
  /// Each peer's endpoints are tried in the order [_peerEndpoints] gives.
  Future<List<PeerRoundOutcome>> dialPeers(
    PresenceRound round,
    SyncAdapter adapter, {
    required String ownEndpoint,
    Map<String, List<String>> remembered = const {},
    Map<String, List<String>> local = const {},
    int cap = kPeerDialCap,
  }) async => _exclusive(() async {
    final outcomes = <PeerRoundOutcome>[];
    for (final peer in _peerTargets(
      round,
      remembered,
      local: local,
      cap: cap,
    )) {
      // An exchange may have forgotten the pool: a member adopted this device's
      // removal, or a member's delete. Nothing is left to dial for.
      if (_pool == null) break;
      // The targets were chosen before the round. An earlier exchange may have
      // brought a removal, and a removed member's address may still answer
      // the connect and then hold the handshake.
      if (_requirePool.chain.devices[peer.id]?.active == false) continue;
      outcomes.add(
        await _dialPeer(
          peer.id,
          peer.endpoints,
          peer.relay,
          adapter,
          ownEndpoint,
        ),
      );
    }
    return outcomes;
  });

  /// The members to dial, at most [cap], with the endpoints to try for each.
  /// Members the round or the local network names come first, in device id
  /// order, then [remembered] ones.
  List<({String id, List<String> endpoints, Uint8List? relay})> _peerTargets(
    PresenceRound round,
    Map<String, List<String>> remembered, {
    Map<String, List<String>> local = const {},
    int cap = kPeerDialCap,
  }) {
    final chain = _requirePool.chain;
    // A removed member may still post a presence or answer on the network; it
    // must not take a dial slot from a member.
    final seen = [
      for (final id in {...round.peers.keys, ...local.keys})
        if (chain.devices[id]?.active != false) id,
    ]..sort();
    final rest = [
      for (final id in remembered.keys)
        if (!seen.contains(id) && chain.isActive(id)) id,
    ]..sort();
    return [
      for (final id in [...seen, ...rest].take(cap))
        (
          id: id,
          endpoints: _peerEndpoints(
            round.peers[id] ?? const [],
            remembered[id] ?? const [],
            local[id] ?? const [],
          ),
          relay: round.relays[id],
        ),
    ];
  }

  /// A member's endpoints in the order they are tried, capped. The presence's
  /// come first, then the remembered ones. Local-network endpoints fill what is
  /// left, and those that name a host the presence names come before the rest:
  /// anyone on the network can advertise under a member's name, so a local
  /// endpoint never pushes a presence one out of the cap.
  List<String> _peerEndpoints(
    List<String> presence,
    List<String> remembered,
    List<String> local,
  ) {
    final hosts = {for (final e in presence) _hostOf(e)};
    return {
      ...presence,
      ...remembered,
      for (final e in local)
        if (hosts.contains(_hostOf(e))) e,
      ...local,
    }.take(kPresenceEndpointsMax).toList();
  }

  /// The host part of a `host:port` endpoint, or the whole text when it has no
  /// port.
  String _hostOf(String endpoint) {
    final at = endpoint.lastIndexOf(':');
    return at < 0 ? endpoint : endpoint.substring(0, at);
  }

  /// Asks the member on [session] for the chunks of [ref] in [wanted], and
  /// keeps in the replica each that opens under the record's key at its own
  /// index, so a member can withhold a chunk but never plant one. Each chunk
  /// kept leaves [wanted]. Throws [PeerException] for an answer out of
  /// protocol and [IntegrityException] for a chunk that does not open; the
  /// chunks kept before it stay. Closes the session.
  Future<void> fetchBlobChunks(
    PeerSession session,
    BlobRef ref,
    List<int> wanted,
  ) async {
    final p = _requirePool;
    final dir = _folderBlobDir(ref.id);
    try {
      await session.send(encodeBlobFetch(ref.id, wanted));
      // The member's endpoint: a fetch is not a sync, so it is not kept.
      await session.receive();
      final asked = wanted.toSet();
      var count = 0;
      while (true) {
        final frame = await session.receive();
        if (frame.length == 5 && frame[0] == _tagBlobEnd) {
          if (ByteData.sublistView(frame, 1).getUint32(0) != count) {
            throw const PeerException('blob chunk count does not match');
          }
          return;
        }
        if (frame.length != 5 + kBlobSealedBytes || frame[0] != _tagBlobChunk) {
          throw const PeerException('unknown blob frame');
        }
        final index = ByteData.sublistView(frame, 1, 5).getUint32(0);
        if (!asked.remove(index)) {
          throw const PeerException('blob chunk not asked for');
        }
        final sealed = Uint8List.sublistView(frame, 5);
        await openBlobChunk(
          ref: ref,
          app: p.keys.app,
          poolId: p.keys.poolId,
          index: index,
          sealed: sealed,
        );
        await _replica.writeOnce('$dir/$index.chunk', sealed);
        wanted.remove(index);
        count++;
      }
    } finally {
      await session.close();
    }
  }

  /// Serves one inbound connection: the TLS handshake as the listener, then one
  /// exchange. The session closes either way, and a failure is thrown.
  Future<PeerSyncReport> acceptPeer(
    PeerChannel channel,
    SyncAdapter adapter, {
    required String endpoint,
    bool relayed = false,
  }) async => _exchangeOn(
    await openPeerSession(channel, initiator: false),
    adapter,
    endpoint: endpoint,
    relayed: relayed,
  );

  /// Posts this device's presence under the pool's rendezvous topic and reads
  /// the other active members' presences. A presence that fails any check is
  /// dropped and named in the round; none is trusted beyond its address hint.
  Future<PresenceRound> exchangePresences(
    List<String> endpoints, {
    Uint8List? relay,
  }) async => _exclusive(() async {
    final p = _requirePool;
    final topic = await p.keys.rendezvousTopic();
    final active = [
      for (final e in p.chain.devices.entries)
        if (e.value.active) e.key,
    ];
    final api = _apiFor(p.server);
    final drops = <PresenceDrop>[];
    RendezvousPut? put;
    var listed = const <RendezvousEntry>[];
    // The rendezvous is one route among several: a round that cannot reach it
    // still dials the members its memory names. Its failure is
    // named, not thrown, and the server is asked nothing more this round.
    try {
      put = await api
          .putPresence(
            topic,
            await sealPresence(
              keys: p.keys,
              topic: topic,
              deviceId: _dev.id,
              endpoints: endpoints,
              chainSeq: p.chain.head.seq,
              random: _random,
              relay: relay,
            ),
          )
          .timeout(kOptionalServerTimeout);
      final kitId = p.chain.kitId;
      if (p.peer && endpoints.isNotEmpty && kitId.isNotEmpty) {
        final recovery = await recoveryTopic(
          kitId: kitId,
          app: config.appId,
          poolId: p.keys.poolId,
        );
        await api
            .putPresence(
              recovery,
              await sealRecoveryPresence(
                kitId: kitId,
                app: config.appId,
                poolId: p.keys.poolId,
                topic: recovery,
                deviceId: _dev.id,
                endpoints: endpoints,
                random: _random,
                package: p.chain.kitPackage,
              ),
            )
            .timeout(kOptionalServerTimeout);
      }
      listed = await api.listPresences(topic).timeout(kOptionalServerTimeout);
    } on Object {
      drops.add(const PresenceDrop('server'));
    }
    final now = _nowSec;
    final peers = <String, List<String>>{};
    final relays = <String, Uint8List>{};
    for (final entry in listed) {
      if (entry.expiresAt <= now) {
        drops.add(const PresenceDrop('expired'));
        continue;
      }
      final OpenedPresence? opened;
      try {
        opened = await openPresence(
          keys: p.keys,
          topic: topic,
          presence: entry.presence,
          activeMembers: active,
        );
      } on FormatException {
        drops.add(const PresenceDrop('malformed'));
        continue;
      }
      if (opened == null) {
        drops.add(const PresenceDrop('unopened'));
      } else if (opened.deviceId != _dev.id) {
        peers[opened.deviceId] = opened.endpoints;
        final relay = opened.relay;
        if (relay != null) relays[opened.deviceId] = relay;
      }
    }
    return PresenceRound(
      observed: put?.observed,
      peers: peers,
      dropped: drops,
      relays: relays,
    );
  });

  /// Kit holder: the endpoints of a pool's peers, read from the recovery
  /// topic the words derive. Needs no chain and no naming key.
  Future<List<String>> recoveryPeerEndpoints({
    required String poolId,
    required String words,
    required Uri server,
  }) async {
    final id = normalizePoolId(poolId);
    if (id == null) throw const InvalidCodeException('Not a pool id.');
    // Words of another pool name no kit topic here: finding no member is the
    // answer, not an error.
    final _KitKeyRecord kit;
    try {
      kit = await _peerKit(words, id, server);
    } on WrongRecoveryWordsException {
      return const [];
    }
    return _recoveryEndpointsOf(kit, id, server);
  }

  /// Joiner: takes a pool's snapshot from its peers after proving the
  /// words, into [folder]. Throws when the chain they send is not the words'
  /// pool, so a member that cannot prove it is refused.
  Future<void> fetchRecoverySnapshot({
    required String poolId,
    required String words,
    required Uri server,
    required FolderMode folder,
  }) async {
    final id = normalizePoolId(poolId);
    if (id == null) throw const InvalidCodeException('Not a pool id.');
    final kit = await _peerKit(words, id, server);
    final endpoints = await _recoveryEndpointsOf(kit, id, server);
    await _fetchRecoverySnapshot(kit.sign, id, endpoints, folder);
    _checkKit(await _readFolderView(folder, id), kit.sign);
  }
}
