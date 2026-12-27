part of 'client.dart';

/// Most devices one seen vector may name. A pool holds far fewer; a longer
/// vector is refused rather than read.
const int kPeerVectorDevicesMax = 256;

/// Most epoch wraps one answer carries.
const int kPeerWrapsMax = 256;

/// Most bytes one epoch wrap may carry: an ML-KEM-1024 ciphertext and a sealed
/// key are about 2 KiB, so this leaves room without letting a peer buffer
/// megabytes per wrap.
const int kPeerWrapBytesMax = 64 * 1024;

/// Most bytes a joiner takes from members' recovery snapshots, in all, and
/// most it keeps under the pool's `recover/` folder. A snapshot is staged in
/// memory until its responder is shown to be in the chain it carries, so a
/// member outside the pool gets this much, not the sync's whole budget, and
/// repeated snapshots cannot grow the folder without limit. Each endpoint gets
/// its own budget and a fresh store, dropped when its responder fails the
/// check: a shared one would let an endpoint that fails it starve the genuine
/// member that comes after.
const int kPeerRecoveryBytesMax = 64 * 1024 * 1024;

/// How many times a joiner pushes its recovery files to the members before it
/// fetches the wraps.
const int kRecoveryPushTries = 3;

/// Tags of the answer frames: a segment, then the end with its count, then the
/// epoch wraps the peer lacks, then their end with its count.
const int _tagSegment = 0x01;
const int _tagEnd = 0x02;
const int _tagWrap = 0x03;
const int _tagWrapEnd = 0x04;

/// Most peers one round dials. The rest wait for a later round.
const int kPeerDialCap = 4;

/// Most endpoints this device remembers for one member.
const int kPeerEndpointsKept = 4;

/// Most inbound connections one server holds at once, waiting or running in
/// the peer queue. One past it is closed unread, so a flood of dialers cannot
/// queue behind each other for minutes.
const int kInboundQueueMax = 8;

/// Most connections one source address may hold while its handshake runs. A
/// LAN host that opens sockets and sends nothing cannot take every slot above.
const int kInboundUnauthedPerSource = 2;

/// The bucket every relayed inbound connection counts against, since a relayed
/// connection has no source address of its own.
const String kRelayedBucket = 'relayed';

/// Most relayed connections that may be in their TLS handshake at once. A relayed
/// dialer cannot be told apart before its handshake: each pairing is a fresh
/// relay socket on the same token. A cap per pairing would never bind, so one
/// flood would take every queue slot and starve direct peers; one shared cap
/// keeps a stalled pairing from holding more than its share.
const int kRelayedUnauthedMax = 4;

/// Most time an inbound connection may take to complete its TLS handshake and
/// be admitted. Only a member or the kit gets past it, so the wait is short.
const Duration kInboundHandshakeMax = Duration(seconds: 10);

/// Splits a presence endpoint `host:port` at its last colon.
(String, int) _splitEndpoint(String endpoint) {
  final colon = endpoint.lastIndexOf(':');
  final port = colon < 1 ? null : int.tryParse(endpoint.substring(colon + 1));
  if (port == null) throw const PeerException('malformed endpoint');
  return (endpoint.substring(0, colon), port);
}

/// Whether [endpoint] is one this device can dial and keep: `host:port`, at
/// most [kPresenceEndpointBytes] long.
bool _dialable(String endpoint) {
  if (!presenceEndpointFits(endpoint)) return false;
  try {
    _splitEndpoint(endpoint);
    return true;
  } on PeerException {
    return false;
  }
}

/// A seen vector: the highest seq each device's feed has, -1 for none, and the
/// epoch the sender holds its newest pool key for.
Uint8List encodePeerVector(Map<String, int> seen, int epoch) =>
    Uint8List.fromList(
      utf8.encode(jsonEncode({'v': 1, 'epoch': epoch, 'seen': seen})),
    );

({Map<String, int> seen, int epoch}) decodePeerVector(Uint8List raw) {
  final Object? json;
  try {
    json = jsonDecode(utf8.decode(raw));
  } on FormatException {
    throw const PeerException('malformed seen vector');
  }
  if (json is! Map<String, Object?> || json['v'] != 1) {
    throw const PeerException('malformed seen vector');
  }
  final epoch = json['epoch'];
  if (epoch is! int || epoch < 1 || epoch > 1 << 31) {
    throw const PeerException('malformed seen vector');
  }
  final seen = json['seen'];
  if (seen is! Map<String, Object?> || seen.length > kPeerVectorDevicesMax) {
    throw const PeerException('seen vector over its cap');
  }
  final out = <String, int>{};
  for (final e in seen.entries) {
    final v = e.value;
    if (v is! int || v < -1 || v > 1 << 40) {
      throw const PeerException('malformed seen vector');
    }
    out[e.key] = v;
  }
  return (seen: out, epoch: epoch);
}

/// Holds the epoch wraps a peer sent, under the paths `openEpochs` reads, so
/// the same verifier opens them. Each epoch is held once: the answer reader
/// refuses a second wrap of an epoch.
class _WrapStore implements FolderReader {
  final Map<String, Uint8List> _files = {};

  @override
  Future<Uint8List?> read(String path) async => _files[path];

  void put(String path, Uint8List bytes) => _files[path] = bytes;
}

/// The ids of the devices [chain] shows as active.
Set<String> _activeIds(ChainState chain) => {
  for (final e in chain.devices.entries)
    if (e.value.active) e.key,
};

/// A running peer server. Its [endpoints] are the addresses the device posts
/// in its presence and the ones other devices dial. [close] stops serving;
/// sessions already running finish first.
class PeerServer {
  PeerServer._(this.endpoints, this._listener, this._onClose, this.relayToken);

  final StreamController<PeerSessionEvent> _sessions =
      StreamController<PeerSessionEvent>.broadcast();

  /// The outcome of each inbound session that runs an exchange or fails: what
  /// it applied, whether it changed the membership, or why it failed. Events
  /// are not kept for a listener that is not there yet. Closed by [close].
  Stream<PeerSessionEvent> get sessions => _sessions.stream;

  void _report(PeerSessionEvent event) {
    if (!_sessions.isClosed) _sessions.add(event);
  }

  /// Every address the server listens at, IPv4 first. Empty when the device
  /// has none another device can dial: then only the relay reaches it.
  final List<String> endpoints;

  /// The address a session names as this device's own: the first of
  /// [endpoints], or empty.
  String get endpoint => endpoints.firstOrNull ?? '';

  /// The token this server listens on at the relay. Presences posted while the
  /// server runs name it, so a peer that cannot reach [endpoint] can dial.
  final Uint8List relayToken;
  final PeerListener _listener;
  final void Function(PeerServer) _onClose;
  StreamSubscription<PeerChannel>? _subscription;
  bool _closed = false;
  RelayListenChannel? _waiting;

  /// Inbound connections held in the peer queue, waiting or running.
  int _inbound = 0;

  /// Connections from each source address still in their TLS handshake.
  final Map<String, int> _unauthed = {};

  /// Inbound connections still being served, queued or running. [close] waits
  /// for them, and a session's own event is reported before the stream closes.
  final Set<Future<void>> _running = {};

  /// Stops listening at once and refuses connections not yet let in. Then waits
  /// up to [kPeerServerDrainMax] for the connections already being served, so
  /// the adapter is not called after this returns unless one runs past the
  /// bound.
  Future<void> close() => _close(drain: true);

  /// [close]; with no [drain], it returns once the listening stops, for a
  /// caller that may be a session itself and would otherwise wait on itself.
  /// The event stream then closes when those sessions end.
  Future<void> _close({required bool drain}) async {
    _closed = true;
    final running = [..._running];
    await _waiting?.close();
    await _subscription?.cancel();
    await _listener.close();
    if (drain) {
      await Future.wait(running)
          .timeout(kPeerServerDrainMax, onTimeout: () => const <void>[]);
      await _sessions.close();
    } else {
      unawaited(Future.wait(running).then((_) => _sessions.close()));
    }
    _onClose(this);
  }

  /// Holds [session] for [close] until it ends.
  void _track(Future<void> session) {
    final done = session.then<void>((_) {}, onError: (Object _) {});
    _running.add(done);
    unawaited(done.whenComplete(() => _running.remove(done)));
  }
}

/// Longest a [PeerServer.close] waits for connections already being served. One
/// that runs past it finishes after the close returns.
const Duration kPeerServerDrainMax = Duration(seconds: 10);

/// How long a relay listener waits after a failed listen before it tries again.
const Duration kRelayRetryEvery = Duration(seconds: 5);

/// How long a pool with peers waits for an answer from the server it may use. A
/// server that does not answer in time counts as unreachable.
const Duration kOptionalServerTimeout = Duration(seconds: 10);

/// How often a new device re-posts its offer blob. The server keeps a presence
/// for two minutes, so a post every minute keeps one live for the whole offer.
const Duration kOfferRepostEvery = Duration(seconds: 60);

/// Frames of an offer session, in order: the member's answer, the new
/// device's reveal, then, once the person confirmed the digits, the welcome,
/// one frame per feed file, and the end of the member's snapshot.
const int _tagOfferWelcome = 0x01;
const int _tagOfferFile = 0x02;
const int _tagOfferEnd = 0x03;
const int _tagOfferReveal = 0x04;
const int _tagOfferAnswer = 0x05;

/// A peer offer a new device listens on until it ends: the listener, the
/// address the QR names, the certificate the members pin, the feed files it
/// wrote, and the task serving it.
class _PeerOffer {
  _PeerOffer(this.listener, this.endpoints, this.identity);

  final PeerListener listener;

  /// The addresses the QR names, each with the listener's port.
  final List<String> endpoints;

  /// The joiner's certificate. Its fingerprint goes in the QR code.
  final TlsIdentity identity;

  Uint8List get fingerprint => keyFingerprint(identity.publicKey);

  /// Feed files this offer received into its mailbox.
  final List<String> written = [];

  /// The device folder the files moved to, and the ones new there, removed
  /// when the join is cancelled before it is accepted.
  FolderStore? movedTo;
  final List<String> moved = [];
  Future<void>? pump;

  /// The session of the member being served, closed when the offer ends.
  PeerSession? session;

  /// Connections whose offer handshake is still running, with the handshake.
  /// Ending the offer closes them and waits, so none uses the identity after
  /// it is freed.
  final Map<PeerChannel, Future<void>> handshaking = {};

  /// Why the member's session broke, which the join then reports instead of
  /// waiting out the offer.
  Object? failure;

  /// The name this offer is advertised under on the local network, if it is.
  String? localName;

  /// Completed when the offer ends, so the wait between posts ends with it
  /// and leaves no timer behind.
  final Completer<void> ended = Completer<void>();
}

/// Writes [bytes] at [path] once, as [writeOnceOrSame] does. Other bytes there
/// keep the generic refusal the pairing paths have always raised.
Future<bool> _putOnce(FolderStore store, String path, Uint8List bytes) =>
    writeOnceOrSame(
      store,
      path,
      bytes,
      otherBytes: const KodsyncException(
        'the folder holds other bytes at a pairing path',
      ),
    );

/// Whether the wrap at [path] is the requester's own, or a kit's: a joiner
/// that recovered with the kit needs the kit's wrap of the first epoch.
bool _isWrapFor(String path, String recipient) {
  final name = path.substring(path.lastIndexOf('/') + 1);
  if (!name.endsWith('.wrap')) return false;
  final who = name.substring(0, name.length - '.wrap'.length);
  return who == recipient || isKitRecipient(who);
}

extension _PeerOffers on Kodsync {
  /// New device: listens for the member that reads its QR code at every
  /// address this device has, posts those endpoints under the offer topic, and
  /// starts serving the offer session. Null when this device has no address
  /// another device can dial, or cannot listen: the offer's other routes still
  /// carry it.
  Future<_PeerOffer?> _startPeerOffer(
    OfferKeys keys,
    Uint8List helloBlob,
    FolderStore mailbox,
    Uri? server,
  ) async {
    final found = _peerHosts;
    final PeerListener listener;
    final List<String> hosts;
    try {
      hosts = await (found ?? localPeerHosts)();
      if (hosts.isEmpty) return null;
      // A test's hosts are loopback, where it listens alone. Production listens
      // on every interface, as the addresses it found are on all of them.
      listener = await _listenPeerAt(found == null ? null : hosts.first, null);
    } on Object {
      return null;
    }
    final endpoints = [
      for (final h in hosts.take(kQrEndpointsMax)) '$h:${listener.port}',
    ];
    final identity = TlsIdentity.fromSeed(
      randomBytes(_random, kMlDsaSeedBytes),
    );
    final localName = await _advertiseLocal(
      await localOfferName(keys.peerTopic),
      listener.port,
    );
    // Installed only after the last await, so close either finds the offer in
    // _peerOffers and ends it, or this check finds the close first.
    if (_closed) {
      await _withdrawLocal(localName);
      await listener.close();
      identity.close();
      throw const KodsyncException('this client is closed');
    }
    final peer = _PeerOffer(listener, endpoints, identity)
      ..localName = localName;
    _peerOffers[keys.offerId] = peer;
    // The QR carries the endpoints, so a member dials them with no server, and
    // the code is shown without waiting for the post. The post helps a member
    // that cannot reach them; a server that is down or runs without
    // rendezvous only leaves it out. An offer that uses no server posts none.
    if (server != null) {
      unawaited(
        _keepOfferPosted(
          peer,
          _apiFor(server),
          keys,
          endpoints,
          _clock().add(kInviteWindow),
        ),
      );
    }
    peer.pump = _serveOffer(peer, keys, helloBlob, mailbox);
    return peer;
  }

  /// Posts the offer blob. False when the server refused it, which a repost
  /// would not change; true when it took it or could not be reached.
  Future<bool> _tryPostOfferBlob(
    SyncApi api,
    OfferKeys keys,
    List<String> endpoints,
  ) async {
    try {
      await api.putPresence(
        keys.peerTopic,
        await sealOfferBlob(keys: keys, endpoints: endpoints, random: _random),
      );
      return true;
    } on Object catch (e) {
      // An unreachable server is a KodsyncException too, and may answer the
      // next post; only a refusal ends the reposts.
      return e is! KodsyncException || isRouteFailure(e);
    }
  }

  /// New device: posts the offer blob, then re-posts it while the offer is
  /// open, so the server's presence lifetime never lapses inside the invite
  /// window. A server that refuses a post gets no more.
  Future<void> _keepOfferPosted(
    _PeerOffer peer,
    SyncApi api,
    OfferKeys keys,
    List<String> endpoints,
    DateTime deadline,
  ) async {
    while (await _tryPostOfferBlob(api, keys, endpoints)) {
      final repost = Completer<void>();
      final timer = Timer(kOfferRepostEvery, repost.complete);
      await Future.any([repost.future, peer.ended.future]);
      timer.cancel();
      if (peer.ended.isCompleted) return;
      if (!_clock().isBefore(deadline)) return;
    }
  }

  /// New device: accepts sessions until one member completes the offer
  /// session. Each connection's handshake runs apart, under a first-flight and
  /// handshake deadline, so a stalled or silent socket cannot hold the join.
  /// The first one that proves the secret is served; a failed one is closed and
  /// the listener keeps waiting.
  Future<void> _serveOffer(
    _PeerOffer peer,
    OfferKeys keys,
    Uint8List helloBlob,
    FolderStore mailbox,
  ) async {
    final deadline = _clock().add(kInviteWindow);
    final admitted =
        Completer<({PeerSession session, DeadlineChannel bounded})?>();
    // Handshakes held per source address, so one host cannot take every slot.
    final bySource = <String, int>{};
    // The listen is cancelled in the microtask that follows admission, before
    // another socket event can reach the callback, so no connection arrives
    // after the offer is admitted.
    void settle([Object? _]) {
      if (!admitted.isCompleted) admitted.complete(null);
    }

    final sub = peer.listener.connections.listen(
      (channel) {
        if (!_clock().isBefore(deadline)) {
          unawaited(closeQuietly(channel));
          if (!admitted.isCompleted) admitted.complete(null);
          return;
        }
        final source = channel is StreamPeerChannel
            ? inboundBucket(channel.remoteAddress ?? '')
            : kRelayedBucket;
        if (peer.handshaking.length >= kInboundQueueMax ||
            (bySource[source] ?? 0) >= kInboundUnauthedPerSource) {
          unawaited(closeQuietly(channel));
          return;
        }
        bySource.update(source, (n) => n + 1, ifAbsent: () => 1);
        final run = _offerHandshake(peer, keys, channel).then((found) {
          peer.handshaking.remove(channel);
          final left = bySource[source]! - 1;
          if (left == 0) {
            bySource.remove(source);
          } else {
            bySource[source] = left;
          }
          if (found == null) return;
          if (admitted.isCompleted) {
            unawaited(found.session.close());
          } else {
            admitted.complete(found);
          }
        });
        peer.handshaking[channel] = run;
      },
      onDone: settle,
      onError: settle,
    );
    try {
      // No member within the offer's window ends the offer's listening.
      // Settling on timeout makes a handshake that completes later close its
      // session instead of leaving it unserved.
      final found = await admitted.future.timeout(
        _untilDeadline(deadline),
        onTimeout: () {
          settle();
          return null;
        },
      );
      await _offerAdmitted?.call();
      await sub.cancel();
      if (found == null) return;
      // The offer may have ended while its handshake completed: its session
      // then never serves, and the identity it used is already being freed.
      if (peer.ended.isCompleted) {
        await found.session.close();
        return;
      }
      peer.session = found.session;
      // The handshake proved the joiner holds the offer secret. The session
      // that follows waits for the member's snapshot and the reveal.
      found.bounded.reset(kInviteWindow);
      final session = found.session;
      try {
        await session.send(helloBlob);
        await _receiveAnswer(keys, session, mailbox, deadline);
        await _sendReveal(keys, session, mailbox, deadline);
        await _receiveSnapshot(peer, keys, session, mailbox, deadline);
      } finally {
        await session.close();
      }
    } on Object catch (e) {
      // The listener closed, the offer expired, or the member's session broke:
      // the join reads why instead of waiting for a welcome that cannot come.
      peer.failure = e;
    }
  }

  /// One connection's offer handshake, or null when it is refused.
  Future<({PeerSession session, DeadlineChannel bounded})?> _offerHandshake(
    _PeerOffer peer,
    OfferKeys keys,
    PeerChannel channel,
  ) async {
    // Bounded like an inbound handshake: a stalled QR holder holds its slot for
    // this long, not for the joiner's longer window.
    final bounded = boundInbound(channel, kInboundHandshakeMax);
    try {
      final tls = await acceptOfferTls(
        bounded,
        identity: peer.identity,
        secret: keys.secret,
        timeout: kInboundHandshakeMax,
      );
      return (
        session: PeerSession(tls, peerKey: tls.peerPublicKey),
        bounded: bounded,
      );
    } on Object {
      return null;
    }
  }

  /// The time left before [deadline] on this device's clock, at least one
  /// second, as a read timeout.
  Duration _untilDeadline(DateTime deadline) {
    final left = deadline.difference(_clock());
    return left < const Duration(seconds: 1)
        ? const Duration(seconds: 1)
        : left;
  }

  /// New device: writes a peers-only pool's feed files, then the welcome, into
  /// [mailbox]. The files move to the device folder once the welcome names the
  /// pool they belong to. Feed files are signed by their devices and read only
  /// through the pool's keys, so they hold no secret. A member of any other pool sends the welcome alone:
  /// the new device reads the pool from its routes.
  Future<void> _receiveSnapshot(
    _PeerOffer peer,
    OfferKeys keys,
    PeerSession session,
    FolderStore mailbox,
    DateTime deadline,
  ) async {
    // The welcome is written last. The folder join reads it as the signal that
    // the snapshot is complete, so no join is decided on a partial pool.
    Uint8List? welcome;
    final budget = _FileBudget(_deviceFolder?.limits ?? const FolderLimits());
    while (true) {
      // The first frame waits for the person to confirm the digits on the
      // member, which takes as long as it takes within the offer's window.
      final frame = await session.receive(
        timeout: welcome == null && peer.written.isEmpty
            ? _untilDeadline(deadline)
            : kPeerTimeout,
      );
      if (frame.isEmpty) throw const PeerException('empty offer frame');
      final body = Uint8List.sublistView(frame, 1);
      switch (frame[0]) {
        case _tagOfferWelcome:
          welcome = body;
        case _tagOfferFile:
          final file = _readFileFrame(body, const ['feeds'], budget);
          if (await _putOnce(mailbox, file.path, file.content)) {
            peer.written.add(file.path);
          }
        case _tagOfferEnd:
          if (welcome == null) throw const PeerException('no welcome');
          await _putOnce(mailbox, welcomePath(keys.offerId), welcome);
          return;
        default:
          throw const PeerException('unknown offer frame');
      }
    }
  }

  /// New device: writes the member's answer into [store], the offer's
  /// mailbox, where the join reads it, reveals the nonce and shows the digits.
  Future<void> _receiveAnswer(
    OfferKeys keys,
    PeerSession session,
    FolderStore store,
    DateTime deadline,
  ) async {
    // The member answers once the person approved the preview: human time.
    final frame = await session.receive(timeout: _untilDeadline(deadline));
    if (frame.isEmpty || frame[0] != _tagOfferAnswer) {
      throw const PeerException('no answer from the member');
    }
    await _putOnce(
      store,
      answerPath(keys.offerId),
      Uint8List.sublistView(frame, 1),
    );
  }

  /// New device: sends the reveal once the answer is open. The reveal is
  /// written by the folder join, which polls for it here.
  Future<void> _sendReveal(
    OfferKeys keys,
    PeerSession session,
    FolderStore store,
    DateTime deadline,
  ) async {
    while (true) {
      final reveal = await store.read(revealPath(keys.offerId));
      if (reveal != null && reveal.isNotEmpty) {
        await session.send(
          cat([
            [_tagOfferReveal],
            reveal,
          ]),
        );
        return;
      }
      if (!_clock().isBefore(deadline)) throw const OfferExpiredException();
      await Future<void>.delayed(_pollEvery);
    }
  }

  /// Throws why the member's session of this offer broke, if it did.
  void _throwPeerOfferFailure(String offerId) {
    final failure = _peerOffers[offerId]?.failure;
    if (failure != null) throw failure;
  }

  /// New device: moves the feed files offer [offerId] received from its
  /// [mailbox] into [store], the device folder of the pool the welcome names.
  Future<void> _movePeerOfferFiles(
    String offerId,
    FolderStore mailbox,
    FolderStore store,
  ) async {
    final peer = _peerOffers[offerId];
    if (peer == null) return;
    peer.movedTo = store;
    for (final path in peer.written) {
      final bytes = await mailbox.read(path);
      if (bytes != null && await _putOnce(store, path, bytes)) {
        peer.moved.add(path);
      }
    }
  }

  /// Ends a peer offer: stops listening and, when the join is cancelled, removes
  /// the feed files it wrote.
  Future<void> _endPeerOffer(String offerId, {bool removeFiles = false}) async {
    final peer = _peerOffers.remove(offerId);
    if (peer == null) return;
    peer.ended.complete();
    await _withdrawLocal(peer.localName);
    if (removeFiles) {
      for (final path in peer.moved) {
        await peer.movedTo!.delete(path);
      }
    }
    await peer.listener.close();
    // A handshake still running holds the identity; closing its socket ends it.
    final running = peer.handshaking.entries.toList();
    for (final e in running) {
      await closeQuietly(e.key);
    }
    await Future.wait([for (final e in running) e.value]);
    await peer.session?.close();
    peer.identity.close();
  }

  /// Member: dials the QR's endpoints, then those the new device advertises on
  /// the local network, then those it posted under the offer topic on this
  /// pool's [server], and runs the offer
  /// session on the first that answers. The hello is written into the pool's
  /// folder, where the folder read takes it.
  Future<OfferPreview> _readPeerOffer(
    OfferKeys keys,
    List<String> endpoints,
    Uint8List fingerprint,
    Uri server,
  ) async {
    final tried = [...endpoints];
    Future<({PeerSession session, String endpoint})?> dialNew(
      List<String> found,
    ) {
      final fresh = [
        for (final e in found)
          if (!tried.contains(e)) e,
      ];
      tried.addAll(fresh);
      return _dialFirst(fresh, keys.secret, fingerprint);
    }

    final dialed =
        await _dialFirst(endpoints, keys.secret, fingerprint) ??
        await dialNew(
          (await _browseLocal())[await localOfferName(keys.peerTopic)] ??
              const [],
        ) ??
        await dialNew(await _postedOfferEndpoints(keys, server));
    if (dialed == null) throw const DeviceUnreachableException();
    final session = dialed.session;
    final files = MemoryFolderStore();
    try {
      final hello = await session.receive();
      await files.writeOnce(helloPath(keys.offerId), hello);
    } on Object {
      await session.close();
      rethrow;
    }
    await _dropPeerSession(keys.offerId);
    _peerSessions[keys.offerId] = (
      session: session,
      endpoint: dialed.endpoint,
      files: files,
    );
    return _readFolderOffer(keys);
  }

  /// Member: where offer [offerId]'s files are, its peer session's own store
  /// for an offer read from the new device, else the pool's routes.
  FolderStore _offerFiles(String offerId) =>
      _peerSessions[offerId]?.files ?? _requireFolder.store;

  /// Member: closes the peer session of offer [offerId], if one is open.
  Future<void> _dropPeerSession(String offerId) async {
    await _peerSessions.remove(offerId)?.session.close();
  }

  /// The endpoints the new device posted under the offer topic. None when the
  /// server cannot be reached or runs no rendezvous: the QR's endpoints are
  /// the other route.
  Future<List<String>> _postedOfferEndpoints(OfferKeys keys, Uri server) async {
    final List<RendezvousEntry> entries;
    try {
      entries = await _apiFor(server).listPresences(keys.peerTopic);
    } on Object {
      return const [];
    }
    return openOfferEndpoints(
      keys: keys,
      blobs: [for (final e in entries) e.presence],
    );
  }

  /// The first endpoint whose TLS session pins [fingerprint] and proves
  /// [secret], or null when none does. The endpoints are connected all at
  /// once, as a device names addresses on networks the member may not share,
  /// and only the first connection runs the handshake: the new device admits
  /// the first session that proves the secret, so a second handshake would
  /// race it.
  Future<({PeerSession session, String endpoint})?> _dialFirst(
    List<String> endpoints,
    Uint8List secret,
    Uint8List fingerprint,
  ) async {
    final left = [...endpoints];
    while (left.isNotEmpty) {
      final connected = await _connectFirst(left);
      if (connected == null) return null;
      left.remove(connected.endpoint);
      try {
        final tls = await dialOfferTls(
          connected.channel,
          fingerprint: fingerprint,
          secret: secret,
        );
        return (
          session: PeerSession(tls, peerKey: tls.peerPublicKey),
          endpoint: connected.endpoint,
        );
      } on Object {
        await closeQuietly(connected.channel);
      }
    }
    return null;
  }

  /// Connects to every endpoint at once and keeps the first connection; the
  /// others are closed as they land. Null when none connects.
  Future<({PeerChannel channel, String endpoint})?> _connectFirst(
    List<String> endpoints,
  ) {
    final first = Completer<({PeerChannel channel, String endpoint})?>();
    var pending = endpoints.length;
    for (final e in endpoints) {
      Future<PeerChannel>(() {
            final (host, port) = _splitEndpoint(e);
            return dialPeer(host, port, allowLoopback: _loopbackPeers);
          })
          .then((channel) {
            if (first.isCompleted) {
              unawaited(closeQuietly(channel));
            } else {
              first.complete((channel: channel, endpoint: e));
            }
          }, onError: (Object _) {})
          .whenComplete(() {
            pending--;
            if (pending == 0 && !first.isCompleted) first.complete(null);
          });
    }
    return first.future;
  }

  /// Member: sends this member's answer over the offer session. Nothing to
  /// do for a folder offer, whose answer is the file already written.
  Future<void> _sendPeerAnswer(String offerId, Uint8List answer) async {
    final offer = _peerSessions[offerId];
    if (offer == null) return;
    await offer.session.send(
      cat([
        [_tagOfferAnswer],
        answer,
      ]),
    );
  }

  /// Member: reads the new device's reveal from the offer session into the
  /// folder, where the digits are computed from it.
  Future<void> _receivePeerReveal(String offerId) async {
    final offer = _peerSessions[offerId];
    if (offer == null) return;
    // The new device reveals once its app reads the answer.
    final reply = await offer.session.receive(timeout: kInviteWindow);
    if (reply.isEmpty || reply[0] != _tagOfferReveal) {
      throw const PeerException('no reveal from the new device');
    }
    await _putOnce(
      offer.files,
      revealPath(offerId),
      Uint8List.sublistView(reply, 1),
    );
  }

  /// Member: sends the welcome and the pool's feed files once the person
  /// confirmed the digits. The session closes after. The endpoint the new
  /// device answered on is remembered for it: it listens there again when it
  /// serves, so a round can dial it with no server.
  Future<void> _servePeerSnapshot(OfferPreview preview) async {
    final offerId = preview.keys.offerId;
    final offer = _peerSessions.remove(offerId);
    if (offer == null) {
      if (_droppedPeerOffers.contains(offerId)) {
        throw const KodsyncException(
          'The new device is no longer connected to this offer. Make a new '
          'offer on it: it is welcomed again, with no second admission.',
        );
      }
      return;
    }
    final session = offer.session;
    final store = _requireFolder.store;
    try {
      final welcome = await offer.files.read(welcomePath(offerId));
      if (welcome == null) throw const PeerException('no welcome to send');
      await session.send(
        cat([
          [_tagOfferWelcome],
          welcome,
        ]),
      );
      // Otherwise the new device reads the pool from its routes.
      final files = _requirePool.peer
          ? await _filesUnder(store, 'feeds')
          : const <String>[];
      for (final path in files) {
        final bytes = await store.read(path);
        if (bytes == null) continue;
        final frame = cat([
          [_tagOfferFile],
          lp(utf8.encode(path)),
          bytes,
        ]);
        await session.send(frame);
      }
      await session.send(Uint8List.fromList([_tagOfferEnd]));
      await _rememberEndpoints(preview.deviceId, [offer.endpoint]);
    } on Object {
      _droppedPeerOffers.add(offerId);
      rethrow;
    } finally {
      await session.close();
    }
  }
}

extension _PeerServing on Kodsync {
  /// Serves inbound peer sessions on [host] and [port], applying what they
  /// bring to [adapter], until the returned server is closed. Only one server
  /// runs per device. With no [port], it listens where this device last did,
  /// or on a free port when that one is taken.
  ///
  /// The server answers while the app is running. A device that is not
  /// serving is still dialed by peers that find it in a sync round, but then
  /// it is not reachable; see docs/integration.md for when to serve.
  Future<PeerServer> serve({
    required SyncAdapter adapter,
    String? host,
    int? port,
  }) async {
    final p = _requirePool;
    if (!p.peer) {
      throw const KodsyncException('only a peer pool serves peer sessions');
    }
    if (_closed) throw const KodsyncException('this client is closed');
    if (_peerServer != null || _serving) {
      throw const KodsyncException('this device already serves peers');
    }
    // Set before the first await, so a second call cannot start a second listener.
    _serving = true;
    try {
      var relay = false;
      try {
        relay = (await _apiFor(p.server).meta().timeout(kOptionalServerTimeout))
            .relay;
      } on KodsyncException {
        rethrow;
      } on Object {
        // Without the server, the relay route is off; direct endpoints still serve.
      }
      final hosts = host != null
          ? [host]
          : await (_peerHosts ?? localPeerHosts)();
      // A test's hosts are loopback, where it listens alone. Production listens
      // on every interface, as the addresses it found are on all of them.
      final listener = await _listenPeerAt(
        host ?? (_peerHosts == null ? null : hosts.firstOrNull),
        port,
      );
      final endpoints = [
        for (final h in hosts)
          if (_dialable('$h:${listener.port}')) '$h:${listener.port}',
      ].take(kPresenceEndpointsMax).toList();
      final token = Uint8List.fromList(
        List<int>.generate(32, (_) => _random.nextInt(256)),
      );
      final local = await _advertiseLocal(
        await localMemberName(await p.keys.rendezvousTopic(), _dev.id),
        listener.port,
      );
      // Checked after the last await and before the install, so a close during
      // the start cannot miss what this installs.
      if (_closed) {
        await listener.close();
        await _withdrawLocal(local);
        throw const KodsyncException('this client is closed');
      }
      final server = PeerServer._(endpoints, listener, (s) {
        if (_peerServer == s) _peerServer = null;
        unawaited(_withdrawLocal(local));
      }, token);
      _peerServer = server;
      server._subscription = listener.connections.listen(
        (channel) {
          server._track(
            _queueInbound(server, channel, adapter, endpoint: server.endpoint),
          );
        },
        // A listener that fails takes no more connections. The error is reported
        // as a session event, and the server closes so the device can serve again.
        onError: (Object error) {
          server._report(PeerSessionEvent(error: error));
          unawaited(server.close());
        },
      );
      if (relay) unawaited(_keepRelayListening(server, adapter));
      return server;
    } finally {
      _serving = false;
    }
  }

  /// Listens on [host] and [port]. With no [port], on the port this device
  /// last listened on, so the endpoints members remember stay right across
  /// restarts and after pairing; on a free port when that one is taken. The
  /// port it got is kept for the next listen.
  Future<PeerListener> _listenPeerAt(String? host, int? port) async {
    PeerListener? listener;
    final kept = await _secrets.read(_peerPortKey);
    if (port == null && kept != null) {
      try {
        listener = await _listenPeer(host, int.parse(utf8.decode(kept)));
      } on Object {
        // Taken by another socket, or not a port: a free one does instead.
      }
    }
    listener ??= await _listenPeer(host, port ?? 0);
    await _secrets.write(
      _peerPortKey,
      Uint8List.fromList(utf8.encode('${listener.port}')),
    );
    return listener;
  }

  /// Keeps a relay listen open on [server]'s token while it runs. A dialer that
  /// pairs with the listen ends it, so the next one opens at once. A failed
  /// listen waits before it tries again.
  Future<void> _keepRelayListening(
    PeerServer server,
    SyncAdapter adapter,
  ) async {
    while (!server._closed) {
      final RelayListenChannel channel;
      try {
        channel = await listenRelay(
          _requirePool.server,
          server.relayToken,
          anchorsPem: config.trustAnchorsPem,
          allowLoopback: _loopbackAllowedFor(_requirePool.server),
        );
        if (server._closed) {
          await channel.close();
          return;
        }
        server._waiting = channel;
        await channel.awaitPairing();
      } on Object {
        // A failed wait leaves a live socket behind unless it is closed here.
        final failed = server._waiting;
        server._waiting = null;
        if (failed != null) await closeQuietly(failed);
        if (server._closed) return;
        await Future<void>.delayed(kRelayRetryEvery);
        continue;
      }
      server._waiting = null;
      // The session runs apart, so the next listen is already open for a
      // second dialer. Its errors end the session, as on TCP.
      server._track(
        _queueInbound(
          server,
          channel,
          adapter,
          endpoint: server.endpoint,
          relayed: true,
        ),
      );
    }
  }

  /// One sync over the peers route: post this device's presence, exchange with up
  /// to [kPeerDialCap] peers found on the local network, by the rendezvous or
  /// in this device's memory,
  /// then merge what arrived. The outcome of each exchange
  /// is in the report.
  Future<SyncReport> _syncPeer(SyncAdapter adapter) => _exclusive(() async {
    final server = _peerServer;
    final round = await exchangePresences([
      ...?server?.endpoints,
    ], relay: server?.relayToken);
    final outcomes = await dialPeers(
      round,
      adapter,
      ownEndpoint: server?.endpoint ?? '',
      remembered: Map.of(_requirePool.peerEndpoints),
      local: await _localEndpoints(),
    );
    // A member's exchange may have adopted the removal of this device, or a
    // member's delete: the pool is forgotten then, as a folder sync reports it.
    if (_pool == null) throw const DeviceRemovedException();
    final report = await _syncFolder(adapter);
    return report.withPeers(outcomes);
  });

  /// Serves one inbound connection. Its TLS handshake admits active members and
  /// the pool's kit, and runs first, under [kInboundHandshakeMax]. The exchange
  /// or the recovery then waits its turn in the peer queue, holding one of the
  /// server's [kInboundQueueMax] slots until it ends, so sockets that never
  /// complete a handshake cannot hold up members or this device's sync, and a
  /// flood of connections cannot queue without bound. Any failure closes the
  /// connection and is not thrown to the listener; it is reported on
  /// [PeerServer.sessions] instead.
  Future<void> _queueInbound(
    PeerServer server,
    PeerChannel channel,
    SyncAdapter adapter, {
    required String endpoint,
    bool relayed = false,
  }) async {
    // A relayed connection has no address of its own, so the relayed ones share
    // one bucket; the relay cannot be flooded past its cap either.
    final source = relayed || channel is! StreamPeerChannel
        ? kRelayedBucket
        : inboundBucket(channel.remoteAddress ?? '');
    final cap = source == kRelayedBucket
        ? kRelayedUnauthedMax
        : kInboundUnauthedPerSource;
    if (server._closed ||
        server._inbound >= kInboundQueueMax ||
        (server._unauthed[source] ?? 0) >= cap) {
      await closeQuietly(channel);
      return;
    }
    // The slot is held from the handshake until the body ends, queued or
    // running, so at most kInboundQueueMax connections hold this device's
    // inbound work at once.
    server._inbound++;
    server._unauthed.update(source, (n) => n + 1, ifAbsent: () => 1);
    try {
      final bounded = boundInbound(channel, kInboundHandshakeMax);
      final TlsSession tls;
      try {
        tls = await _acceptTls(bounded);
      } on Object catch (e) {
        await bounded.close().then((_) {}, onError: (Object _) {});
        server._report(PeerSessionEvent(error: e));
        return;
      } finally {
        _releaseUnauthed(server, source);
      }
      // The connection budget starts now, not when the body gets its turn, so a
      // body queued behind a local call cannot outlive it.
      bounded.reset(kPeerConnectionMax);
      String? member;
      try {
        await _exclusive(() async {
          // Closed while queued: the adapter is not called for this connection.
          if (server._closed) {
            await tls.close();
            return;
          }
          final id = _memberIdOf(_requirePool, tls.peerPublicKey);
          if (id == null) {
            await _serveRecovery(tls);
            return;
          }
          member = id;
          final before = _activeIds(_requirePool.chain);
          final report = await _answerMember(
            PeerSession(tls, peerKey: tls.peerPublicKey, peerDeviceId: id),
            adapter,
            endpoint: endpoint,
            relayed: relayed,
          );
          if (report == null) return;
          final after = _activeIds(_requirePool.chain);
          server._report(
            PeerSessionEvent(
              deviceId: id,
              report: report,
              membershipChanged:
                  !(before.containsAll(after) && after.containsAll(before)),
            ),
          );
        });
      } on Object catch (e) {
        await tls.close();
        server._report(PeerSessionEvent(deviceId: member, error: e));
      }
    } finally {
      server._inbound--;
    }
  }

  /// Ends one connection's unauthenticated hold on [source].
  void _releaseUnauthed(PeerServer server, String source) {
    final held = server._unauthed[source]!;
    if (held == 1) {
      server._unauthed.remove(source);
    } else {
      server._unauthed[source] = held - 1;
    }
  }
}

/// The lowest source port a punch may bind. Ephemeral ports are where the
/// system takes its own outbound sockets, so a punch picks from the same range.
const int kPunchPortMin = 49152;

/// How many ports the punch range spans, up to 65535.
const int kPunchPortSpan = 16384;

/// A peer's endpoint as the rendezvous saw it: the address and the port.
typedef _Endpoint = ({String host, int port});

/// The endpoint this side punches from: the source port it bound, and the
/// endpoint the rendezvous saw that port as.
typedef _Reflexive = ({int source, _Endpoint seen});

extension _PeerPunch on Kodsync {
  /// Upgrades a relayed session to a direct socket when the punch works. Both
  /// sides run it right after the relay handshake: each sends its reflexive
  /// endpoint, or nothing, then reads the other's, so the frames line up even
  /// when one side cannot punch. The endpoints travel inside the sealed session.
  /// Returns the session on the relay when no punch lands. Otherwise the punched
  /// session replaces it, after its own handshake with the same pool key.
  Future<PeerSession> _upgradeSession(PeerSession relay) async {
    final peer = relay.peerDeviceId;
    final last = _punchFailures[peer];
    final skipping =
        last != null && _clock().difference(last) < kPunchRetryAfter;
    final mine = skipping ? null : await _learnReflexive();
    await relay.send(_encodePunch(mine?.seen, skip: skipping));
    final frame = utf8.decode(await relay.receive(), allowMalformed: true);
    // Either side's skip ends the upgrade for both, so both sync on the relay.
    if (skipping || frame == _kPunchSkip) return relay;
    final theirs = _decodePunch(frame);
    if (mine == null || theirs == null) return relay;
    final channel = await _punchWindow(mine.source, theirs);
    if (channel == null) {
      _punchFailures[peer] = _clock();
      return relay;
    }
    try {
      // A simultaneous open sends the client's first flight at once, so an
      // acceptor that hears nothing for kPunchAttemptTimeout has reached a
      // listener that is not the peer, and gives the socket up.
      final initiator = _dev.id.compareTo(peer) < 0;
      // Until the peer is admitted the handshake has kPeerHandshakeMax, and an
      // acceptor's first flight is due within kPunchAttemptTimeout: a peer that
      // trickles bytes before it authenticates is cut off in time.
      final bounded = DeadlineChannel(
        initiator ? channel : FirstFlightChannel(channel, kPunchAttemptTimeout),
        kPeerHandshakeMax,
      );
      final punched = await openPeerSession(
        bounded,
        initiator: initiator,
        expectPeer: peer,
      );
      bounded.reset(kPeerConnectionMax);
      if (punched.peerDeviceId != peer) {
        await punched.close();
        _punchFailures[peer] = _clock();
        return relay;
      }
      await relay.close();
      _punchFailures.remove(peer);
      return punched;
    } on Object {
      await channel.close();
      _punchFailures[peer] = _clock();
      return relay;
    }
  }

  /// Posts a presence from a fresh source port and reads back the endpoint the
  /// rendezvous saw. A port the system will not bind is replaced once. Any other
  /// failure, or no observed port, means this side cannot punch.
  Future<_Reflexive?> _learnReflexive() async {
    final p = _requirePool;
    final server = _peerServer;
    final topic = await p.keys.rendezvousTopic();
    final presence = await sealPresence(
      keys: p.keys,
      topic: topic,
      deviceId: _dev.id,
      endpoints: [...?server?.endpoints],
      chainSeq: p.chain.head.seq,
      random: _random,
      relay: server?.relayToken,
    );
    for (var attempt = 0; attempt < 2; attempt++) {
      final source = kPunchPortMin + _random.nextInt(kPunchPortSpan);
      try {
        // The answer names the port this socket came from, which is the port
        // the punch dials from.
        final put = await SyncApi(
          p.server,
          client: ProfileHttpClient(
            anchorsPem: config.trustAnchorsPem,
            sourcePort: source,
            timeout: kPeerDirectTimeout,
            allowLoopback: _loopbackAllowedFor(p.server),
          ),
        ).putPresence(topic, presence);
        final host = put.observed;
        final port = put.observedPort;
        if (host == null || port == null || !isPunchTarget(host)) return null;
        return (source: source, seen: (host: host, port: port));
      } on Object {
        continue;
      }
    }
    return null;
  }

  /// Connects from the bound source port to the peer's endpoint until one
  /// simultaneous open lands or [kPunchWindow] runs out. Each attempt is short,
  /// so a refused or unanswered SYN frees the port for the next.
  Future<PeerChannel?> _punchWindow(int source, _Endpoint theirs) async {
    // Measured on a stopwatch: the injected clock carries protocol times and
    // need not move while sockets wait.
    final window = Stopwatch()..start();
    while (window.elapsed < kPunchWindow) {
      try {
        return await dialPeerFrom(theirs.host, theirs.port, source);
      } on Object {
        await Future<void>.delayed(kPunchEvery);
      }
    }
    return null;
  }
}

/// The frame that asks for no punch this time, from a side that failed one
/// recently. Either side sending it ends the punch for both.
const String _kPunchSkip = 'skip';

/// A punch frame: `host port` for the reflexive endpoint, empty for none, or
/// [_kPunchSkip].
Uint8List _encodePunch(_Endpoint? seen, {required bool skip}) =>
    Uint8List.fromList(
      utf8.encode(
        skip ? _kPunchSkip : (seen == null ? '' : '${seen.host} ${seen.port}'),
      ),
    );

/// The peer's endpoint from its punch frame, or null when it sent none or the
/// frame is not one.
_Endpoint? _decodePunch(String text) {
  if (text.isEmpty) return null;
  final parts = text.split(' ');
  if (parts.length != 2) return null;
  final port = int.tryParse(parts[1]);
  if (!isPunchTarget(parts[0]) || port == null || port < 1 || port > 65535) {
    return null;
  }
  return (host: parts[0], port: port);
}

/// The folder paths a kit session's snapshot carries: the feeds and the recovery
/// entries, which a joiner needs to read the chain. Epoch wraps never go to a
/// kit session; a joiner takes them over a member session (see [_fetchPeerWraps]).
const List<String> _snapshotRoots = ['feeds', 'recover'];

/// The first frame a joiner sends on a member session to ask for the epoch
/// wraps. A peer endpoint is text, so no endpoint frame is this single byte.
const int _tagWrapsFetch = 0x00;

/// The first byte of a member's blob fetch, sent in place of its endpoint. An
/// endpoint is `host:port` text, so it never starts with this byte.
const int _tagBlobFetch = 0x01;
const int _tagBlobChunk = 0x01;
const int _tagBlobEnd = 0x02;

/// Most chunks one blob fetch asks for: 64 MiB, so serving one holds the
/// member's own sync for seconds, not minutes.
const int kPeerBlobChunksMax = 16;

/// A blob fetch: `0x01 || u32be(n) || n * u32be(index) || blob id`.
Uint8List encodeBlobFetch(String blobId, List<int> indices) => cat([
  [_tagBlobFetch],
  u32(indices.length),
  for (final i in indices) u32(i),
  utf8.encode(blobId),
]);

/// The blob id and chunk indices of a fetch. Throws [PeerException] for a
/// fetch out of bounds; the id is checked where it names a path.
({String blobId, Set<int> indices}) decodeBlobFetch(Uint8List frame) {
  final data = ByteData.sublistView(frame);
  final n = frame.length >= 5 ? data.getUint32(1) : 0;
  if (n == 0 || n > kPeerBlobChunksMax || frame.length < 5 + 4 * n) {
    throw const PeerException('blob fetch out of bounds');
  }
  final indices = {for (var k = 0; k < n; k++) data.getUint32(5 + 4 * k)};
  if (indices.any((i) => i >= kBlobMaxChunks)) {
    throw const PeerException('blob fetch names a chunk past the cap');
  }
  return (
    blobId: utf8.decode(
      Uint8List.sublistView(frame, 5 + 4 * n),
      allowMalformed: true,
    ),
    indices: indices,
  );
}

/// The bytes the files under [roots] hold in [store].
Future<int> _heldBytes(FolderStore store, List<String> roots) async {
  var total = 0;
  for (final root in roots) {
    for (final path in await _filesUnder(store, root)) {
      total += (await store.read(path))?.length ?? 0;
    }
  }
  return total;
}

/// Every file under [dir], found by listing: a path with no children is a file.
Future<List<String>> _filesUnder(FolderStore store, String dir) async {
  final out = <String>[];
  for (final name in await store.list(dir)) {
    final path = '$dir/$name';
    if ((await store.list(path)).isEmpty) {
      out.add(path);
    } else {
      out.addAll(await _filesUnder(store, path));
    }
  }
  return out;
}

extension _PeerRecovery on Kodsync {
  /// Member: serves a joiner that recovers with the kit. Sends the pool's
  /// feeds and recovery entries, then takes the joiner's recover files, which
  /// hold its start and its complete. Nothing else goes to a kit session: the
  /// epoch wraps are served only to an active member (see [_answerMember]). The
  /// TLS handshake already proved the joiner holds the pool's kit key.
  Future<void> _serveRecovery(TlsSession tls) async {
    final p = _requirePool;
    if (!p.peer) throw const PeerException('only a peer pool serves recovery');
    final folder = _requireFolder;
    final session = PeerSession(tls, peerKey: tls.peerPublicKey);
    try {
      final view = await _readFolderView(folder, p.keys.poolId, peer: true);
      if (view.chain.kitSpent) {
        throw const PeerException('the kit is spent');
      }
      await _sendFiles(session, folder.store, _snapshotRoots);
      await _receiveFiles(session, folder.store, const [
        'recover',
      ], folder.limits);
      // Reading the folder again applies the received complete to this member's
      // chain, so the member session that follows admits the joiner.
      await _readFolderView(folder, p.keys.poolId, peer: true);
      // The ack tells the joiner its files are stored before it closes.
      await session.send(Uint8List.fromList([_tagOfferEnd]));
    } finally {
      await session.close();
    }
  }

  /// Member: answers an active member's session. Both sides send their endpoint
  /// first. A joiner that recovered asks for the epoch wraps with one byte
  /// instead of an endpoint, and gets them; any other session is an exchange,
  /// whose report is returned. The fetches return null.
  Future<PeerSyncReport?> _answerMember(
    PeerSession session,
    SyncAdapter adapter, {
    required String endpoint,
    required bool relayed,
  }) async {
    await session.send(Uint8List.fromList(utf8.encode(endpoint)));
    final first = await session.receive();
    if (first.isNotEmpty && first[0] == _tagBlobFetch) {
      try {
        await _serveBlobChunks(session, decodeBlobFetch(first));
      } finally {
        await session.close();
      }
      return null;
    }
    if (first.length == 1 && first[0] == _tagWrapsFetch) {
      try {
        await _sendFiles(session, _requireFolder.store, const [
          'wraps',
        ], recipient: session.peerDeviceId);
      } finally {
        await session.close();
      }
      return null;
    }
    return _exchangeOn(
      session,
      adapter,
      endpoint: endpoint,
      relayed: relayed,
      received: first,
    );
  }

  /// Member: sends the chunks of a fetch that this device holds, each as
  /// `0x01 || u32be(index) || sealed chunk`, then `0x02 || u32be(count)`. The
  /// chunks stay sealed: the fetching member opens them with the key its
  /// record carries.
  Future<void> _serveBlobChunks(
    PeerSession session,
    ({String blobId, Set<int> indices}) fetch,
  ) async {
    var sent = 0;
    for (final index in fetch.indices) {
      final sealed = await _heldBlobChunk(fetch.blobId, index);
      if (sealed == null) continue;
      await session.send(
        cat([
          [_tagBlobChunk],
          u32(index),
          sealed,
        ]),
      );
      sent++;
    }
    await session.send(
      cat([
        [_tagBlobEnd],
        u32(sent),
      ]),
    );
  }

  /// Fetches from the pool's members the chunks of [ref] from [from] on that
  /// this device lacks, at most [kPeerBlobChunksMax] of them. Members are
  /// dialed as a sync dials them, until the chunks are in. A member that
  /// fails, or sends a chunk that does not open, is left for the next.
  Future<void> _fetchPeerBlob(BlobRef ref, int from, int count) =>
      _exclusive(() async {
        final dir = _folderBlobDir(ref.id);
        final held = _chunkIndices([
          ...await _requireFolder.store.list(dir),
          ...await _replica.list(dir),
        ]);
        final wanted = [
          for (var i = from; i < count; i++)
            if (!held.contains(i)) i,
        ].take(kPeerBlobChunksMax).toList();
        final server = _peerServer;
        final round = await exchangePresences([
          ...?server?.endpoints,
        ], relay: server?.relayToken);
        for (final peer in _peerTargets(round, _requirePool.peerEndpoints)) {
          if (wanted.isEmpty) return;
          try {
            await _withPeer(
              peer.id,
              peer.endpoints,
              peer.relay,
              (session, {dialed, relayed = false}) =>
                  fetchBlobChunks(session, ref, wanted),
            );
          } on Object {
            // This member is out of reach or misbehaved; the next may serve.
          }
        }
      });

  /// Joiner: dials each endpoint in turn, proves the kit, and takes the
  /// member's snapshot into [folder]. With [push], it then sends the recover
  /// files too. Throws when no endpoint completes.
  Future<void> _fetchRecoverySnapshot(
    SignKey kitKey,
    String poolId,
    List<String> endpoints,
    FolderMode folder, {
    bool push = false,
  }) async {
    final kitIdentity = TlsIdentity.fromSeed(kitKey.seed);
    // The last endpoint's failure decides the error: an integrity refusal is
    // what the caller must see, not a silent "no member answers".
    Object? failure;
    try {
      for (final e in endpoints) {
        try {
          final (host, port) = _splitEndpoint(e);
          final tls = await dialKitTls(
            await dialPeer(host, port, allowLoopback: _loopbackPeers),
            identity: kitIdentity,
          );
          final session = PeerSession(tls, peerKey: tls.peerPublicKey);
          try {
            // The snapshot is staged in memory and reaches the folder only once
            // the responder is shown to be a member of the chain it carries, so a
            // fake responder leaves the folder, and the next endpoint, untouched.
            final staged = MemoryFolderStore();
            // What the folder already holds under recover/ counts against the
            // budget, so snapshots across syncs cannot grow it without limit.
            final held = await _heldBytes(folder.store, const ['recover']);
            await _receiveFiles(
              session,
              staged,
              _snapshotRoots,
              FolderLimits(
                filesPerFeed: folder.limits.filesPerFeed,
                filesPerSync: folder.limits.filesPerSync,
                bytesPerSync: min(
                  folder.limits.bytesPerSync,
                  max(0, kPeerRecoveryBytesMax - held),
                ),
              ),
              // The responder is checked against the chain in feeds/, the one
              // root that must be staged to check it. Its recover/ files are
              // stored only after that, so a non-member stages no more than feeds.
              verify: () => _checkResponder(
                session,
                FolderMode(
                  store: staged,
                  archive: folder.archive,
                  limits: folder.limits,
                ),
                poolId,
                kitKey,
              ),
            );
            for (final entry in staged.files.entries) {
              await _putOnce(folder.store, entry.key, entry.value);
            }
            if (push) {
              await _sendFiles(session, folder.store, const ['recover']);
              await session.receive();
            } else {
              await session.send(Uint8List.fromList([_tagOfferEnd]));
            }
          } finally {
            await session.close();
          }
          return;
        } on Object catch (e) {
          failure = e;
        }
      }
    } finally {
      kitIdentity.close();
    }
    if (failure is IntegrityException) throw failure;
    throw const KodsyncException(
      'no member of the peer pool answers',
      code: 'no_member_answers',
    );
  }

  /// Joiner: accepts the member only when its TLS key is an active member's in
  /// the chain the snapshot carries. That chain must be this pool's kit, so the
  /// recover files go to no other device.
  Future<void> _checkResponder(
    PeerSession session,
    FolderMode folder,
    String poolId,
    SignKey kitKey,
  ) async {
    final view = await _readFolderView(folder, poolId, peer: true);
    _checkKit(view, kitKey);
    for (final member in view.chain.members.values) {
      if (member.active &&
          constantTimeEquals(member.signPub, session.peerKey)) {
        return;
      }
    }
    throw const IntegrityException(
      'the member is not active in the chain of the pool',
    );
  }

  /// Sends every file under [roots], then the end frame. With [recipient], only
  /// the wraps addressed to that device or to a kit go out.
  Future<void> _sendFiles(
    PeerSession session,
    FolderStore store,
    List<String> roots, {
    String? recipient,
  }) async {
    for (final root in roots) {
      for (final path in await _filesUnder(store, root)) {
        if (recipient != null && !_isWrapFor(path, recipient)) continue;
        final bytes = await store.read(path);
        if (bytes == null) continue;
        await session.send(
          cat([
            [_tagOfferFile],
            lp(utf8.encode(path)),
            bytes,
          ]),
        );
      }
    }
    await session.send(Uint8List.fromList([_tagOfferEnd]));
  }

  /// Writes the files a session sends under [roots], until its end frame. A
  /// path outside [roots] refuses the session, and so does a session over the
  /// file count, the byte budget or the per-file cap of [limits]: the peer is
  /// not trusted to stop by itself.
  ///
  /// [verify] runs once, before the first file under a root after the first, or
  /// before the end frame when there is none. Files under the first root are
  /// all it has seen by then, so a check on them can refuse the peer before the
  /// later roots are stored.
  Future<void> _receiveFiles(
    PeerSession session,
    FolderStore store,
    List<String> roots,
    FolderLimits limits, {
    Future<void> Function()? verify,
  }) async {
    final budget = _FileBudget(limits);
    var verified = verify == null;
    while (true) {
      final frame = await session.receive();
      if (frame.isEmpty) throw const PeerException('empty recovery frame');
      if (frame[0] == _tagOfferEnd) {
        if (!verified) await verify!();
        return;
      }
      if (frame[0] != _tagOfferFile) {
        throw const PeerException('unknown recovery frame');
      }
      final file = _readFileFrame(
        Uint8List.sublistView(frame, 1),
        roots,
        budget,
      );
      if (!verified && !file.path.startsWith('${roots.first}/')) {
        await verify!();
        verified = true;
      }
      await _putOnce(store, file.path, file.content);
    }
  }
}

/// What a peer has sent so far in one transfer, against [limits].
class _FileBudget {
  _FileBudget(this.limits);

  final FolderLimits limits;
  int files = 0;
  int bytes = 0;
}

/// The path and content of one file frame. The path must sit under one of
/// [roots] and pass the folder rules, and the file must keep the transfer in
/// [budget]: a peer that sends more is refused before it fills memory.
({String path, Uint8List content}) _readFileFrame(
  Uint8List body,
  List<String> roots,
  _FileBudget budget,
) {
  if (body.length < 2) throw const PeerException('file frame is malformed');
  final nameLen = ByteData.sublistView(body, 0, 2).getUint16(0);
  if (2 + nameLen > body.length) {
    throw const PeerException('file frame is malformed');
  }
  final String path;
  try {
    path = utf8.decode(body.sublist(2, 2 + nameLen));
  } on FormatException {
    throw const PeerException('file name is not UTF-8');
  }
  if (!roots.any((r) => path.startsWith('$r/'))) {
    throw const PeerException('file outside its roots');
  }
  checkFolderPath(path);
  final content = body.sublist(2 + nameLen);
  budget.files++;
  budget.bytes += content.length;
  if (budget.files > budget.limits.filesPerSync ||
      budget.bytes > budget.limits.bytesPerSync ||
      content.length > kMaxFileBytes) {
    throw const PeerException('files over their limits');
  }
  return (path: path, content: content);
}

extension _PeerRecoveryPaths on Kodsync {
  /// The recovery presences members posted under the kit's topic.
  Future<List<RecoveryPresence>> _recoveryPresencesOf(
    Uint8List kitId,
    String poolId,
    Uri server,
  ) async {
    final topic = await _recoveryTopicOf(kitId, poolId);
    final entries = await _apiFor(server).listPresences(topic);
    return openRecoveryPresences(
      kitId: kitId,
      app: config.appId,
      poolId: poolId,
      topic: topic,
      presences: [for (final e in entries) e.presence],
    );
  }

  /// The members' endpoints under the kit's recovery topic.
  Future<List<String>> _recoveryEndpointsOf(
    _KitKeyRecord kit,
    String poolId,
    Uri server,
  ) async => {
    for (final p in await _recoveryPresencesOf(kit.kitId, poolId, server))
      ...p.endpoints.where(_dialable),
  }.toList();

  /// The kit of [words], found from the kit package the members carry in their
  /// recovery presences. The words name the kit id, which names the topic. A
  /// package that does not open under the words is another kit's.
  Future<_KitKeyRecord> _peerKit(
    String words,
    String poolId,
    Uri server,
  ) async {
    final entropy = await _entropyOf(words);
    final kitId = await kitIdOf(entropy);
    for (final presence in await _recoveryPresencesOf(kitId, poolId, server)) {
      final package = presence.package;
      if (package == null) continue;
      try {
        return await _openKit(entropy, package);
      } on WrongRecoveryWordsException {
        continue;
      }
    }
    throw const WrongRecoveryWordsException();
  }

  Future<Uint8List> _recoveryTopicOf(Uint8List kitId, String poolId) =>
      recoveryTopic(kitId: kitId, app: config.appId, poolId: poolId);

  /// Joiner: refuses a snapshot whose chain is not this pool's kit.
  void _checkKit(FeedView view, SignKey kitKey) {
    final kitSignPub = view.chain.kitSignPub ?? Uint8List(0);
    if (!constantTimeEquals(kitSignPub, kitKey.publicKey)) {
      throw const IntegrityException("the chain is not this pool's");
    }
  }

  /// Joiner: takes the members' snapshot, writes the kit's recover-start and
  /// pushes it to the members. Only a member's countersign can complete it.
  Future<RecoveryAttempt> _startPeerRecovery(
    FolderMode folder,
    Uri server,
    String poolId,
    _KitKeyRecord kit,
  ) async {
    final endpoints = await _recoveryEndpointsOf(kit, poolId, server);
    await _fetchRecoverySnapshot(kit.sign, poolId, endpoints, folder);
    final view = await _readFolderView(folder, poolId, peer: true);
    _checkKit(view, kit.sign);
    final entry = await _recoverStartFor(view, poolId, kit);
    await publishRecoverStart(folder.store, entry);
    await _fetchRecoverySnapshot(
      kit.sign,
      poolId,
      endpoints,
      folder,
      push: true,
    );
    final started = DateTime.fromMillisecondsSinceEpoch(_nowMs);
    return RecoveryAttempt(
      deviceId: _dev.id,
      client: config.client,
      platform: config.platform,
      startedAt: started,
      completesAt: started.add(kRecoveryMinWait),
    );
  }

  /// Joiner: completes the recovery with a member's countersign, then takes the
  /// epoch wraps from an active member. Each step is safe to repeat: a retry
  /// after a dropped session finds the complete already written and pushes it
  /// again, then asks the members for the wraps.
  Future<PoolMembership> _completePeerRecovery(
    String poolId,
    _KitKeyRecord kit,
    SyncAdapter adapter,
    FolderMode folder,
    Uri server,
  ) async {
    final endpoints = await _recoveryEndpointsOf(kit, poolId, server);
    var view = await _readFolderView(folder, poolId, peer: true);
    if (!view.chain.isActive(_dev.id)) {
      await _fetchRecoverySnapshot(kit.sign, poolId, endpoints, folder);
      view = await _readFolderView(folder, poolId, peer: true);
      _checkKit(view, kit.sign);
      await _writeRecoveryComplete(poolId, kit, folder, peer: true);
    }
    // A member that has not applied the complete yet takes it from this push.
    // A push that no member takes, a timeout under load for one, is tried
    // again here, so the wraps fetch below does not fail on that alone.
    for (var attempt = 1; attempt <= kRecoveryPushTries; attempt++) {
      try {
        await _fetchRecoverySnapshot(
          kit.sign,
          poolId,
          endpoints,
          folder,
          push: true,
        );
        break;
      } on KodsyncException catch (e) {
        // A member that is unreachable or refuses the kit is not fatal: the wraps
        // fetch decides whether the recovery can finish now. An integrity failure
        // is a responder whose chain fails its check, and it reaches the caller.
        if (e is IntegrityException ||
            (e is! PeerException && e.code != 'no_member_answers')) {
          rethrow;
        }
      }
    }
    view = await _readFolderView(folder, poolId, peer: true);
    await _fetchPeerWraps(folder, view, endpoints);
    return _openRecoveredFolder(
      poolId,
      kit,
      adapter,
      folder,
      server: server,
      peer: true,
      routes: const [PoolRoute.peers()],
    );
  }

  /// Joiner: takes the epoch wraps from the first active member that answers
  /// over a session as this device. A member that has not applied the complete
  /// refuses the session, so it sends nothing; the caller retries later.
  Future<void> _fetchPeerWraps(
    FolderMode folder,
    FeedView view,
    List<String> endpoints,
  ) async {
    for (final endpoint in endpoints) {
      final (host, port) = _splitEndpoint(endpoint);
      for (final member in view.chain.members.values) {
        if (!member.active || member.id == _dev.id) continue;
        try {
          final tls = await dialMemberTls(
            await dialPeer(host, port, allowLoopback: _loopbackPeers),
            memberKey: member.signPub,
            identity: _deviceTls,
          );
          final session = PeerSession(
            tls,
            peerKey: tls.peerPublicKey,
            peerDeviceId: member.id,
          );
          try {
            await session.receive();
            await session.send(Uint8List.fromList([_tagWrapsFetch]));
            await _receiveFiles(session, folder.store, const [
              'wraps',
            ], folder.limits);
          } finally {
            await session.close();
          }
          return;
        } on Object {
          continue;
        }
      }
    }
    throw const KodsyncException(
      'no member has applied the recovery yet; retry later',
      code: 'recovery_waiting',
    );
  }
}

extension _PeerLocal on Kodsync {
  /// Advertises [port] under [name] on the local network. Returns the name, or
  /// null when there is no discovery or it failed: the other routes still
  /// carry the device.
  Future<String?> _advertiseLocal(String name, int port) async {
    final discovery = _localDiscovery;
    if (discovery == null) return null;
    try {
      await discovery.advertise(name, port);
      return name;
    } on Object {
      return null;
    }
  }

  Future<void> _withdrawLocal(String? name) async {
    if (name == null) return;
    try {
      await _localDiscovery?.withdraw(name);
    } on Object {
      // The advert ends with the app anyway.
    }
  }

  /// What the local network advertises now, or nothing without discovery or
  /// when the browse fails.
  Future<Map<String, List<String>>> _browseLocal() async {
    final discovery = _localDiscovery;
    if (discovery == null) return const {};
    try {
      return await discovery.browse(kLocalBrowseWait);
    } on Object {
      return const {};
    }
  }

  /// The endpoints each other active member advertises on the local network,
  /// by device id. Empty without discovery or when the browse fails.
  Future<Map<String, List<String>>> _localEndpoints() async {
    final seen = await _browseLocal();
    if (seen.isEmpty) return const {};
    final p = _requirePool;
    final topic = await p.keys.rendezvousTopic();
    final out = <String, List<String>>{};
    for (final e in p.chain.devices.entries) {
      if (!e.value.active || e.key == _dev.id) continue;
      final local = seen[await localMemberName(topic, e.key)];
      if (local != null) out[e.key] = local;
    }
    return out;
  }
}
