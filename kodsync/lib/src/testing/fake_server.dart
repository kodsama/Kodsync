// Test double: the fake server and adapter that apps and this package's tests
// drive. Its lines are the double itself, not behaviour under test.
// coverage:ignore-file

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import '../chain.dart';
import '../cms.dart';
import '../codec.dart';
import '../config.dart' show originOf;
import '../crypto.dart';
import '../feed.dart';

typedef J = Map<String, Object?>;

/// A device the fake lets write, as the chain in the pool's feeds names it.
class FakeDevice {
  FakeDevice(this.id, this.signPub, this.boxPub, this.status);

  final String id;
  Uint8List signPub;
  Uint8List boxPub;

  /// `active`, `invited` (named by an add, not signed in yet), `recovering`
  /// or `removed`.
  String status;
}

/// One stored file: the bytes and the fake's write time.
typedef FakeFile = ({Uint8List bytes, int writtenMs});

/// A feed pool the fake stores files for.
class FakePool {
  FakePool(this.id, this.app, this.protocol);

  final String id;
  final String app;
  final int protocol;

  /// Every device the chain in the feeds has named, by id. The pool's kit
  /// signs in as [kKitDevice].
  final Map<String, FakeDevice> devices = {};

  /// The pool's files by path.
  final Map<String, FakeFile> files = {};

  /// Recovery kit packages, by kit id.
  final Map<String, Uint8List> kits = {};

  /// The entry that removed each device, as the feeds carried it.
  final Map<String, Uint8List> removals = {};

  /// Set by an active member's delete entry. Like the server, the pool then
  /// stores nothing new and applies no later entry.
  bool deleted = false;

  int get bytes => files.values.fold(0, (n, f) => n + f.bytes.length);
}

/// An offer's mailbox: its sealed files by name and the owner's token hash.
class FakeOffer {
  FakeOffer(this.owner, this.expiresAt);

  final String owner;
  final int expiresAt;
  final Map<String, Uint8List> files = {};
}

/// A small in-memory Kodsync server, enough to drive the client through
/// every flow. It gives the refusals the Rust server gives on the routes it
/// serves. It is not the reference: the end-to-end suite covers the real
/// server.
///
/// Use [client] as the `httpClient` of each `Kodsync` and any https server
/// URL, such as `https://sync.test`. The host in the URL is ignored.
///
/// The knobs an app test may set:
/// - [entitlementFor]: the pool-creation gate. Creation needs the entitlement
///   it returns for the pool id.
/// - [intercept]: answers a request before the fake does, when it returns
///   non-null.
/// - [relay]: advertises the relay in `/v1/meta`. The relay is not served.
/// - [observedAddress]: the `observed` address a rendezvous post gets back.
/// - [advanceClock]: moves the fake clock forward, which file write times
///   and so recovery waits read.
/// - [expireTokensNext]: makes the next pool request answer `token_invalid`
///   once, so a test can check re-signing.
///
/// The inspection members are [pools], [offers], [requests] and
/// [presenceSizes].
class FakeServer {
  static const int _poolBytes = 256 * 1024 * 1024;
  static const int _fileBytes = 8 * 1024 * 1024;
  static const int _offerSeconds = 15 * 60;
  static const _roots = {
    'feeds',
    'wraps',
    'recover',
    'offers',
    'clock',
    'blobs',
  };
  static const _offerNames = {'hello', 'answer', 'reveal', 'welcome'};

  /// Every pool the server holds, by id.
  final Map<String, FakePool> pools = {};

  /// When set, pool creation needs `entitlement` equal to its result.
  String Function(String poolId)? entitlementFor;

  /// Answers a request before the fake does, when it returns non-null.
  http.Response? Function(http.Request r)? intercept;

  /// Offer mailboxes, by offer id. An expired one stays until its id is
  /// posted again.
  final Map<String, FakeOffer> offers = {};

  /// Whether `/v1/meta` advertises the relay. The relay is not served here.
  bool relay = false;

  /// The address a rendezvous post is answered with as `observed`. Null
  /// answers no address.
  String? observedAddress = '192.0.2.1';

  final Map<String, List<({Uint8List presence, int expiresAt})>> _presences =
      {};

  /// The byte length of each live presence, by topic. Expired presences are
  /// not listed.
  Map<String, List<int>> get presenceSizes => {
    for (final e in _presences.entries)
      e.key: [
        for (final p in e.value)
          if (p.expiresAt > _now()) p.presence.length,
      ],
  };

  /// Moves the fake's clock forward by [by], as if that much time had passed
  /// on the server.
  void advanceClock(Duration by) => _skew += by;
  Duration _skew = Duration.zero;

  /// The challenges issued and not yet spent by a signature.
  final Set<String> challenges = {};
  final Map<String, ({String pool, String device})> _tokens = {};
  final Random _rand = Random(42);

  /// How many requests the fake has answered, refused ones included.
  int requests = 0;

  /// When set, the next request to a pool answers `token_invalid` once and
  /// the token is dropped, so a test can check that a client signs in again.
  bool expireTokensNext = false;

  /// The HTTP client to pass to `Kodsync` in place of the network client.
  /// Requests to any host reach the fake.
  late final http.Client client = MockClient(_handle);

  int _now() => DateTime.now().add(_skew).millisecondsSinceEpoch ~/ 1000;
  int _nowMs() => DateTime.now().add(_skew).millisecondsSinceEpoch;

  String _token() => b64u(randomBytes(_rand, 64));

  http.Response _json(int status, Object? body) => http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );

  http.Response _err(int status, String code, [J extra = const {}]) =>
      _json(status, {
        'error': {'code': code, 'message': code, ...extra},
      });

  /// The `device_removed` answer, carrying the removal entry the fake holds.
  http.Response _removed(FakePool pool, String deviceId) {
    final raw = pool.removals[deviceId];
    return _err(410, 'device_removed', {if (raw != null) 'removal': b64u(raw)});
  }

  http.Response _meta() => _json(200, {
    'server': 'kodsync',
    'api': 1,
    'protocol': {
      'min': kProtocolVersion,
      'max': kProtocolVersion,
      'recommended': kProtocolVersion,
    },
    if (relay) 'relay': true,
  });

  /// Rendezvous: a topic is 32 bytes, a presence 1 to 1024 sealed bytes. A
  /// post answers the observed address.
  Future<http.Response> _rendezvous(String method, String topic, J body) async {
    final List<int> topicBytes;
    try {
      topicBytes = unb64u(topic);
    } on FormatException {
      return _err(400, 'invalid_topic');
    }
    if (topicBytes.length != 32) return _err(400, 'invalid_topic');
    final now = _now();
    final live = _presences.putIfAbsent(topic, () => []);
    live.removeWhere((p) => p.expiresAt <= now);
    if (method == 'GET') {
      final sorted = [...live]
        ..sort((a, b) => a.expiresAt.compareTo(b.expiresAt));
      return _json(200, {
        'presences': [
          for (final p in sorted)
            {'presence': b64u(p.presence), 'expiresAt': p.expiresAt},
        ],
      });
    }
    if (method != 'PUT') return _err(405, 'method_not_allowed');
    final Uint8List presence;
    try {
      presence = unb64u(body['presence']! as String);
    } on Object {
      return _err(400, 'invalid_presence');
    }
    if (presence.isEmpty || presence.length > 1024) {
      return _err(400, 'invalid_presence');
    }
    final expiresAt = now + 120;
    live.add((presence: presence, expiresAt: expiresAt));
    return _json(201, {'expiresAt': expiresAt, 'observed': observedAddress});
  }

  Future<http.Response> _handle(http.Request r) async {
    requests++;
    final injected = intercept?.call(r);
    if (injected != null) return injected;
    final path = r.url.path;
    final method = r.method;
    RegExpMatch? m(String pattern) => RegExp('^$pattern\$').firstMatch(path);
    J body() =>
        r.bodyBytes.isEmpty ? <String, Object?>{} : jsonDecode(r.body) as J;

    if (method == 'POST' && path == '/v1/challenges') {
      final c = _token();
      challenges.add(c);
      return _json(201, {'challenge': c, 'expiresAt': _now() + 60});
    }
    if (method == 'GET' && path == '/v1/meta') return _meta();
    if (method == 'GET' && path == '/healthz') return http.Response('ok', 200);
    final rendezvous = m('/v1/rendezvous/([^/]+)');
    if (rendezvous != null) return _rendezvous(method, rendezvous[1]!, body());
    if (method == 'POST' && path == '/v1/feed-pools') {
      return _createPool(body(), originOf(r.url));
    }
    if (method == 'POST' && path == '/v1/sessions') {
      return _session(body(), originOf(r.url));
    }
    final kit = m('/v1/kits/([^/]+)');
    if (kit != null && method == 'GET') return _getKit(kit[1]!);
    final offer = m('/v1/offers/([^/]+)/([^/]+)');
    if (offer != null) return _offerFile(r, offer[1]!, offer[2]!);
    final offerAll = m('/v1/offers/([^/]+)');
    if (offerAll != null && method == 'DELETE') {
      final owner = _ownerOf(r);
      if (offers[offerAll[1]!]?.owner == owner) offers.remove(offerAll[1]!);
      return http.Response('', 204);
    }
    final list = m('/v1/pools/([^/]+)/files');
    final file = m('/v1/pools/([^/]+)/files/(.+)');
    final poolId = (list ?? file)?[1];
    if (poolId == null) return _err(404, 'not_found');
    final pool = pools[poolId];
    final token = r.headers['Authorization']?.substring(7);
    final who = token == null ? null : _tokens[token];
    if (who == null || who.pool != poolId) return _err(401, 'token_invalid');
    if (expireTokensNext) {
      expireTokensNext = false;
      _tokens.remove(token);
      return _err(401, 'token_invalid');
    }
    if (pool == null) return _err(404, 'pool_not_found');
    final device = pool.devices[who.device];
    if (device == null || device.status == 'removed') {
      return _removed(pool, who.device);
    }
    if (list != null && method == 'GET') {
      final dir = r.url.queryParameters['dir'] ?? '';
      if (!_safePath(dir)) return _err(400, 'invalid_request');
      final prefix = '$dir/';
      final names = <String>{
        for (final p in pool.files.keys)
          if (p.startsWith(prefix)) p.substring(prefix.length).split('/').first,
      }.toList()..sort();
      return _json(200, {'names': names});
    }
    final filePath = file![2]!;
    if (!_safePath(filePath)) return _err(400, 'invalid_request');
    final root = filePath.split('/').first;
    switch (method) {
      case 'GET':
        final f = pool.files[filePath];
        if (f == null) return _err(404, 'not_found');
        return http.Response.bytes(
          f.bytes,
          200,
          headers: {
            'content-type': 'application/octet-stream',
            'x-kodsync-written-ms': '${f.writtenMs}',
          },
        );
      case 'PUT':
        if (pool.deleted) return _err(410, 'pool_deleted');
        if (device.id == kKitDevice && root != 'recover' && root != 'clock') {
          return _err(403, 'not_permitted');
        }
        if (r.bodyBytes.length > _fileBytes) return _err(413, 'file_too_large');
        if (pool.files.containsKey(filePath)) return _err(409, 'file_exists');
        if (root == 'feeds') {
          final refused = await _checkSegment(pool, filePath, r.bodyBytes);
          if (refused != null) return refused;
        }
        if (root == 'recover' &&
            (filePath.endsWith('.start') || filePath.endsWith('.complete'))) {
          await _apply(pool, r.bodyBytes);
        }
        if (pool.bytes + r.bodyBytes.length > _poolBytes) {
          return _err(507, 'quota_exceeded');
        }
        pool.files[filePath] = (bytes: r.bodyBytes, writtenMs: _nowMs());
        return http.Response('', 201);
      case 'DELETE':
        // Any live member may delete another device's feed, since a pool delete
        // by any member needs it. Only the recovery kit is kept out.
        if (device.id == kKitDevice && root != 'clock') {
          return _err(403, 'not_permitted');
        }
        pool.files.removeWhere(
          (k, _) => k == filePath || k.startsWith('$filePath/'),
        );
        return http.Response('', 204);
    }
    return _err(405, 'method_not_allowed');
  }

  static bool _safePath(String path) {
    final parts = path.split('/');
    if (parts.length > 6 || !_roots.contains(parts.first)) return false;
    return parts.every(
      (p) =>
          p.isNotEmpty &&
          p != '.' &&
          p != '..' &&
          RegExp(r'^[A-Za-z0-9._-]+$').hasMatch(p),
    );
  }

  /// The token the device that posted an offer's hello holds; only it
  /// removes the offer.
  String? _ownerOf(http.Request r) => r.headers['Authorization']?.substring(7);

  Future<http.Response> _offerFile(
    http.Request r,
    String offerId,
    String name,
  ) async {
    if (!_offerNames.contains(name)) return _err(404, 'not_found');
    final held = offers[offerId];
    final live = held != null && held.expiresAt > _now();
    if (r.method == 'GET') {
      if (!live) return _err(410, 'offer_gone');
      final bytes = held.files[name];
      if (bytes == null) return _err(404, 'not_found');
      return http.Response.bytes(
        bytes,
        200,
        headers: {'content-type': 'application/octet-stream'},
      );
    }
    if (r.method != 'PUT') return _err(405, 'method_not_allowed');
    if (name == 'hello') {
      final owner = _ownerOf(r);
      if (owner == null) return _err(401, 'token_invalid');
      if (live) return http.Response('', 409);
      offers[offerId] = FakeOffer(owner, _now() + _offerSeconds)
        ..files['hello'] = r.bodyBytes;
      return http.Response('', 201);
    }
    if (!live) return _err(410, 'offer_gone');
    if (held.files.containsKey(name)) return http.Response('', 409);
    held.files[name] = r.bodyBytes;
    return http.Response('', 201);
  }

  http.Response _getKit(String kitId) {
    for (final pool in pools.values) {
      final package = pool.kits[kitId];
      if (package != null) return _json(200, {'package': b64u(package)});
    }
    return _err(404, 'kit_not_found');
  }

  Future<bool> _verify(
    J body,
    FakePool pool,
    String deviceId,
    Uint8List key,
    String origin, {
    String purpose = 'session',
  }) {
    final c = body['challenge']! as String;
    if (!challenges.remove(c)) return Future.value(false);
    return wireVerifies(
      key,
      challengeMessage(
        purpose: purpose,
        app: pool.app,
        challenge: c,
        poolId: pool.id,
        deviceId: deviceId,
        origin: origin,
      ),
      unb64u(body['signature']! as String),
    );
  }

  J _issue(String pool, String device) {
    final t = _token();
    _tokens[t] = (pool: pool, device: device);
    return {'token': t, 'expiresAt': _now() + 3600};
  }

  Future<http.Response> _session(J body, String origin) async {
    final pool = pools[body['poolId']];
    final d = pool?.devices[body['deviceId']];
    if (pool == null || d == null) return _err(401, 'signature_invalid');
    if (!await _verify(body, pool, d.id, d.signPub, origin)) {
      return _err(401, 'signature_invalid');
    }
    if (d.status == 'removed') return _removed(pool, d.id);
    if (d.status == 'recovering') return _err(401, 'signature_invalid');
    d.status = 'active';
    return _json(200, {
      'session': _issue(pool.id, d.id),
      'status': 'active',
      'poolProtocol': pool.protocol,
    });
  }

  Future<http.Response> _createPool(J body, String origin) async {
    final poolId = body['poolId']! as String;
    if (pools.containsKey(poolId)) return _err(409, 'pool_exists');
    final gate = entitlementFor;
    if (gate != null && body['entitlement'] != gate(poolId)) {
      return _err(403, 'entitlement_required');
    }
    final ChainEntry genesis;
    final ChainBody g;
    try {
      genesis = ChainEntry.parse(unb64u(body['chain']! as String));
      g = ChainBody.parse(genesis.kind, genesis.payload);
    } on FormatException {
      return _err(400, 'invalid_entry');
    }
    final app = body['app']! as String;
    if (genesis.kind != ChainKind.genesis ||
        !await genesis.verify(
          app: app,
          poolId: poolId,
          actorSignPub: g.signPub!,
        )) {
      return _err(400, 'invalid_entry');
    }
    final device = body['device']! as J;
    final pool = FakePool(poolId, app, body['protocol']! as int)
      ..kits[b64u(g.kitId!)] = g.kitPackage!;
    pool.devices[g.deviceId!] = FakeDevice(
      g.deviceId!,
      g.signPub!,
      g.boxPub!,
      g.deviceId == device['id'] ? 'active' : 'invited',
    );
    pool.devices[kKitDevice] = FakeDevice(
      kKitDevice,
      g.kitSignPub!,
      g.kitBoxPub!,
      'active',
    );
    for (final e in (body['entries'] as List<Object?>?) ?? const []) {
      await _apply(pool, unb64u(e! as String));
    }
    // Only a device the chain admits registers the pool, as on the server.
    final registrant = device['id']! as String;
    final known = pool.devices[registrant];
    if (known == null ||
        !(known.status == 'invited' || known.status == 'active') ||
        b64u(known.signPub) != device['signPub'] ||
        b64u(known.boxPub) != device['boxPub']) {
      return _err(403, 'device_not_member');
    }
    if (!await _verify(
      body,
      pool,
      registrant,
      known.signPub,
      origin,
      purpose: 'create-pool',
    )) {
      return _err(401, 'signature_invalid');
    }
    known.status = 'active';
    pools[poolId] = pool;
    return _json(201, {'session': _issue(poolId, registrant)});
  }

  /// A segment goes into the feed of the device that signed it, and its chain
  /// entries update which devices may write, as the server does.
  Future<http.Response?> _checkSegment(
    FakePool pool,
    String path,
    Uint8List bytes,
  ) async {
    final parts = path.split('/');
    if (parts.length != 3 || parts[1] == kKitDevice) {
      return _err(403, 'not_permitted');
    }
    final writer = pool.devices[parts[1]];
    if (writer == null || writer.status == 'removed') {
      return _err(403, 'not_permitted');
    }
    final Segment segment;
    try {
      segment = Segment.parse(bytes);
    } on FormatException {
      return _err(400, 'invalid_request');
    }
    if (segment.app != pool.app ||
        segment.poolId != pool.id ||
        segment.deviceId != writer.id ||
        '${segment.seq}.seg' != parts[2] ||
        !await segment.verify(writer.signPub)) {
      return _err(400, 'invalid_request');
    }
    for (final e in segment.entries) {
      if (e.kind == FeedKind.chain) await _apply(pool, e.bytes);
    }
    return null;
  }

  Future<void> _apply(FakePool pool, Uint8List raw) async {
    final ChainEntry entry;
    final ChainBody body;
    try {
      entry = ChainEntry.parse(raw);
      body = ChainBody.parse(entry.kind, entry.payload);
    } on FormatException {
      return;
    }
    // The kit's row holds the kit key, but the kit acts only as kKitActor.
    if (pool.deleted || entry.actor == kKitDevice) return;
    final actor = entry.actor == kKitActor
        ? pool.devices[kKitDevice]
        : pool.devices[entry.actor];
    if (actor == null ||
        !(actor.status == 'active' || actor.status == 'invited')) {
      return;
    }
    // The chain's authority rules: the kit only starts and completes recoveries.
    // Every other entry is any active member's. A removal names a live device,
    // and the kit's own row is never removed.
    final kit = entry.actor == kKitActor;
    final recovering =
        entry.kind == ChainKind.recoverStart ||
        entry.kind == ChainKind.recoverComplete;
    if (kit && !recovering) return;
    // An invited device has not signed in, so it cannot end the pool.
    if (entry.kind == ChainKind.delete && actor.status != 'active') return;
    if (entry.kind == ChainKind.remove) {
      final target = pool.devices[body.deviceId!];
      if (target == null ||
          target.status == 'removed' ||
          body.deviceId == kKitDevice) {
        return;
      }
    }
    if (!await entry.verify(
      app: pool.app,
      poolId: pool.id,
      actorSignPub: actor.signPub,
    )) {
      return;
    }
    switch (entry.kind) {
      case ChainKind.add:
      case ChainKind.recoverStart:
        pool.devices.putIfAbsent(
          body.deviceId!,
          () => FakeDevice(
            body.deviceId!,
            body.signPub!,
            body.boxPub!,
            entry.kind == ChainKind.add ? 'invited' : 'recovering',
          ),
        );
      case ChainKind.recoverComplete:
        final d = pool.devices[body.deviceId!];
        if (d != null && d.status == 'recovering') d.status = 'invited';
      case ChainKind.remove:
        pool.devices[body.deviceId!]?.status = 'removed';
        pool.removals.putIfAbsent(body.deviceId!, () => raw);
        _tokens.removeWhere(
          (_, t) => t.pool == pool.id && t.device == body.deviceId,
        );
      case ChainKind.rekey:
        actor
          ..signPub = body.signPub!
          ..boxPub = body.boxPub!;
      case ChainKind.kit:
        pool.kits[b64u(body.kitId!)] = body.kitPackage!;
        pool.devices[kKitDevice]
          ?..signPub = body.signPub!
          ..boxPub = body.boxPub!;
        _tokens.removeWhere(
          (_, t) => t.pool == pool.id && t.device == kKitDevice,
        );
      case ChainKind.delete:
        pool.deleted = true;
      default:
        break;
    }
  }
}
