import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import '../blobs.dart';
import '../chain.dart';
import '../chain_state.dart' show kRecoveryMinWait;
import '../cms.dart';
import '../codec.dart';
import '../crypto.dart';

typedef J = Map<String, Object?>;

/// One open live-change stream: the device it belongs to and its body.
class _Listener {
  _Listener(this.device, this.controller);

  final String device;
  final StreamController<List<int>> controller;
}

/// Mirrors the server's `ROTATION_BACKLOG_MAX` and its per-device rekey budget.
const _rotationBacklogMax = 16;
const _rekeysPerDay = 8;

/// The server's limits (config.rs, protocol.rs). They are fixed here, so a
/// test sees the numbers an app meets on the real server.
const _poolBytesMax = 268435456;
const _poolRecordsMax = 200000;
const _poolDevicesMax = 32;

/// The largest sealed welcome the server takes, as `WELCOME_MAX_BYTES`.
const _welcomeMaxBytes = 65536;
const _recordBytesMax = 262144;
const _recordBytesMin = 330;
const _batchRecordsMax = 200;
const _recoversPerHourPerPool = 10;
const _offerTtlSeconds = 600;
const _inviteTtlSeconds = 900;

/// Envelope flag bits the format defines (protocol.md, "Record envelope").
const _flagDeflate = 1;
const _flagTombstone = 2;
const _flagHigh = 4;

final _wholeText = RegExp(r'^[+-]?[0-9]+$');
final _int64Min = BigInt.parse('-9223372036854775808');
final _int64Max = BigInt.parse('9223372036854775807');

/// The whole number [text] names, read the way the server's 64-bit parser
/// reads it: an optional sign, digits, and a value in range. Null otherwise.
int? _wholeNumber(String text) {
  if (!_wholeText.hasMatch(text)) return null;
  final n = BigInt.parse(text);
  return n < _int64Min || n > _int64Max ? null : n.toInt();
}

/// The whole number [text] names, only when it is written the way its value
/// prints. The chain page reads numbers this way, so `+5` and `007` are null.
int? _canonicalNumber(String text) {
  final n = _wholeNumber(text);
  return n != null && '$n' == text ? n : null;
}

/// The byte length of unpadded base64url [text], read off its length.
int _decodedLength(String text) => text.length * 3 ~/ 4;

/// The bytes [text] holds when it is unpadded base64url, else null.
Uint8List? _decodedOrNull(String text) {
  try {
    return unb64u(text);
  } on FormatException {
    return null;
  }
}

/// Whether [text] is a 16-byte id in its 22-character spelling.
bool _isId22(String text) {
  final bytes = _decodedOrNull(text);
  return text.length == 22 && bytes != null && bytes.length == 16;
}

/// One record of a push, decoded once. [text] is the base64url as it was sent.
class _Pushed {
  _Pushed(this.id, this.baseRev, this.deleted, this.text, this.data);

  final String id;
  final int baseRev;
  final bool deleted;
  final String text;
  final Uint8List data;
}

/// One device of a pool: its public keys and profile as the pool's `devices`
/// list shows them, and its status.
class FakeDevice {
  FakeDevice(this.json, this.status);

  /// Key changes (remove, rotate, ack) this device made in the last minute.
  final List<int> keyWrites = [];

  /// The device's public fields, as the server's device list shows them.
  final J json;

  /// `active`, `invited` or `removed`.
  String status;

  /// The device id, as the chain and the pool name it.
  String get id => json['id']! as String;

  /// When an invited device lapses, in fake server seconds. Null otherwise.
  int? inviteExpiresAt;

  /// The newest epoch this device has acknowledged.
  int acked = 0;

  /// When this device's rekeys were refused or taken, in fake server seconds.
  /// The server allows eight a day.
  final List<int> rekeys = [];

  /// The signature on that acknowledgement, as the server keeps it.
  Uint8List? ackSig;
}

/// One stored record: its revision, its sequence number, whether it is a
/// tombstone, and its sealed data in unpadded base64url.
class FakeRec {
  FakeRec(this.rev, this.seq, this.deleted, this.data);

  /// The revision the server holds for the record.
  int rev;

  /// The pool-wide sequence number of the write that stored this revision.
  int seq;

  /// Whether the record is a tombstone.
  bool deleted;

  /// The sealed data, in unpadded base64url.
  String data;
}

/// One stored chain entry, as the server keeps it.
class FakeChainEntry {
  FakeChainEntry(this.seq, this.hash, this.raw, this.receivedAt);

  /// The entry's position in the chain.
  final int seq;

  /// The SHA-512 hash of the entry, which the next entry names as its `prev`.
  final Uint8List hash;

  /// The entry as it was posted.
  final Uint8List raw;

  /// When the server stored the entry, in fake server seconds.
  final int receivedAt;
}

/// One pool as the fake server holds it. Tests read and seed its fields
/// directly, so each field says what the server keeps for it.
class FakePool {
  FakePool(this.id, this.app, this.protocol, this.recovery);

  /// The pool id.
  final String id;

  /// The app the pool belongs to. Every signature in the pool covers it.
  final String app;

  /// The protocol version the pool runs at.
  int protocol;

  /// The current epoch. A rotation moves it up by one.
  int epoch = 1;

  /// Whether a rotation is due: a device was removed or rekeyed.
  bool rotationDue = false;

  /// The device, besides the owner, that may rotate while due. Null when none.
  String? rotationDueBy;

  /// The kit's public keys and its key-derivation setting, as the recovery
  /// fields of the pool's info show them.
  J recovery;

  /// The creator until an owner entry says otherwise.
  String owner = '';

  /// The chain entries in order, from genesis.
  final List<FakeChainEntry> chain = [];

  /// The device whose recovery completed in the newest entry, or null once any
  /// other entry follows it. That device reads the kit's wraps.
  String? completedFor;

  /// The open recovery's device and its start, by the fake's clock.
  ({J device, int startedAt})? recovering;

  /// The fake clock seconds of recovery starts and completions in the last
  /// hour, which the pool's budget counts.
  final List<int> recoverCharges = [];

  /// Set by a veto or a completed recovery, cleared by a kit entry. A spent
  /// kit starts no recovery.
  bool kitSpent = false;

  /// The pool's devices by id, including removed ones.
  final Map<String, FakeDevice> devices = {};

  /// The wraps the server holds: the recipient (a device id, or `recovery`),
  /// the epoch, and the sealed blob.
  final List<({String recipient, int epoch, String blob})> wraps = [];

  /// The stored records by id. Tombstones stay here with their data.
  final Map<String, FakeRec> records = {};

  /// The newest record sequence number the pool has written.
  int seq = 0;

  /// The oldest epoch kept. Writes under older epochs are refused from
  /// [floorAt] (fake clock seconds) on.
  int floor = 1;

  /// When [floor] last rose, in fake clock seconds.
  int floorAt = 0;

  /// Sealed chunks by blob id, then chunk number.
  final Map<String, Map<int, Uint8List>> blobs = {};

  /// The pool's current kit package, by kit id. The chain's latest kit entry
  /// names it, so a kit the chain replaced is gone from here.
  final Map<String, Uint8List> kits = {};
}

/// Ends a request early with the answer it should get.
class _Refused implements Exception {
  _Refused(this.response);

  final http.Response response;
}

/// The expiry of an offer built without one: it never lapses.
const _offerNeverExpires = 1 << 62;

/// One offer a new device posted, until it expires or is collected.
class FakeOffer {
  FakeOffer(this.app, this.hello, this.owner, [int? expiresAt])
    : expiresAt = expiresAt ?? _offerNeverExpires;

  /// The app the offer is for.
  final String app;

  /// The sealed hello, in unpadded base64url.
  final String hello;

  /// The bearer the offer was posted with, which the device keeps. Only a
  /// request with the same bearer may collect the welcome or cancel.
  final String owner;

  /// When the offer lapses, in fake server seconds. An offer built without a
  /// time never lapses, so a test can swap an offer's hello and keep it live.
  final int expiresAt;

  /// The sealed welcome, once a member has welcomed the device.
  String? welcome;

  /// The pool the welcome admits the device to.
  String? poolId;

  /// When the device's invite lapses, in fake server seconds. Set by the
  /// welcome.
  int? inviteExpiresAt;

  /// Whether the device has collected its welcome.
  bool collected = false;

  /// The sealed reveal the owner posted, in unpadded base64url.
  String? reveal;

  /// The member's sealed answer, in unpadded base64url, once a member answered.
  String? answer;

  /// The pool that answered; only it may welcome the device.
  String? answerPool;
}

/// A small in-memory Kodsync server, enough to drive the client through
/// every flow. It gives the refusals the Rust server gives on the routes it
/// serves. It is not the reference: the end-to-end suite covers the real
/// server.
///
/// Use [client] as the `httpClient` of each `Kodsync` and a loopback server
/// URL such as `http://127.0.0.1:8080`. The host in the URL is ignored.
///
/// The knobs an app test may set:
/// - [entitlementFor]: the pool-creation gate. Creation needs the entitlement
///   it returns for the pool id.
/// - [intercept]: answers a request before the fake does, when it returns
///   non-null.
/// - [relay]: advertises the relay in `/v1/meta`. The relay is not served.
/// - [observedAddress]: the `observed` address a rendezvous post gets back.
/// - [recoveryWait] and [advanceToCompletion]: the recovery wait, and whether
///   a completion before the wait moves the clock to its end.
/// - [advanceClock]: moves the fake clock forward.
/// - [expireTokensNext]: makes the next pool request answer `token_invalid`
///   once, so a test can check re-signing.
///
/// The inspection members are [pools], [offers], [requests], [epochPosts],
/// [streamCount], [closeEvents], [sweepInvites] and [presenceSizes].
///
/// The limits are the server's own values and no setting changes them: 256 MiB
/// of bytes and 200000 records per pool, 32 devices, 262144 bytes a record and
/// 200 records a batch. A recovery budget of ten starts or completions an
/// hour per pool, and the server's key and rekey budgets apply as well.
class FakeServer {
  static final _blobPath = RegExp(
    r'^/v1/pools/([^/]+)/blobs/([^/]+)(?:/chunks/([^/]+))?$',
  );

  /// Every pool the server holds, by id. A deleted pool is removed from here.
  final Map<String, FakePool> pools = {};

  /// Pool ids that were deleted. The server never reuses them.
  final Set<String> _retiredPoolIds = {};

  /// When set, pool creation needs `entitlement` equal to its result.
  String Function(String poolId)? entitlementFor;

  /// Answers a request before the fake does, when it returns non-null.
  http.Response? Function(http.Request r)? intercept;

  /// The offers posted and not yet cancelled, by offer id. An expired offer
  /// stays here until its id is posted again or the test reads it.
  final Map<String, FakeOffer> offers = {};

  /// Whether `/v1/meta` advertises the relay, as a server with
  /// `KODSYNC_PEERS=true` does. The relay itself is not served here.
  bool relay = false;

  /// The address a rendezvous post is answered with as `observed`. Null
  /// answers no address.
  String? observedAddress = '192.0.2.1';

  /// Live presences by topic, as the server stores them: sealed bytes and
  /// the expiry in unix seconds. Expired ones are dropped on read.
  final Map<String, List<({Uint8List presence, int expiresAt})>> _presences =
      {};

  /// The byte length of each live presence, by topic, for tests that check
  /// what the server holds. Expired presences are not listed.
  Map<String, List<int>> get presenceSizes => {
    for (final e in _presences.entries)
      if (e.value.isNotEmpty)
        e.key: [for (final p in e.value) p.presence.length],
  };

  /// How long a recovery waits, by the fake's clock. The clients refuse a
  /// shorter wait, so the default is the one they require.
  Duration recoveryWait = kRecoveryMinWait;

  /// A completion that comes before [recoveryWait] moves the fake's clock to
  /// its end, so a test does not sleep through the wait. Set false to have
  /// the completion refused until the wait has passed.
  bool advanceToCompletion = true;

  /// Moves the fake's clock forward by [by], as if that much time had passed
  /// on the server. Offers, invites, sessions and recovery waits all read it.
  void advanceClock(Duration by) => _skew += by;

  /// Deletes the invites that lapsed, as the server's maintenance sweep does:
  /// the device, its wraps, and a rotation due while others remain.
  /// Nothing else is swept: an expired offer stays until it is posted again.
  void sweepInvites() {
    final now = _now();
    for (final pool in pools.values) {
      final lapsed = [
        for (final d in pool.devices.values)
          if (d.status == 'invited' && (d.inviteExpiresAt ?? now + 1) <= now)
            d.id,
      ];
      for (final id in lapsed) {
        pool.devices.remove(id);
        pool.wraps.removeWhere((w) => w.recipient == id);
        if (pool.devices.values.any(
          (d) => d.status == 'active' || d.status == 'invited',
        )) {
          pool.rotationDue = true;
          pool.rotationDueBy = null;
        }
      }
    }
  }

  Duration _skew = Duration.zero;

  /// The challenges issued and not yet spent by a signature.
  final Set<String> challenges = {};
  final Map<String, ({String pool, String device})> _tokens = {};
  final Random _rand = Random(42);

  /// How many requests the fake has answered, refused ones included.
  int requests = 0;

  /// How many epoch rotations were posted, whether the fake accepted them or
  /// not.
  int epochPosts = 0;

  /// When set, the next request to a pool answers `token_invalid` once and
  /// the token is dropped, so a test can check that a client signs in again.
  bool expireTokensNext = false;

  /// Open live-change streams, by pool. The server's notices reach them through
  /// [_notify] and [_closeEvents], as the real server publishes after commit.
  final Map<String, List<_Listener>> _listeners = {};

  /// The HTTP client to pass to `Kodsync` in place of the network client.
  /// Requests to any host reach the fake.
  late final http.Client client = MockClient.streaming(_handleStreaming);

  String _token() => b64u(randomBytes(_rand, 64));

  http.Response _meta() => _json(200, {
    'server': 'kodsync',
    'api': 1,
    'protocol': {'min': 1, 'max': 1, 'recommended': 1},
    'notices': <Object?>[],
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

  http.Response _json(int status, Object? body) => http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );

  http.Response _getKit(String kitId) {
    for (final pool in pools.values) {
      final package = pool.kits[kitId];
      if (package != null) return _json(200, {'package': b64u(package)});
    }
    return _err(404, 'kit_not_found');
  }

  http.Response _err(int status, String code, [J extra = const {}]) =>
      _json(status, {
        'error': {'code': code, 'message': code, ...extra},
      });

  /// The `device_removed` answer for [deviceId], carrying the removal entry the
  /// server holds for it, as the server does.
  http.Response _removedError(FakePool? pool, String deviceId) {
    final raw = pool == null ? null : _removalEntry(pool, deviceId);
    return _err(410, 'device_removed', {if (raw != null) 'removal': b64u(raw)});
  }

  Uint8List? _removalEntry(FakePool pool, String deviceId) {
    for (final e in pool.chain.reversed) {
      final entry = ChainEntry.parse(e.raw);
      if (entry.kind != ChainKind.remove) continue;
      if (ChainBody.parse(entry.kind, entry.payload).deviceId == deviceId) {
        return e.raw;
      }
    }
    return null;
  }

  Future<http.StreamedResponse> _handleStreaming(
    http.BaseRequest request,
    http.ByteStream body,
  ) async {
    final r = request as http.Request;
    final events = RegExp(r'^/v1/pools/([^/]+)/events$').firstMatch(r.url.path);
    if (events != null && r.method == 'GET') return _events(events[1]!, r);
    final reply = await _handle(r);
    return _streamed(reply, r);
  }

  http.StreamedResponse _streamed(http.Response reply, http.Request r) =>
      http.StreamedResponse(
        http.ByteStream.fromBytes(reply.bodyBytes),
        reply.statusCode,
        headers: reply.headers,
        request: r,
      );

  Future<http.StreamedResponse> _events(String poolId, http.Request r) async {
    final injected = intercept?.call(r);
    if (injected != null) return _streamed(injected, r);
    final auth = r.headers['Authorization'];
    final tok = auth == null ? null : _tokens[auth.substring(7)];
    if (tok == null) return _streamed(_err(401, 'token_invalid'), r);
    final pool = pools[poolId];
    if (pool == null) return _streamed(_err(404, 'pool_not_found'), r);
    if (tok.pool != poolId) return _streamed(_err(403, 'pool_mismatch'), r);
    final dev = pool.devices[tok.device];
    if (dev == null || dev.status == 'removed') {
      return _streamed(_removedError(pool, tok.device), r);
    }
    final controller = StreamController<List<int>>();
    final listener = _Listener(dev.id, controller);
    final open = _listeners.putIfAbsent(poolId, () => []);
    open.add(listener);
    controller.onCancel = () {
      open.remove(listener);
    };
    return http.StreamedResponse(
      controller.stream,
      200,
      headers: {'content-type': 'text/event-stream'},
      request: r,
    );
  }

  /// Sends [notice] to every open stream of [poolId]. Only counters go out.
  void _notify(String poolId, J notice) {
    for (final l in _listeners[poolId] ?? const <_Listener>[]) {
      l.controller.add(utf8.encode('data: ${jsonEncode(notice)}\n\n'));
    }
  }

  /// How many live-change streams [poolId] has open.
  int streamCount(String poolId) => _listeners[poolId]?.length ?? 0;

  /// Ends the streams of [device], or of every device when it is null, as a
  /// dropped connection or a removed device would.
  void closeEvents(String poolId, {String? device}) {
    final open = _listeners[poolId];
    if (open == null) return;
    open.removeWhere((l) {
      if (device != null && l.device != device) return false;
      unawaited(l.controller.close());
      return true;
    });
    if (open.isEmpty) _listeners.remove(poolId);
  }

  Future<http.Response> _handle(http.Request r) async {
    try {
      return await _route(r);
    } on _Refused catch (refused) {
      return refused.response;
    }
  }

  Future<http.Response> _route(http.Request r) async {
    requests++;
    final injected = intercept?.call(r);
    if (injected != null) return injected;
    final path = r.url.path;
    final method = r.method;
    // Chunk bodies are binary and must not be parsed as JSON.
    final isBlob = _blobPath.hasMatch(path);
    final body = isBlob || r.bodyBytes.isEmpty
        ? <String, Object?>{}
        : jsonDecode(r.body) as J;
    RegExpMatch? m(String pattern) => RegExp('^$pattern\$').firstMatch(path);

    if (method == 'POST' && path == '/v1/challenges') {
      final c = _token();
      challenges.add(c);
      return _json(201, {'challenge': c, 'expiresAt': _now() + 60});
    }
    if (method == 'GET' && path == '/v1/meta') return _meta();
    final rendezvous = m('/v1/rendezvous/([^/]+)');
    if (rendezvous != null) {
      return _rendezvous(method, rendezvous[1]!, body);
    }
    if (method == 'POST' && path == '/v1/pools') return _createPool(body);
    if (method == 'POST' && path == '/v1/sessions') return _session(body);

    final bearer = r.headers['Authorization']?.substring(7);
    var mm = m('/v1/offers/([^/]+)');
    if (mm != null) {
      final id = mm[1]!;
      if (method == 'PUT') {
        final owner = _offerBearer(bearer);
        final held = offers[id];
        if (held != null && held.expiresAt > _now()) {
          return _err(409, 'offer_exists');
        }
        final expiresAt = _now() + _offerTtlSeconds;
        offers[id] = FakeOffer(
          body['app']! as String,
          body['hello']! as String,
          owner,
          expiresAt,
        );
        return _json(201, {'expiresAt': expiresAt});
      }
      if (method == 'GET') {
        final o = _liveOffer(id);
        if (o == null) return _err(404, 'offer_gone');
        return _json(200, {
          'app': o.app,
          'hello': o.hello,
          'expiresAt': o.expiresAt,
          'state': o.collected
              ? 'collected'
              : o.welcome == null
              ? 'waiting'
              : 'welcomed',
          'answer': o.answer,
          'reveal': o.reveal,
        });
      }
      if (method == 'DELETE') {
        final owner = _offerBearer(bearer);
        if (offers[id]?.owner == owner) offers.remove(id);
        return http.Response('', 204);
      }
    }
    mm = m('/v1/offers/([^/]+)/welcome');
    if (mm != null && method == 'GET') {
      final owner = _offerBearer(bearer);
      final o = _liveOffer(mm[1]!);
      if (o == null || o.owner != owner || o.collected) {
        return _err(404, 'offer_gone');
      }
      if (o.welcome == null) {
        return _json(202, {'state': 'waiting', 'expiresAt': o.expiresAt});
      }
      final welcome = o.welcome;
      o.welcome = null;
      o.collected = true;
      return _json(200, {
        'poolId': o.poolId,
        'welcome': welcome,
        'inviteExpiresAt': o.inviteExpiresAt,
      });
    }
    mm = m('/v1/offers/([^/]+)/reveal');
    if (mm != null && method == 'PUT') {
      final owner = _offerBearer(bearer);
      final o = _liveOffer(mm[1]!);
      final reveal = body['reveal'];
      if (o == null ||
          o.owner != owner ||
          o.answer == null ||
          o.welcome != null ||
          o.collected ||
          (o.reveal != null && o.reveal != reveal)) {
        return _err(404, 'offer_gone');
      }
      o.reveal = body['reveal']! as String;
      return http.Response('', 204);
    }

    mm = m('/v1/pools/([^/]+)/chain/head');
    if (mm != null && method == 'GET') {
      final pool = pools[mm[1]!];
      if (pool == null) return _err(404, 'pool_not_found');
      return _json(200, _headOf(pool));
    }

    mm = m('/v1/pools/([^/]+)/recover');
    if (mm != null && method == 'POST') return _recover(mm[1]!, body);

    mm = m('/v1/kits/([^/]+)');
    if (mm != null && method == 'GET') return _getKit(mm[1]!);

    mm = m('/v1/pools/([^/]+)/recover/complete');
    if (mm != null && method == 'POST') {
      return _completeRecover(mm[1]!, body);
    }

    mm = m('/v1/pools/([^/]+)(/.*)?');
    if (mm == null) return _err(404, 'not_found');
    final pool = pools[mm[1]!];
    final rest = mm[2] ?? '';
    final auth = r.headers['Authorization'];
    final tok = auth == null ? null : _tokens[auth.substring(7)];
    if (tok == null || expireTokensNext) {
      expireTokensNext = false;
      if (tok != null) _tokens.removeWhere((k, v) => v == tok);
      return _err(401, 'token_invalid');
    }
    if (pool == null) return _err(404, 'pool_not_found');
    if (tok.pool != pool.id) return _err(403, 'pool_mismatch');
    final dev = pool.devices[tok.device];
    if (dev == null || dev.status == 'removed') {
      return _removedError(pool, tok.device);
    }
    final blob = _blobPath.firstMatch(path);
    if (blob != null) return _blob(pool, dev, blob, r);

    if (rest.isEmpty && method == 'GET') return _json(200, _info(pool));
    if (rest.isEmpty && method == 'DELETE') {
      if (dev.id != pool.owner) return _err(403, 'not_permitted');
      if (!await _verify(
        'delete-pool',
        pool.app,
        body,
        pool.id,
        dev.id,
        dev.json['signPub']! as String,
      )) {
        return _err(401, 'signature_invalid');
      }
      closeEvents(pool.id);
      pools.remove(pool.id);
      _retiredPoolIds.add(pool.id);
      return http.Response('', 204);
    }
    if (rest == '/chain' && method == 'GET') return _chainJson(pool, r);
    final km = RegExp('^/devices/([^/]+)/keys\$').firstMatch(rest);
    if (km != null && method == 'POST') {
      if (km[1] != dev.id) return _err(400, 'invalid_request');
      return _rekey(pool, dev, body, bearer!);
    }
    final dm = RegExp('^/devices/([^/]+)\$').firstMatch(rest);
    if (dm != null && method == 'DELETE') {
      return _remove(pool, dev, dm[1]!, body);
    }
    if (rest == '/epochs' && method == 'POST') return _epochs(pool, dev, body);
    final am = RegExp(r'^/epochs/([^/]+)/ack$').firstMatch(rest);
    if (am != null && method == 'POST') {
      return _ack(pool, dev, int.parse(am[1]!), body);
    }
    if (rest == '/epoch-acks' && method == 'GET') {
      return _json(200, {
        'acks': [
          for (final d in pool.devices.values)
            if (d.status == 'active' && d.ackSig != null)
              {
                'deviceId': d.id,
                'epoch': d.acked,
                'signature': b64u(d.ackSig!),
              },
        ],
      });
    }
    if (rest == '/wraps' && method == 'GET') {
      final after = int.parse(r.url.queryParameters['after']!);
      final kit = pool.completedFor == dev.id;
      return _json(200, {
        'wraps': [
          for (final w in pool.wraps)
            if ((w.recipient == dev.id || (kit && w.recipient == 'recovery')) &&
                w.epoch > after)
              {'epoch': w.epoch, 'blob': w.blob},
        ],
      });
    }
    if (rest == '/recovery' && method == 'PUT') {
      return _putRecovery(pool, dev, body);
    }
    if (rest.startsWith('/recover/') &&
        rest.endsWith('/cancel') &&
        method == 'POST') {
      final deviceId = rest.substring('/recover/'.length, rest.length - 7);
      return _vetoRecover(pool, dev, deviceId, body);
    }
    if (rest == '/owner' && method == 'POST') {
      return _transferOwner(pool, dev, body);
    }
    final answerMatch = RegExp('^/offers/([^/]+)/answer\$').firstMatch(rest);
    if (answerMatch != null && method == 'PUT') {
      return _answer(pool, answerMatch[1]!, body);
    }
    final om = RegExp('^/offers/([^/]+)\$').firstMatch(rest);
    if (om != null && method == 'PUT') return _invite(pool, dev, om[1]!, body);
    if (rest == '/records' && method == 'POST') return _push(pool, r, body);
    if (rest == '/records' && method == 'GET') return _pull(pool, r);
    return _err(404, 'not_found');
  }

  int _now() => DateTime.now().add(_skew).millisecondsSinceEpoch ~/ 1000;

  /// The answer for a refused `_invalid` field: `400 invalid_request`, with the
  /// field named.
  http.Response _invalid(String field) =>
      _err(400, 'invalid_request', {'field': field});

  /// The bearer an offer request carries, checked as the server checks it. A
  /// missing bearer is `token_invalid`; one that is not 64 bytes of base64url
  /// is `invalid_request`.
  String _offerBearer(String? bearer) {
    if (bearer == null) throw _Refused(_err(401, 'token_invalid'));
    final decoded = _decodedOrNull(bearer);
    if (decoded == null || decoded.length != 64) {
      throw _Refused(_invalid('Authorization'));
    }
    return bearer;
  }

  /// The offer with [id] when it has not expired, else null.
  FakeOffer? _liveOffer(String id) {
    final o = offers[id];
    return o == null || o.expiresAt <= _now() ? null : o;
  }

  /// The devices of [pool] that hold a seat, other than [except]: active and
  /// invited ones. The device limit counts these.
  int _otherLiveDevices(FakePool pool, String except) => pool.devices.values
      .where(
        (d) =>
            d.id != except && (d.status == 'active' || d.status == 'invited'),
      )
      .length;

  /// Charges one recovery start or completion to [pool]'s hourly budget.
  /// Returns false, with nothing charged, when the budget is spent.
  bool _chargeRecover(FakePool pool) {
    final now = _now();
    pool.recoverCharges.removeWhere((t) => now - t >= 3600);
    if (pool.recoverCharges.length >= _recoversPerHourPerPool) return false;
    pool.recoverCharges.add(now);
    return true;
  }

  /// The bytes [pool] holds: every record's sealed data, tombstones included,
  /// and every stored blob chunk.
  int _poolBytes(FakePool pool) {
    var total = 0;
    for (final r in pool.records.values) {
      total += _decodedLength(r.data);
    }
    for (final chunks in pool.blobs.values) {
      for (final chunk in chunks.values) {
        total += chunk.length;
      }
    }
    return total;
  }

  /// The server allows 60 key changes a minute per device (`key_writes`). A refusal
  /// is answered before the change is read.
  http.Response? _keyWriteRefused(FakeDevice dev) {
    final now = _now();
    dev.keyWrites.removeWhere((t) => now - t >= 60);
    if (dev.keyWrites.length >= 60) return _err(429, 'rate_limited');
    dev.keyWrites.add(now);
    return null;
  }

  J? _attempt(FakePool p) {
    final r = p.recovering;
    if (r == null) return null;
    final dev = r.device;
    return {
      'deviceId': dev['id'],
      'client': dev['client'],
      'platform': dev['platform'],
      'startedAt': r.startedAt,
      'completesAt': r.startedAt + recoveryWait.inSeconds,
    };
  }

  J _info(FakePool p) => {
    'poolId': p.id,
    'app': p.app,
    'protocol': p.protocol,
    'currentEpoch': p.epoch,
    'recordFloor': p.floor,
    'recordHead': p.seq,
    'rotationDue': p.rotationDue,
    'rotationDueBy': p.rotationDueBy,
    'createdOn': '2026-12-01',
    'lastWriteOn': '2026-12-01',
    'recordCount': p.records.length,
    'bytes': _poolBytes(p),
    'recovery': p.recovery,
    'recoveryAttempt': _attempt(p),
    'ownerId': p.owner,
    'devices': [
      for (final d in p.devices.values)
        if (d.status != 'removed')
          {
            ...d.json,
            'status': d.status,
            'joinedOn': '2026-12-01',
            'joinedProtocol': 1,
            'joinedLibrary': d.json['library'],
            'lastSeenOn': '2026-12-01',
          },
    ],
    'limits': {
      'poolBytes': _poolBytesMax,
      'poolRecords': _poolRecordsMax,
      'poolDevices': _poolDevicesMax,
      'recordBytes': _recordBytesMax,
      'batchRecords': _batchRecordsMax,
    },
    'notices': <Object?>[],
  };

  Future<bool> _verify(
    String purpose,
    String app,
    J body,
    String poolId,
    String deviceId,
    String signPub,
  ) async {
    final c = body['challenge']! as String;
    if (!challenges.remove(c)) return false;
    final msg = challengeMessage(
      purpose: purpose,
      app: app,
      challenge: c,
      poolId: poolId,
      deviceId: deviceId,
    );
    return wireVerifies(
      unb64u(signPub),
      msg,
      unb64u(body['signature']! as String),
    );
  }

  J _session1(String pool, String device) {
    final t = _token();
    _tokens[t] = (pool: pool, device: device);
    return {'token': t, 'expiresAt': _now() + 3600};
  }

  /// Checks the entry a request carries against the pool's head, in the
  /// server's order: it parses, has the route's kind and actor, extends the
  /// head, and is signed by the actor's key. A pool that does not exist yet
  /// has no head, so its entry must be genesis.
  Future<ChainEntry> _checkEntry(
    FakePool? pool,
    J body, {
    required String app,
    required String poolId,
    required ChainKind kind,
    required String actor,
    required Uint8List signPub,
    String status = 'active',
  }) async {
    final ChainEntry entry;
    try {
      entry = ChainEntry.parse(unb64u(body['chain']! as String));
    } on FormatException {
      throw _Refused(_err(400, 'chain_invalid'));
    }
    if (entry.kind != kind) throw _Refused(_err(400, 'chain_invalid'));
    if (status == 'removed') {
      throw _Refused(_removedError(pool, entry.actor));
    }
    if (status != 'active' && actor != kKitActor) {
      throw _Refused(_err(403, 'not_permitted'));
    }
    if (entry.actor != actor) throw _Refused(_err(403, 'not_permitted'));
    final last = pool == null || pool.chain.isEmpty ? null : pool.chain.last;
    final seq = last == null ? 0 : last.seq + 1;
    final prev = last?.hash ?? ChainHead.zeroHash;
    if (entry.seq != seq || !constantTimeEquals(entry.prev, prev)) {
      throw _Refused(
        _err(409, 'chain_conflict', {
          'head': pool == null
              ? {'seq': -1, 'hash': b64u(ChainHead.zeroHash)}
              : _headOf(pool),
        }),
      );
    }
    if (!await entry.verify(app: app, poolId: poolId, actorSignPub: signPub)) {
      throw _Refused(_err(401, 'signature_invalid'));
    }
    return entry;
  }

  /// The payload fields of [entry], or `chain_invalid` when they do not parse.
  ChainBody _payload(ChainEntry entry) {
    try {
      return ChainBody.parse(entry.kind, entry.payload);
    } on FormatException {
      throw _Refused(_err(400, 'chain_invalid'));
    }
  }

  /// Refuses a payload whose field differs from what the request says.
  void _mustMatch(bool same) {
    if (!same) throw _Refused(_err(400, 'chain_invalid'));
  }

  Future<void> _append(FakePool pool, ChainEntry entry) async {
    pool.completedFor = null;
    pool.chain.add(
      FakeChainEntry(entry.seq, await entry.hash(), entry.raw, _now()),
    );
    _notify(pool.id, {'chain': entry.seq});
  }

  J _headOf(FakePool pool) {
    final last = pool.chain.last;
    return {'seq': last.seq, 'hash': b64u(last.hash)};
  }

  /// One page, as the server answers it: entries above `after`, at most
  /// `limit` of them (20 when absent, 50 at most), and whether more follow.
  http.Response _chainJson(FakePool pool, http.Request r) {
    final q = r.url.queryParameters;
    final afterText = q['after'];
    final after = afterText == null ? -1 : _canonicalNumber(afterText);
    final limitText = q['limit'];
    final limit = limitText == null ? 20 : _canonicalNumber(limitText);
    if (after == null ||
        (afterText != null && after < 0) ||
        limit == null ||
        limit < 1 ||
        limit > 50) {
      return _err(400, 'invalid_request');
    }
    final rows = [
      for (final e in pool.chain)
        if (e.seq > after) e,
    ];
    return _json(200, {
      'entries': [
        for (final e in rows.take(limit))
          {'seq': e.seq, 'entry': b64u(e.raw), 'receivedAt': e.receivedAt},
      ],
      'head': _headOf(pool),
      'more': rows.length > limit,
    });
  }

  Future<http.Response> _createPool(J body) async {
    final id = body['poolId']! as String;
    if (pools.containsKey(id) || _retiredPoolIds.contains(id)) {
      return _err(409, 'pool_exists');
    }
    final gate = entitlementFor;
    if (gate != null && body['entitlement'] != gate(id)) {
      return _err(403, 'entitlement_required');
    }
    final device = body['device']! as J;
    final rec = body['recovery']! as J;
    final deviceId = device['id']! as String;
    final signPub = unb64u(device['signPub']! as String);
    final boxPub = unb64u(device['boxPub']! as String);
    final kitSignPub = unb64u(rec['signPub']! as String);
    final kitBoxPub = unb64u(rec['boxPub']! as String);
    final entry = await _checkEntry(
      null,
      body,
      app: body['app']! as String,
      poolId: id,
      kind: ChainKind.genesis,
      actor: deviceId,
      signPub: signPub,
    );
    final p = _payload(entry);
    _mustMatch(
      p.deviceId == deviceId &&
          constantTimeEquals(p.signPub!, signPub) &&
          constantTimeEquals(p.boxPub!, boxPub) &&
          constantTimeEquals(p.kitSignPub!, kitSignPub) &&
          constantTimeEquals(p.kitBoxPub!, kitBoxPub),
    );
    final pool = FakePool(
      id,
      body['app']! as String,
      body['protocol']! as int,
      {'signPub': rec['signPub'], 'boxPub': rec['boxPub'], 'kdf': rec['kdf']},
    );
    for (final w in rec['wraps']! as List<Object?>) {
      final j = w! as J;
      pool.wraps.add((
        recipient: 'recovery',
        epoch: j['epoch']! as int,
        blob: j['blob']! as String,
      ));
    }
    pool.owner = deviceId;
    pool.devices[deviceId] = FakeDevice(device, 'active');
    pool.kits[b64u(p.kitId!)] = p.kitPackage!;
    pools[id] = pool;
    await _append(pool, entry);
    return _json(201, {
      'session': _session1(id, deviceId),
      'pool': _info(pool),
    });
  }

  /// Signs a device in. An unknown pool and an unknown device get the refusal
  /// of a bad signature, so sign-in does not reveal which ids exist. The
  /// signature comes before the removed answer, so only the device's key
  /// learns of its removal.
  Future<http.Response> _session(J body) async {
    final pool = pools[body['poolId']];
    final d = pool?.devices[body['deviceId']];
    if (pool == null || d == null) return _err(401, 'signature_invalid');
    if (!await _verify(
      'session',
      pool.app,
      body,
      pool.id,
      d.id,
      d.json['signPub']! as String,
    )) {
      return _err(401, 'signature_invalid');
    }
    if (d.status == 'removed') return _removedError(pool, d.id);
    d.status = 'active';
    d.json
      ..['client'] = body['client']
      ..['library'] = body['library']
      ..['protocolMin'] = body['protocolMin']
      ..['protocolMax'] = body['protocolMax'];
    return _json(200, {
      'session': _session1(pool.id, d.id),
      'status': 'active',
      'poolProtocol': pool.protocol,
    });
  }

  Future<http.Response> _recover(String poolId, J body) async {
    final pool = pools[poolId];
    if (pool == null) return _err(404, 'pool_not_found');
    final device = body['device']! as J;
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: poolId,
      kind: ChainKind.recoverStart,
      actor: kKitActor,
      signPub: unb64u(pool.recovery['signPub']! as String),
    );
    if (pool.devices[device['id']]?.status == 'active') {
      return _err(409, 'device_exists');
    }
    if (!_chargeRecover(pool)) return _err(429, 'rate_limited');
    final p = _payload(entry);
    _mustMatch(
      p.deviceId == device['id'] &&
          constantTimeEquals(
            p.signPub!,
            unb64u(device['signPub']! as String),
          ) &&
          constantTimeEquals(p.boxPub!, unb64u(device['boxPub']! as String)),
    );
    final min = device['protocolMin']! as int;
    final max = device['protocolMax']! as int;
    if (pool.protocol < min || pool.protocol > max) {
      return _err(426, 'protocol_unsupported');
    }
    if (pool.recovering != null) return _err(409, 'recovery_open');
    if (pool.kitSpent) return _err(409, 'kit_spent');
    pool.recovering = (device: device, startedAt: _now());
    await _append(pool, entry);
    return _json(201, {'recovery': _attempt(pool)});
  }

  /// The device completes once the wait has passed on the fake's clock. The
  /// device becomes active only here, and gets its session and wraps only here.
  Future<http.Response> _completeRecover(String poolId, J body) async {
    final pool = pools[poolId];
    if (pool == null) return _err(404, 'pool_not_found');
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: poolId,
      kind: ChainKind.recoverComplete,
      actor: kKitActor,
      signPub: unb64u(pool.recovery['signPub']! as String),
    );
    if (!_chargeRecover(pool)) return _err(429, 'rate_limited');
    final p = _payload(entry);
    final open = pool.recovering;
    // As the server: a completion with no open recovery of this device is a
    // replay, refused with no entry written.
    if (open == null || open.device['id'] != p.deviceId) {
      return _err(409, 'no_recovery');
    }
    if (p.attester!.isNotEmpty || p.attestSig!.isNotEmpty) {
      return _err(400, 'chain_invalid');
    }
    final due = open.startedAt + recoveryWait.inSeconds;
    if (_now() < due && !advanceToCompletion) {
      return _err(409, 'recovery_waiting', {'completesAt': due});
    }
    // Counted before the clock moves, so a refused completion does not
    // advance the fake's clock.
    if (_otherLiveDevices(pool, p.deviceId!) >= _poolDevicesMax) {
      return _err(409, 'pool_full');
    }
    if (_now() < due) _skew += Duration(seconds: due - _now());
    final device = open.device;
    pool.devices[device['id']! as String] = FakeDevice(device, 'active');
    pool.owner = device['id']! as String;
    pool.recovering = null;
    pool.kitSpent = true;
    await _append(pool, entry);
    pool.completedFor = device['id']! as String;
    return _json(201, {
      'session': _session1(poolId, device['id']! as String),
      'pool': _info(pool),
      'wraps': [
        for (final w in pool.wraps)
          if (w.recipient == 'recovery') {'epoch': w.epoch, 'blob': w.blob},
      ],
    });
  }

  /// A member vetoes the open recovery of [deviceId]. Refuses the device and
  /// makes the kit due for replacement. Answers `409 no_recovery` when no
  /// recovery of that device is open, with no entry written.
  Future<http.Response> _vetoRecover(
    FakePool pool,
    FakeDevice member,
    String deviceId,
    J body,
  ) async {
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.recoverCancel,
      actor: member.id,
      signPub: unb64u(member.json['signPub']! as String),
    );
    _mustMatch(_payload(entry).deviceId == deviceId);
    final open = pool.recovering;
    if (open == null || open.device['id'] != deviceId) {
      return _err(409, 'no_recovery');
    }
    pool.recovering = null;
    pool.kitSpent = true;
    await _append(pool, entry);
    return http.Response('', 204);
  }

  Future<http.Response> _remove(
    FakePool pool,
    FakeDevice dev,
    String targetId,
    J body,
  ) async {
    final spent = _keyWriteRefused(dev);
    if (spent != null) return spent;
    final target = pool.devices[targetId];
    // A swept invite has no row; its remove is allowed only if the chain admits it.
    if (target == null && !_admittedAndNotRemoved(pool, targetId)) {
      return _err(404, 'device_not_found');
    }
    if (dev.id != pool.owner && dev.id != targetId) {
      return _err(403, 'not_permitted');
    }
    // A repeat is answered after the authority check, so a stranger learns
    // nothing from it. It writes no entry.
    if (target?.status == 'removed') return http.Response('', 204);
    // Leaving as owner while others remain would leave the pool with no owner.
    final othersRemain = pool.devices.values.any(
      (d) => d.id != dev.id && (d.status == 'active' || d.status == 'invited'),
    );
    if (dev.id == pool.owner && targetId == dev.id && othersRemain) {
      return _err(409, 'owner_transfer_first');
    }
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.remove,
      actor: dev.id,
      signPub: unb64u(dev.json['signPub']! as String),
      status: dev.status,
    );
    _mustMatch(_payload(entry).deviceId == targetId);
    target?.status = 'removed';
    pool.wraps.removeWhere((w) => w.recipient == targetId);
    _raiseFloorIfAcked(pool);
    if (pool.devices.values.any((d) => d.status != 'removed')) {
      pool.rotationDue = true;
      pool.rotationDueBy = targetId == dev.id ? null : dev.id;
    }
    await _append(pool, entry);
    closeEvents(pool.id, device: targetId);
    return http.Response('', 204);
  }

  /// Whether the chain admits [deviceId] and holds no remove for it since. The
  /// sweep deletes the row of an invite never taken up, so only the chain says this.
  bool _admittedAndNotRemoved(FakePool pool, String deviceId) {
    var admitted = false;
    for (final e in pool.chain) {
      final entry = ChainEntry.parse(e.raw);
      if (entry.kind != ChainKind.add && entry.kind != ChainKind.remove) {
        continue;
      }
      final id = ChainBody.parse(entry.kind, entry.payload).deviceId;
      if (id != deviceId) continue;
      if (entry.kind == ChainKind.remove) return false;
      admitted = true;
    }
    return admitted;
  }

  /// A device replaces its own keys. The new keys are written only once the
  /// entry is accepted, and the device's acknowledgement and its other
  /// sessions go with the old keys, as the server does.
  Future<http.Response> _rekey(
    FakePool pool,
    FakeDevice dev,
    J body,
    String bearer,
  ) async {
    final now = _now();
    dev.rekeys.removeWhere((t) => now - t >= 86400);
    if (dev.rekeys.length >= _rekeysPerDay) {
      return _err(429, 'rate_limited');
    }
    dev.rekeys.add(now);
    if (pool.epoch - pool.floor >= _rotationBacklogMax) {
      return _err(409, 'rotation_pending', {'recordFloor': pool.floor});
    }
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.rekey,
      actor: dev.id,
      signPub: unb64u(dev.json['signPub']! as String),
      status: dev.status,
    );
    final p = _payload(entry);
    final signPub = p.signPub;
    final boxPub = p.boxPub;
    final newSignature = p.newSignature;
    if (signPub == null ||
        boxPub == null ||
        p.fromSeq == null ||
        newSignature == null) {
      throw _Refused(_err(400, 'chain_invalid'));
    }
    // Hosted pools keep no feed for a new key to fence, so the rekey names 0.
    _mustMatch(p.fromSeq == 0);
    _mustMatch(
      signPub.length == kSignPubBytes && boxPub.length == kKemPubBytes,
    );
    final message = await chainRekeyMessage(
      app: pool.app,
      poolId: pool.id,
      seq: entry.seq,
      prev: entry.prev,
      actor: dev.id,
      signPub: signPub,
      boxPub: boxPub,
      fromSeq: p.fromSeq!,
    );
    if (!await wireVerifies(signPub, message, newSignature)) {
      return _err(401, 'signature_invalid');
    }
    dev.json['signPub'] = b64u(signPub);
    dev.json['boxPub'] = b64u(boxPub);
    // An ack signed by the old key proves nothing about the new one.
    dev.acked = 0;
    dev.ackSig = null;
    // Tokens issued under the old keys end now. The session that rekeyed stays.
    _tokens.removeWhere(
      (k, v) => v.pool == pool.id && v.device == dev.id && k != bearer,
    );
    if (pool.devices.values.any(
      (d) => d.id != dev.id && d.status != 'removed',
    )) {
      pool.rotationDue = true;
      pool.rotationDueBy = dev.id;
    }
    await _append(pool, entry);
    return http.Response('', 204);
  }

  Future<http.Response> _transferOwner(
    FakePool pool,
    FakeDevice dev,
    J body,
  ) async {
    if (dev.id != pool.owner) return _err(403, 'not_permitted');
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.owner,
      actor: dev.id,
      signPub: unb64u(dev.json['signPub']! as String),
      status: dev.status,
    );
    final next = pool.devices[_payload(entry).deviceId];
    if (next == null || next.id == dev.id || next.status != 'active') {
      return _err(409, 'owner_target_invalid');
    }
    pool.owner = next.id;
    await _append(pool, entry);
    return http.Response('', 204);
  }

  /// Replaces the kit. The wraps must hold exactly one per epoch from the
  /// record floor up; anything else is `409 recipients_mismatch`, with the
  /// epochs that were expected.
  Future<http.Response> _putRecovery(
    FakePool pool,
    FakeDevice dev,
    J body,
  ) async {
    if (dev.id != pool.owner) return _err(403, 'not_permitted');
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.kit,
      actor: dev.id,
      signPub: unb64u(dev.json['signPub']! as String),
    );
    final epochs = [
      for (final w in body['wraps']! as List<Object?>)
        (w! as J)['epoch']! as int,
    ];
    final expected = [for (var e = pool.floor; e <= pool.epoch; e++) e];
    final given = epochs.toSet();
    if (given.length != epochs.length ||
        given.length != expected.length ||
        !expected.every(given.contains)) {
      return _err(409, 'recipients_mismatch', {'expected': expected});
    }
    final p = _payload(entry);
    _mustMatch(
      constantTimeEquals(p.signPub!, unb64u(body['signPub']! as String)) &&
          constantTimeEquals(p.boxPub!, unb64u(body['boxPub']! as String)),
    );
    pool.recovery = {
      'signPub': body['signPub'],
      'boxPub': body['boxPub'],
      'kdf': body['kdf'],
    };
    pool.kits
      ..clear()
      ..[b64u(p.kitId!)] = p.kitPackage!;
    pool.kitSpent = false;
    pool.wraps.removeWhere((w) => w.recipient == 'recovery');
    for (final w in body['wraps']! as List<Object?>) {
      final j = w! as J;
      pool.wraps.add((
        recipient: 'recovery',
        epoch: j['epoch']! as int,
        blob: j['blob']! as String,
      ));
    }
    await _append(pool, entry);
    return http.Response('', 204);
  }

  Future<http.Response> _epochs(FakePool pool, FakeDevice dev, J body) async {
    epochPosts++;
    final spent = _keyWriteRefused(dev);
    if (spent != null) return spent;
    if (dev.id != pool.owner && dev.id != pool.rotationDueBy) {
      return _err(403, 'not_permitted');
    }
    final epoch = body['epoch']! as int;
    if (epoch != pool.epoch + 1) {
      return _err(409, 'epoch_conflict', {'currentEpoch': pool.epoch});
    }
    if (!pool.rotationDue) {
      return _err(409, 'rotation_not_due');
    }
    if (body['recoveryBoxPub'] != pool.recovery['boxPub']) {
      return _err(409, 'recovery_changed');
    }
    final given = {
      for (final w in (body['wraps']! as List<Object?>).cast<J>())
        w['recipient']! as String: w['blob']! as String,
    };
    final expected = {
      for (final d in pool.devices.values)
        if (d.status != 'removed') d.id,
      if (!pool.kitSpent) 'recovery',
    };
    if (given.keys.toSet().difference(expected).isNotEmpty ||
        expected.difference(given.keys.toSet()).isNotEmpty) {
      return _err(409, 'recipients_mismatch', {'expected': expected.toList()});
    }
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.rotate,
      actor: dev.id,
      signPub: unb64u(dev.json['signPub']! as String),
      status: dev.status,
    );
    _mustMatch(_payload(entry).epoch == epoch);
    for (final e in given.entries) {
      pool.wraps.add((recipient: e.key, epoch: epoch, blob: e.value));
    }
    pool.epoch = epoch;
    pool.rotationDue = false;
    pool.rotationDueBy = null;
    await _append(pool, entry);
    return _json(201, {'currentEpoch': epoch});
  }

  /// A member's answer: one per offer, before the reveal and the welcome.
  http.Response _answer(FakePool pool, String offerId, J body) {
    final answer = body['answer'];
    final Uint8List bytes;
    try {
      bytes = unb64u(answer! as String);
    } on Object {
      return _invalid('answer');
    }
    if (bytes.isEmpty || bytes.length > 1024) return _invalid('answer');
    final o = _liveOffer(offerId);
    if (o == null) return _err(404, 'offer_gone');
    if (o.app != pool.app) return _err(409, 'app_mismatch');
    // The same answer from the same pool is a retry of a lost response.
    if (o.answer == answer && o.answerPool == pool.id && o.welcome == null) {
      return http.Response('', 204);
    }
    if (o.answer != null || o.welcome != null || o.collected) {
      return _err(409, 'offer_taken');
    }
    o.answer = answer as String;
    o.answerPool = pool.id;
    return http.Response('', 204);
  }

  Future<http.Response> _invite(
    FakePool pool,
    FakeDevice dev,
    String offerId,
    J body,
  ) async {
    final welcomeText = body['welcome'];
    final Uint8List welcomeBytes;
    try {
      welcomeBytes = unb64u(welcomeText! as String);
    } on Object {
      return _invalid('welcome');
    }
    if (welcomeBytes.isEmpty || welcomeBytes.length > _welcomeMaxBytes) {
      return _invalid('welcome');
    }
    final o = _liveOffer(offerId);
    if (o == null) return _err(404, 'offer_gone');
    if (o.welcome != null ||
        o.collected ||
        (o.answerPool != null && o.answerPool != pool.id)) {
      return _err(409, 'offer_taken');
    }
    if (o.answer == null || o.reveal == null) {
      return _err(409, 'offer_unconfirmed');
    }
    if (body['epoch'] != pool.epoch) {
      return _err(409, 'epoch_conflict', {'currentEpoch': pool.epoch});
    }
    if (o.app != pool.app) return _err(409, 'app_mismatch');
    final device = body['device']! as J;
    if (pool.devices[device['id']]?.status == 'active') {
      return _err(409, 'device_exists');
    }
    if (_otherLiveDevices(pool, device['id']! as String) >= _poolDevicesMax) {
      return _err(409, 'pool_full');
    }
    final min = device['protocolMin']! as int;
    final max = device['protocolMax']! as int;
    if (pool.protocol < min || pool.protocol > max) {
      return _err(409, 'protocol_mismatch', {
        'poolProtocol': pool.protocol,
        'deviceMin': min,
        'deviceMax': max,
      });
    }
    final entry = await _checkEntry(
      pool,
      body,
      app: pool.app,
      poolId: pool.id,
      kind: ChainKind.add,
      actor: dev.id,
      signPub: unb64u(dev.json['signPub']! as String),
      status: dev.status,
    );
    final p = _payload(entry);
    _mustMatch(
      p.deviceId == device['id'] &&
          constantTimeEquals(
            p.signPub!,
            unb64u(device['signPub']! as String),
          ) &&
          constantTimeEquals(p.boxPub!, unb64u(device['boxPub']! as String)),
    );
    final inviteExpiresAt = _now() + _inviteTtlSeconds;
    pool.devices[device['id']! as String] = FakeDevice(device, 'invited')
      ..inviteExpiresAt = inviteExpiresAt;
    o
      ..welcome = body['welcome']! as String
      ..poolId = pool.id
      ..inviteExpiresAt = inviteExpiresAt;
    await _append(pool, entry);
    return _json(201, {'inviteExpiresAt': inviteExpiresAt});
  }

  /// The server's chunk routes: a chunk is exactly one sealed chunk long, and
  /// its growth counts against the pool's byte limit.
  http.Response _blob(
    FakePool pool,
    FakeDevice dev,
    RegExpMatch m,
    http.Request r,
  ) {
    final blobId = m[2]!;
    final n = m[3];
    final stored = pool.blobs.putIfAbsent(blobId, () => {});
    if (n == null) {
      if (r.method == 'DELETE') {
        pool.blobs.remove(blobId);
        return http.Response('', 204);
      }
      if (r.method == 'GET') {
        return _json(200, {'chunks': stored.keys.toList()..sort()});
      }
      return _err(405, 'method_not_allowed');
    }
    final index = int.parse(n);
    if (r.method == 'GET') {
      final chunk = stored[index];
      if (chunk == null) return _err(404, 'chunk_not_found');
      return http.Response.bytes(
        chunk,
        200,
        headers: {'content-type': 'application/octet-stream'},
      );
    }
    if (r.method == 'PUT') {
      if (r.headers['Kodsync-Protocol'] != '${pool.protocol}') {
        return _err(409, 'protocol_mismatch', {'poolProtocol': pool.protocol});
      }
      if (r.bodyBytes.length > kBlobSealedBytes) {
        return _err(413, 'chunk_too_large');
      }
      if (r.bodyBytes.length != kBlobSealedBytes) {
        return _err(400, 'invalid_request', {'field': 'body'});
      }
      // A chunk replaced in place adds only its growth, so a retry is harmless.
      final growth = r.bodyBytes.length - (stored[index]?.length ?? 0);
      if (growth > 0 && _poolBytes(pool) + growth > _poolBytesMax) {
        return _err(507, 'quota_exceeded', {'limit': _poolBytesMax});
      }
      stored[index] = Uint8List.fromList(r.bodyBytes);
      return http.Response('', 204);
    }
    return _err(405, 'method_not_allowed');
  }

  /// Mirrors the server's ack: the floor rises once every active device has
  /// acknowledged the epoch, and the older wraps go with it.
  Future<http.Response> _ack(
    FakePool pool,
    FakeDevice dev,
    int epoch,
    J body,
  ) async {
    final spent = _keyWriteRefused(dev);
    if (spent != null) return spent;
    if (epoch != pool.epoch) {
      return _err(409, 'epoch_conflict', {'currentEpoch': pool.epoch});
    }
    final sig = unb64u(body['signature']! as String);
    final message = epochAckMessage(pool.app, pool.id, dev.id, epoch);
    if (!await wireVerifies(
      unb64u(dev.json['signPub']! as String),
      message,
      sig,
    )) {
      return _err(401, 'signature_invalid');
    }
    dev.acked = epoch;
    dev.ackSig = sig;
    _raiseFloorIfAcked(pool);
    return http.Response('', 204);
  }

  /// Mirrors the server's floor rule: once every active device has acknowledged
  /// the current epoch, the floor rises to it and the older wraps go.
  void _raiseFloorIfAcked(FakePool pool) {
    final behind = pool.devices.values.any(
      (d) => d.status == 'active' && d.acked < pool.epoch,
    );
    if (behind || pool.epoch <= pool.floor) return;
    pool.floor = pool.epoch;
    pool.floorAt = _now();
    pool.wraps.removeWhere((w) => w.epoch < pool.epoch);
  }

  /// The epoch in a record's envelope prefix, kept in clear. Callers have
  /// checked the length.
  int _epochOf(Uint8List data) => ByteData.sublistView(data, 2, 6).getUint32(0);

  /// The protocol a write says it was encoded for. A missing or unreadable
  /// header is `invalid_request`.
  int _sentProtocol(http.Request r) {
    final text = r.headers['Kodsync-Protocol']?.trim();
    final value = text == null ? null : int.tryParse(text);
    if (value == null) throw _Refused(_invalid('Kodsync-Protocol'));
    return value;
  }

  /// The records of a push, checked in the server's order: the batch size,
  /// then each record's id, base revision, data length. Throws on the first
  /// refusal.
  List<_Pushed> _checkBatch(J body) {
    final raw = [for (final w in body['records']! as List<Object?>) w! as J];
    if (raw.isEmpty) throw _Refused(_invalid('records'));
    if (raw.length > _batchRecordsMax) {
      throw _Refused(_err(413, 'batch_too_large'));
    }
    final seen = <String>{};
    final out = <_Pushed>[];
    for (var i = 0; i < raw.length; i++) {
      final j = raw[i];
      final id = j['id']! as String;
      final field = 'records[$i]';
      if (!_isId22(id)) throw _Refused(_invalid('$field.id'));
      if (!seen.add(id)) throw _Refused(_invalid('$field.id'));
      final base = j['baseRev']! as int;
      if (base < 0) throw _Refused(_invalid('$field.baseRev'));
      final text = j['data']! as String;
      final Uint8List data;
      try {
        data = unb64u(text);
      } on FormatException {
        throw _Refused(_invalid('$field.data'));
      }
      if (data.length > _recordBytesMax) {
        throw _Refused(_err(413, 'record_too_large', {'field': '$field.data'}));
      }
      if (data.length < _recordBytesMin) {
        throw _Refused(_invalid('$field.data'));
      }
      out.add(_Pushed(id, base, j['deleted']! as bool, text, data));
    }
    return out;
  }

  /// The envelope's first two bytes stay in clear, so the server refuses what no
  /// device could read: a version other than the pool's protocol, a flag the
  /// format does not define, or a tombstone flag that disagrees with `deleted`.
  void _checkEnvelope(int i, int protocol, _Pushed record) {
    final field = 'records[$i].data';
    final version = record.data[0];
    final flags = record.data[1];
    if (version != protocol) throw _Refused(_invalid(field));
    if (flags & ~(_flagDeflate | _flagTombstone | _flagHigh) != 0) {
      throw _Refused(_invalid(field));
    }
    if (((flags & _flagTombstone) != 0) != record.deleted) {
      throw _Refused(_invalid(field));
    }
  }

  http.Response _push(FakePool pool, http.Request r, J body) {
    final sent = _sentProtocol(r);
    final records = _checkBatch(body);
    if (sent != pool.protocol) {
      return _err(409, 'protocol_mismatch', {'poolProtocol': pool.protocol});
    }
    for (var i = 0; i < records.length; i++) {
      _checkEnvelope(i, pool.protocol, records[i]);
      // A record sealed under an epoch the pool has not reached comes from a
      // rotation the server has not recorded yet.
      if (_epochOf(records[i].data) > pool.epoch) {
        return _err(409, 'epoch_conflict', {
          'field': 'records[$i].data',
          'currentEpoch': pool.epoch,
        });
      }
    }
    if (_now() >= pool.floorAt) {
      for (final w in records) {
        if (_epochOf(w.data) < pool.floor) {
          return _err(409, 'epoch_retired', {'recordFloor': pool.floor});
        }
      }
    }
    final accepted = <J>[];
    final conflicts = <J>[];
    final staged = <String, FakeRec>{};
    // The sequence is counted on a local, so a batch refused for its quota
    // leaves the pool's own counter where it was.
    var seq = pool.seq;
    var created = 0;
    var delta = 0;
    for (final w in records) {
      final cur = pool.records[w.id];
      final base = w.baseRev;
      if ((cur == null && base == 0) || (cur != null && cur.rev == base)) {
        seq++;
        staged[w.id] = FakeRec(base + 1, seq, w.deleted, w.text);
        accepted.add({'id': w.id, 'rev': base + 1, 'seq': seq});
        if (cur == null) created++;
        delta += w.data.length - (cur == null ? 0 : _decodedLength(cur.data));
      } else {
        conflicts.add({
          'id': w.id,
          'current': cur == null
              ? null
              : {
                  'id': w.id,
                  'rev': cur.rev,
                  'seq': cur.seq,
                  'deleted': cur.deleted,
                  'data': cur.data,
                },
        });
      }
    }
    if (delta > 0 && _poolBytes(pool) + delta > _poolBytesMax) {
      return _err(507, 'quota_exceeded', {'limit': _poolBytesMax});
    }
    if (created > 0 && pool.records.length + created > _poolRecordsMax) {
      return _err(507, 'quota_exceeded', {'limit': _poolRecordsMax});
    }
    pool.seq = seq;
    pool.records.addAll(staged);
    if (staged.isNotEmpty) _notify(pool.id, {'seq': pool.seq});
    return _json(200, {'accepted': accepted, 'conflicts': conflicts});
  }

  /// One page of records after `after`, at most `limit` of them. Both are
  /// whole numbers, read as the server's parser reads them; `after` is 0 or
  /// more and `limit` is 1 to 1000.
  http.Response _pull(FakePool pool, http.Request r) {
    final q = r.url.queryParameters;
    final afterText = q['after'];
    final after = afterText == null ? 0 : _wholeNumber(afterText);
    final limitText = q['limit'];
    final limit = limitText == null ? 500 : _wholeNumber(limitText);
    if (after == null || after < 0) {
      return _err(400, 'invalid_request', {'field': 'after'});
    }
    if (limit == null || limit < 1 || limit > 1000) {
      return _err(400, 'invalid_request', {'field': 'limit'});
    }
    final all = [
      for (final e in pool.records.entries)
        if (e.value.seq > after) e,
    ]..sort((a, b) => a.value.seq - b.value.seq);
    final page = all.take(limit).toList();
    return _json(200, {
      'records': [
        for (final e in page)
          {
            'id': e.key,
            'rev': e.value.rev,
            'seq': e.value.seq,
            'deleted': e.value.deleted,
            'data': e.value.data,
          },
      ],
      'cursor': page.isEmpty ? after : page.last.value.seq,
      'more': all.length > page.length,
    });
  }
}
