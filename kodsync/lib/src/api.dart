import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'blobs.dart';
import 'chain.dart';
import 'codec.dart';
import 'config.dart';
import 'errors.dart';
import 'tls/https_client.dart';

typedef Json = Map<String, Object?>;

/// Largest body read from any answer that is not a blob chunk. A pull page is
/// soft-capped at 8 MiB of record bytes, one record over, and base64 adds a
/// third, so 16 MiB clears every honest answer while still refusing a stream
/// that never ends.
const int kMaxAnswerBytes = 16 * 1024 * 1024;

/// Largest body read from a rendezvous list: 64 presences, each at most 1024
/// sealed bytes, base64 and JSON around them, with room to spare.
const int kMaxRendezvousBytes = 256 * 1024;

/// Longest server message kept in an exception.
const int kMaxServerText = 256;

/// Reads a response body, refusing one longer than [max] bytes while it is
/// still arriving.
Future<http.Response> _readBounded(
  http.StreamedResponse response,
  int max,
) async {
  final out = BytesBuilder(copy: false);
  await for (final chunk in response.stream) {
    if (out.length + chunk.length > max) {
      throw SyncApiException(
        response.statusCode,
        'malformed_response',
        'The server answer is larger than this client accepts.',
      );
    }
    out.add(chunk);
  }
  return http.Response.bytes(
    out.takeBytes(),
    response.statusCode,
    headers: response.headers,
    request: response.request,
  );
}

/// Builds a model from a server answer on [route]. Every body-to-model step
/// goes through here, so a missing field, a wrong type or bad base64 becomes
/// one typed error instead of a raw Dart error. Other errors are our bugs and
/// pass through unchanged.
T _answer<T>(String route, int status, T Function() read) {
  try {
    return read();
  } on Object catch (error) {
    if (error is TypeError ||
        error is FormatException ||
        error is RangeError ||
        error is ArgumentError) {
      throw SyncApiException(
        status,
        'malformed_response',
        'The server answer does not have the expected shape.',
        {'route': route},
      );
    }
    rethrow;
  }
}

/// Keeps a server-chosen string short and free of control characters, so it
/// can reach a log or a screen without changing what it says.
String _boundedText(String text) {
  final clean = text.replaceAll(RegExp(r'[\x00-\x1f\x7f]'), ' ');
  return clean.length <= kMaxServerText
      ? clean
      : '${clean.substring(0, kMaxServerText)}...';
}

/// A fresh challenge signed for one destructive call.
class Proof {
  const Proof(this.challenge, this.signature);

  final String challenge;
  final Uint8List signature;

  Json toJson() => {'challenge': challenge, 'signature': b64u(signature)};
}

class DeviceIn {
  const DeviceIn({
    required this.id,
    required this.signPub,
    required this.boxPub,
    required this.platform,
    required this.client,
    required this.library,
    required this.protocolMin,
    required this.protocolMax,
  });

  final String id;
  final Uint8List signPub;
  final Uint8List boxPub;
  final String platform;
  final String client;
  final String library;
  final int protocolMin;
  final int protocolMax;

  Json toJson() => {
    'id': id,
    'signPub': b64u(signPub),
    'boxPub': b64u(boxPub),
    'platform': platform,
    'client': client,
    'library': library,
    'protocolMin': protocolMin,
    'protocolMax': protocolMax,
  };
}

class Session {
  const Session({required this.token, required this.expiresAt});

  factory Session.fromJson(Json j) =>
      Session(token: j['token']! as String, expiresAt: j['expiresAt']! as int);

  final String token;

  /// Unix seconds.
  final int expiresAt;
}

class Challenge {
  const Challenge({required this.challenge, required this.expiresAt});

  final String challenge;
  final int expiresAt;
}

class SessionGrant {
  const SessionGrant({
    required this.session,
    required this.status,
    required this.poolProtocol,
  });

  final Session session;
  final String status;
  final int poolProtocol;
}

class PoolDevice {
  const PoolDevice({
    required this.id,
    required this.status,
    required this.signPub,
    required this.boxPub,
    required this.platform,
    required this.client,
    required this.library,
    required this.protocolMin,
    required this.protocolMax,
    required this.joinedOn,
    required this.joinedProtocol,
    required this.joinedLibrary,
    required this.lastSeenOn,
  });

  factory PoolDevice.fromJson(Json j) => PoolDevice(
    id: j['id']! as String,
    status: j['status']! as String,
    signPub: unb64u(j['signPub']! as String),
    boxPub: unb64u(j['boxPub']! as String),
    platform: j['platform']! as String,
    client: j['client']! as String,
    library: j['library']! as String,
    protocolMin: j['protocolMin']! as int,
    protocolMax: j['protocolMax']! as int,
    joinedOn: j['joinedOn'] as String?,
    joinedProtocol: j['joinedProtocol'] as int?,
    joinedLibrary: j['joinedLibrary'] as String?,
    lastSeenOn: j['lastSeenOn'] as String?,
  );

  final String id;

  /// `active` or `invited`.
  final String status;
  final Uint8List signPub;
  final Uint8List boxPub;
  final String platform;
  final String client;
  final String library;
  final int protocolMin;
  final int protocolMax;
  final String? joinedOn;
  final int? joinedProtocol;
  final String? joinedLibrary;
  final String? lastSeenOn;
}

/// The server's limits for one pool, from [PoolStatus.limits].
class PoolLimits {
  const PoolLimits({
    required this.poolBytes,
    required this.poolRecords,
    required this.poolDevices,
    required this.recordBytes,
    required this.batchRecords,
  });

  factory PoolLimits.fromJson(Json j) => PoolLimits(
    poolBytes: j['poolBytes']! as int,
    poolRecords: j['poolRecords']! as int,
    poolDevices: j['poolDevices']! as int,
    recordBytes: j['recordBytes']! as int,
    batchRecords: j['batchRecords']! as int,
  );

  /// Sealed bytes a pool may hold.
  final int poolBytes;

  /// Records a pool may hold.
  final int poolRecords;

  /// Devices a pool may hold, active and invited.
  final int poolDevices;

  /// Sealed bytes of one record.
  final int recordBytes;

  /// Records in one push.
  final int batchRecords;
}

/// A notice from the server for the person to read, such as an upgrade.
class SyncNotice {
  const SyncNotice({
    required this.code,
    required this.protocol,
    required this.message,
    this.sunset,
  });

  factory SyncNotice.fromJson(Json j) => SyncNotice(
    code: j['code']! as String,
    protocol: j['protocol'] as int?,
    message: j['message']! as String,
    sunset: j['sunset'] as String?,
  );

  /// `upgrade_available` or `protocol_deprecated`.
  final String code;

  /// The protocol version the notice is about; null when none.
  final int? protocol;

  /// The server's text, trimmed to a safe length. Show it as plain text.
  final String message;

  /// The day record writes are refused, `YYYY-MM-DD`; null when no day is
  /// set.
  final String? sunset;
}

/// One active device's signed acknowledgement of [epoch].
class EpochAck {
  const EpochAck({
    required this.deviceId,
    required this.epoch,
    required this.signature,
  });

  factory EpochAck.fromJson(Json j) => EpochAck(
    deviceId: j['deviceId']! as String,
    epoch: j['epoch']! as int,
    signature: unb64u(j['signature']! as String),
  );

  final String deviceId;
  final int epoch;
  final Uint8List signature;
}

class PoolInfo {
  const PoolInfo({
    required this.poolId,
    required this.app,
    required this.protocol,
    required this.currentEpoch,
    required this.recordFloor,
    required this.recordHead,
    required this.rotationDue,
    this.rotationDueBy,
    required this.createdOn,
    required this.lastWriteOn,
    required this.recordCount,
    required this.bytes,
    required this.recoverySignPub,
    required this.recoveryBoxPub,
    required this.recoveryAttempt,
    required this.ownerId,
    required this.devices,
    required this.limits,
    required this.notices,
  });

  factory PoolInfo.fromJson(Json j) {
    final recovery = j['recovery']! as Json;
    return PoolInfo(
      poolId: j['poolId']! as String,
      app: j['app']! as String,
      protocol: j['protocol']! as int,
      currentEpoch: j['currentEpoch']! as int,
      recordFloor: j['recordFloor']! as int,
      recordHead: j['recordHead']! as int,
      rotationDue: j['rotationDue']! as bool,
      rotationDueBy: j['rotationDueBy'] as String?,
      createdOn: j['createdOn'] as String?,
      lastWriteOn: j['lastWriteOn'] as String?,
      recordCount: j['recordCount']! as int,
      bytes: j['bytes']! as int,
      recoverySignPub: unb64u(recovery['signPub']! as String),
      recoveryBoxPub: unb64u(recovery['boxPub']! as String),
      recoveryAttempt: j['recoveryAttempt'] == null
          ? null
          : RecoveryAttempt.fromJson(j['recoveryAttempt']! as Json),
      ownerId: j['ownerId']! as String,
      devices: [
        for (final d in j['devices']! as List<Object?>)
          PoolDevice.fromJson(d! as Json),
      ],
      limits: PoolLimits.fromJson(j['limits']! as Json),
      notices: [
        for (final n in (j['notices'] as List<Object?>?) ?? const [])
          SyncNotice.fromJson(n! as Json),
      ],
    );
  }

  final String poolId;
  final String app;
  final int protocol;

  /// The oldest epoch the server still keeps records and wraps for. Devices
  /// drop their older keys once it passes them.
  final int recordFloor;

  /// The newest record seq the server holds.
  final int recordHead;
  final int currentEpoch;
  final bool rotationDue;

  /// The device, besides the owner, that may rotate while the pool is due.
  /// Null when only the owner may rotate.
  final String? rotationDueBy;
  final String? createdOn;
  final String? lastWriteOn;
  final int recordCount;
  final int bytes;
  final Uint8List recoverySignPub;
  final Uint8List recoveryBoxPub;

  /// The recovery the server holds open, or null.
  final RecoveryAttempt? recoveryAttempt;
  final String ownerId;

  final List<PoolDevice> devices;
  final PoolLimits limits;
  final List<SyncNotice> notices;
}

class ServerMeta {
  const ServerMeta({
    required this.server,
    required this.api,
    required this.protocolMin,
    required this.protocolMax,
    required this.protocolRecommended,
    required this.notices,
    this.relay = false,
  });

  final String server;
  final int api;
  final int protocolMin;
  final int protocolMax;
  final int protocolRecommended;
  final List<SyncNotice> notices;

  /// Whether the server runs the WebSocket relay, so a peer can listen on it.
  final bool relay;
}

/// The address and the signed time a rendezvous post is answered with.
class RendezvousPut {
  const RendezvousPut({
    required this.expiresAt,
    required this.observed,
    required this.observedPort,
  });

  final int expiresAt;

  /// The caller's address as the server reads it, null when unknown.
  final String? observed;

  /// The caller's source port as the server reads it, null behind a trusted
  /// proxy, which sends an address and no port.
  final int? observedPort;
}

/// One live presence under a topic, as the server stored it.
class RendezvousEntry {
  const RendezvousEntry({required this.presence, required this.expiresAt});

  final Uint8List presence;
  final int expiresAt;
}

class EpochBlob {
  const EpochBlob(this.epoch, this.blob);

  factory EpochBlob.fromJson(Json j) =>
      EpochBlob(j['epoch']! as int, unb64u(j['blob']! as String));

  final int epoch;
  final Uint8List blob;

  Json toJson() => {'epoch': epoch, 'blob': b64u(blob)};
}

class RecipientBlob {
  const RecipientBlob(this.recipient, this.blob);

  final String recipient;
  final Uint8List blob;

  Json toJson() => {'recipient': recipient, 'blob': b64u(blob)};
}

class PoolCreated {
  const PoolCreated({required this.session, required this.pool});

  final Session session;
  final PoolInfo pool;
}

/// A recovery the server holds open. The times are the server's clock:
/// [completesAt] is when the device may complete, not a client estimate.
class RecoveryAttempt {
  const RecoveryAttempt({
    required this.deviceId,
    required this.client,
    required this.platform,
    required this.startedAt,
    required this.completesAt,
  });

  factory RecoveryAttempt.fromJson(Json j) => RecoveryAttempt(
    deviceId: j['deviceId']! as String,
    client: j['client']! as String,
    platform: j['platform']! as String,
    startedAt: _serverTime(j['startedAt']! as int),
    completesAt: _serverTime(j['completesAt']! as int),
  );

  /// The device that started the recovery, not necessarily one the person
  /// owns.
  final String deviceId;

  /// The app and version that device reported.
  final String client;

  /// The platform that device reported.
  final String platform;

  /// When the recovery started, in UTC.
  final DateTime startedAt;

  /// When that device may complete the recovery, in UTC. The wait is 72 hours.
  final DateTime completesAt;
}

DateTime _serverTime(int unixSeconds) =>
    DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true);

class Recovered {
  const Recovered({
    required this.session,
    required this.pool,
    required this.wraps,
  });

  final Session session;
  final PoolInfo pool;
  final List<EpochBlob> wraps;
}

class OfferInfo {
  const OfferInfo({
    required this.app,
    required this.hello,
    required this.expiresAt,
    required this.state,
    required this.answer,
    required this.reveal,
  });

  final String app;
  final Uint8List hello;
  final int expiresAt;

  /// The member's sealed answer, once a member answered.
  final Uint8List? answer;

  /// `waiting`, `welcomed` or `collected`.
  final String state;

  /// The new device's sealed nonce, once revealed.
  final Uint8List? reveal;
}

class WelcomePoll {
  const WelcomePoll.waiting({required this.expiresAt})
    : poolId = null,
      welcome = null,
      inviteExpiresAt = null;

  const WelcomePoll.ready({
    required String this.poolId,
    required Uint8List this.welcome,
    required this.inviteExpiresAt,
  }) : expiresAt = null;

  final String? poolId;
  final Uint8List? welcome;
  final int? inviteExpiresAt;
  final int? expiresAt;
}

class RecordWrite {
  const RecordWrite({
    required this.id,
    required this.baseRev,
    required this.deleted,
    required this.data,
  });

  final String id;
  final int baseRev;
  final bool deleted;
  final Uint8List data;

  Json toJson() => {
    'id': id,
    'baseRev': baseRev,
    'deleted': deleted,
    'data': b64u(data),
  };
}

class ServerRecord {
  const ServerRecord({
    required this.id,
    required this.rev,
    required this.seq,
    required this.deleted,
    required this.data,
  });

  factory ServerRecord.fromJson(Json j) => ServerRecord(
    id: j['id']! as String,
    rev: j['rev']! as int,
    seq: j['seq']! as int,
    deleted: j['deleted']! as bool,
    data: unb64u(j['data']! as String),
  );

  final String id;
  final int rev;
  final int seq;
  final bool deleted;
  final Uint8List data;
}

class Accepted {
  const Accepted(this.id, this.rev, this.seq);

  final String id;
  final int rev;
  final int seq;
}

class RecordConflict {
  const RecordConflict(this.id, this.current);

  final String id;

  /// Null when the record is missing on the server.
  final ServerRecord? current;
}

class PushResult {
  const PushResult({required this.accepted, required this.conflicts});

  final List<Accepted> accepted;
  final List<RecordConflict> conflicts;
}

class PullResult {
  const PullResult({
    required this.records,
    required this.cursor,
    required this.more,
  });

  final List<ServerRecord> records;
  final int cursor;
  final bool more;
}

/// The entries a chain read returned, with the head they were read against.
class ChainPage {
  const ChainPage({
    required this.entries,
    required this.head,
    required this.more,
  });

  /// `receivedAt` is the server's receipt time in Unix seconds, null for
  /// entries stored before the server kept one.
  final List<({int seq, Uint8List entry, int? receivedAt})> entries;
  final ChainHead head;

  /// Whether entries follow this page: read on after the last `seq`.
  final bool more;
}

/// One method per HTTP route of API v1. Throws [SyncApiException] for every
/// non-2xx answer.
class SyncApi {
  SyncApi(this.server, {http.Client? client})
    : _http = client ?? ProfileHttpClient(),
      _ownsClient = client == null {
    checkServer(server);
  }

  final Uri server;
  final http.Client _http;
  final bool _ownsClient;

  void close() {
    if (_ownsClient) _http.close();
  }

  Uri _uri(String path, [Map<String, String>? query]) {
    final base = server.path.endsWith('/')
        ? server.path.substring(0, server.path.length - 1)
        : server.path;
    return Uri(
      scheme: server.scheme,
      host: server.host,
      port: server.hasPort ? server.port : null,
      path: '$base$path',
      queryParameters: query,
    );
  }

  Future<http.Response> _exchange(
    String method,
    String path, {
    String? token,
    Json? body,
    Uint8List? raw,
    Map<String, String>? query,
    int? protocol,
    int maxBytes = kMaxAnswerBytes,
  }) async {
    // A redirect would carry the bearer token to wherever it points.
    final request = http.Request(method, _uri(path, query))
      ..followRedirects = false;
    request.headers['Accept'] = 'application/json';
    if (token != null) request.headers['Authorization'] = 'Bearer $token';
    if (protocol != null) request.headers['Kodsync-Protocol'] = '$protocol';
    if (body != null) {
      request.headers['Content-Type'] = 'application/json';
      request.body = jsonEncode(body);
    }
    if (raw != null) {
      request.headers['Content-Type'] = 'application/octet-stream';
      request.bodyBytes = raw;
    }
    return _readBounded(await _http.send(request), maxBytes);
  }

  /// Returns [response] when it is 2xx; otherwise throws its API error.
  static http.Response _check(http.Response response) {
    if (response.statusCode >= 200 && response.statusCode < 300) {
      return response;
    }
    throw _failure(
      response.statusCode,
      response.headers,
      utf8.decode(response.bodyBytes, allowMalformed: true),
    );
  }

  static Json _parse(String text) {
    if (text.isEmpty) return const {};
    try {
      final decoded = jsonDecode(text);
      return decoded is Json ? decoded : const {};
    } on FormatException {
      return const {};
    }
  }

  /// Strict UTF-8, so a body that is not UTF-8 reads as an empty answer. Its
  /// model step then reports it as malformed rather than a raw FormatException.
  static Json _parseBytes(List<int> bytes) {
    try {
      return _parse(utf8.decode(bytes));
    } on FormatException {
      return const {};
    }
  }

  /// The error a refused call throws, from the status, headers and body.
  static SyncApiException _failure(
    int status,
    Map<String, String> headers,
    String text,
  ) {
    final error = _parse(text)['error'];
    final details = <String, Object?>{};
    var code = 'http_$status';
    var message = 'HTTP $status';
    if (error is Json) {
      details.addAll(error);
      final rawCode = details.remove('code');
      if (rawCode is String) code = _boundedText(rawCode);
      final rawMessage = details.remove('message');
      if (rawMessage is String) message = _boundedText(rawMessage);
    }
    final retry = headers['retry-after'];
    if (retry != null) details['retryAfter'] = int.tryParse(retry);
    return SyncApiException(status, code, message, details);
  }

  /// The live change stream's response, once the server accepts it. A refusal
  /// throws here, read the same way as every other call.
  Future<http.StreamedResponse> openEvents(String poolId, String token) async {
    final request = http.Request('GET', _uri('/v1/pools/$poolId/events'))
      ..followRedirects = false;
    request.headers['Accept'] = 'text/event-stream';
    request.headers['Authorization'] = 'Bearer $token';
    final response = await _http.send(request);
    if (response.statusCode == 200) return response;
    final text = utf8.decode(
      (await _readBounded(response, kMaxAnswerBytes)).bodyBytes,
      allowMalformed: true,
    );
    throw _failure(response.statusCode, response.headers, text);
  }

  Future<({int status, Json body})> _send(
    String method,
    String path, {
    String? token,
    Json? body,
    Map<String, String>? query,
    int? protocol,
  }) async {
    final response = _check(
      await _exchange(
        method,
        path,
        token: token,
        body: body,
        query: query,
        protocol: protocol,
      ),
    );
    return (status: response.statusCode, body: _parseBytes(response.bodyBytes));
  }

  /// A redirect is not followed, so it answers a non-200 and the check fails.
  Future<bool> health() async {
    final request = http.Request('GET', _uri('/healthz'))
      ..followRedirects = false;
    final r = await _readBounded(await _http.send(request), kMaxAnswerBytes);
    return r.statusCode == 200;
  }

  Future<ServerMeta> meta() async {
    final r = await _send('GET', '/v1/meta');
    final j = r.body;
    return _answer('GET /v1/meta', r.status, () {
      final p = j['protocol']! as Json;
      return ServerMeta(
        server: j['server']! as String,
        api: j['api']! as int,
        protocolMin: p['min']! as int,
        protocolMax: p['max']! as int,
        protocolRecommended: p['recommended']! as int,
        notices: [
          for (final n in (j['notices'] as List<Object?>?) ?? const [])
            SyncNotice.fromJson(n! as Json),
        ],
        relay: j['relay'] == true,
      );
    });
  }

  /// Posts a sealed presence under [topic], 32 bytes. The server answers the
  /// caller's address as the server reads it.
  Future<RendezvousPut> putPresence(Uint8List topic, Uint8List presence) async {
    final r = await _send(
      'PUT',
      '/v1/rendezvous/${b64u(topic)}',
      body: {'presence': b64u(presence)},
    );
    return _putAnswer(r.status, r.body);
  }

  RendezvousPut _putAnswer(int status, Json j) {
    return _answer('PUT /v1/rendezvous/{topic}', status, () {
      return RendezvousPut(
        expiresAt: j['expiresAt']! as int,
        observed: j['observed'] as String?,
        observedPort: j['observedPort'] as int?,
      );
    });
  }

  /// The live presences under [topic]. Answers are capped well below the
  /// general answer cap: 64 presences of at most 1024 sealed bytes each.
  Future<List<RendezvousEntry>> listPresences(Uint8List topic) async {
    final response = _check(
      await _exchange(
        'GET',
        '/v1/rendezvous/${b64u(topic)}',
        maxBytes: kMaxRendezvousBytes,
      ),
    );
    final j = _parseBytes(response.bodyBytes);
    return _answer('GET /v1/rendezvous/{topic}', response.statusCode, () {
      return [
        for (final p in (j['presences']! as List<Object?>).cast<Json>())
          RendezvousEntry(
            presence: unb64u(p['presence']! as String),
            expiresAt: p['expiresAt']! as int,
          ),
      ];
    });
  }

  Future<Challenge> challenge() async {
    final r = await _send('POST', '/v1/challenges');
    final j = r.body;
    return _answer(
      'POST /v1/challenges',
      r.status,
      () => Challenge(
        challenge: j['challenge']! as String,
        expiresAt: j['expiresAt']! as int,
      ),
    );
  }

  Future<PoolCreated> createPool({
    required String poolId,
    required String app,
    required int protocol,
    required Uint8List recoverySignPub,
    required Uint8List recoveryBoxPub,
    required Uint8List recoveryWrapCommit,
    required List<EpochBlob> recoveryWraps,
    required DeviceIn device,
    required Uint8List chain,
    String? entitlement,
  }) async {
    final r = await _send(
      'POST',
      '/v1/pools',
      body: {
        'poolId': poolId,
        'app': app,
        'protocol': protocol,
        'recovery': {
          'signPub': b64u(recoverySignPub),
          'boxPub': b64u(recoveryBoxPub),
          'wrapCommit': b64u(recoveryWrapCommit),
          'wraps': [for (final w in recoveryWraps) w.toJson()],
        },
        'device': device.toJson(),
        'chain': b64u(chain),
        'entitlement': ?entitlement,
      },
    );
    final j = r.body;
    return _answer(
      'POST /v1/pools',
      r.status,
      () => PoolCreated(
        session: Session.fromJson(j['session']! as Json),
        pool: PoolInfo.fromJson(j['pool']! as Json),
      ),
    );
  }

  Future<SessionGrant> createSession({
    required String poolId,
    required String deviceId,
    required String challenge,
    required Uint8List signature,
    required String client,
    required String library,
    required int protocolMin,
    required int protocolMax,
  }) async {
    final r = await _send(
      'POST',
      '/v1/sessions',
      body: {
        'poolId': poolId,
        'deviceId': deviceId,
        'challenge': challenge,
        'signature': b64u(signature),
        'client': client,
        'library': library,
        'protocolMin': protocolMin,
        'protocolMax': protocolMax,
      },
    );
    final j = r.body;
    return _answer(
      'POST /v1/sessions',
      r.status,
      () => SessionGrant(
        session: Session.fromJson(j['session']! as Json),
        status: j['status']! as String,
        poolProtocol: j['poolProtocol']! as int,
      ),
    );
  }

  Future<PoolInfo> poolInfo(String poolId, String token) async {
    final r = await _send('GET', '/v1/pools/$poolId', token: token);
    return _answer(
      'GET /v1/pools/{poolId}',
      r.status,
      () => PoolInfo.fromJson(r.body),
    );
  }

  /// Replaces this device's keys. [chain] is the rekey entry: the new keys
  /// and their signature ride in its payload.
  Future<void> rekey(
    String poolId,
    String deviceId,
    String token, {
    required Uint8List chain,
  }) async {
    await _send(
      'POST',
      '/v1/pools/$poolId/devices/$deviceId/keys',
      token: token,
      body: {'chain': b64u(chain)},
    );
  }

  /// Registers a feed pool from its genesis entry. The pool's files follow
  /// through [putFile]. Returns the creator's session.
  Future<Session> createFeedPool({
    required String poolId,
    required String app,
    required int protocol,
    required DeviceIn device,
    required Uint8List chain,
    String? entitlement,
  }) async {
    final r = await _send(
      'POST',
      '/v1/feed-pools',
      body: {
        'poolId': poolId,
        'app': app,
        'protocol': protocol,
        'device': device.toJson(),
        'chain': b64u(chain),
        'entitlement': ?entitlement,
      },
    );
    return _answer(
      'POST /v1/feed-pools',
      r.status,
      () => Session.fromJson(r.body['session']! as Json),
    );
  }

  /// The names one level below [dir] in a feed pool's files.
  Future<List<String>> listFiles(
    String poolId,
    String dir,
    String token,
  ) async {
    final r = await _send(
      'GET',
      '/v1/pools/$poolId/files',
      token: token,
      query: {'dir': dir},
    );
    return _answer(
      'GET /v1/pools/{poolId}/files',
      r.status,
      () => [for (final n in r.body['names']! as List<Object?>) n! as String],
    );
  }

  /// A feed pool file and the server's write time, or null when absent.
  Future<({Uint8List bytes, int writtenMs})?> getFile(
    String poolId,
    String path,
    String token,
  ) async {
    final response = await _exchange(
      'GET',
      '/v1/pools/$poolId/files/$path',
      token: token,
    );
    if (response.statusCode == 404) return null;
    _check(response);
    final written = int.tryParse(
      response.headers['x-kodsync-written-ms'] ?? '',
    );
    if (written == null) {
      throw const SyncApiException(
        200,
        'malformed_answer',
        'the file came without its write time',
      );
    }
    return (bytes: response.bodyBytes, writtenMs: written);
  }

  /// Writes a feed pool file once: false when the path holds one already.
  Future<bool> putFile(
    String poolId,
    String path,
    Uint8List bytes,
    String token,
  ) async {
    final response = await _exchange(
      'PUT',
      '/v1/pools/$poolId/files/$path',
      token: token,
      raw: bytes,
    );
    if (response.statusCode == 409) return false;
    _check(response);
    return true;
  }

  /// Removes a feed pool file, or a folder with everything in it.
  Future<void> deleteFile(String poolId, String path, String token) async {
    await _send('DELETE', '/v1/pools/$poolId/files/$path', token: token);
  }

  /// [proof] signs purpose `delete-pool` with the caller's own device id.
  Future<void> deletePool(String poolId, String token, Proof proof) async {
    await _send(
      'DELETE',
      '/v1/pools/$poolId',
      token: token,
      body: proof.toJson(),
    );
  }

  /// [chain] is the remove entry, signed by the token's device: the owner
  /// removes another device, or a device removes itself.
  Future<void> removeDevice(
    String poolId,
    String deviceId,
    String token, {
    required Uint8List chain,
  }) async {
    await _send(
      'DELETE',
      '/v1/pools/$poolId/devices/$deviceId',
      token: token,
      body: {'chain': b64u(chain)},
    );
  }

  /// The public chain head: sequence and hash of the newest entry. Needs no
  /// token, so a device that is not yet a member can build its recovery entry.
  Future<ChainHead> chainHead(String poolId) async {
    final r = await _send('GET', '/v1/pools/$poolId/chain/head');
    final j = r.body;
    return _answer(
      'GET /v1/pools/{poolId}/chain/head',
      r.status,
      () => ChainHead(j['seq']! as int, unb64u(j['hash']! as String)),
    );
  }

  /// One page of entries above [after] (exclusive), or from genesis when
  /// [after] is null, at most [limit] of them, with the head they were read
  /// against. [ChainPage.more] says whether entries follow.
  Future<ChainPage> chain(
    String poolId,
    String token, {
    int? after,
    int? limit,
  }) async {
    final r = await _send(
      'GET',
      '/v1/pools/$poolId/chain',
      token: token,
      query: {'after': ?after?.toString(), 'limit': ?limit?.toString()},
    );
    final j = r.body;
    return _answer('GET /v1/pools/{poolId}/chain', r.status, () {
      final head = j['head']! as Json;
      return ChainPage(
        entries: [
          for (final e in (j['entries']! as List<Object?>).cast<Json>())
            (
              seq: e['seq']! as int,
              entry: unb64u(e['entry']! as String),
              receivedAt: e['receivedAt'] as int?,
            ),
        ],
        head: ChainHead(head['seq']! as int, unb64u(head['hash']! as String)),
        more: j['more']! as bool,
      );
    });
  }

  /// [chain] is the owner entry, signed by the token's device. It names the
  /// new owner.
  Future<void> transferOwnership(
    String poolId,
    String token, {
    required Uint8List chain,
  }) async {
    await _send(
      'POST',
      '/v1/pools/$poolId/owner',
      token: token,
      body: {'chain': b64u(chain)},
    );
  }

  /// Returns the new current epoch. [chain] is the rotate entry.
  Future<int> postEpoch(
    String poolId,
    String token, {
    required int epoch,
    required List<RecipientBlob> wraps,
    required Uint8List recoveryBoxPub,
    required Uint8List chain,
  }) async {
    final r = await _send(
      'POST',
      '/v1/pools/$poolId/epochs',
      token: token,
      body: {
        'epoch': epoch,
        'wraps': [for (final w in wraps) w.toJson()],
        'recoveryBoxPub': b64u(recoveryBoxPub),
        'chain': b64u(chain),
      },
    );
    final j = r.body;
    return _answer(
      'POST /v1/pools/{poolId}/epochs',
      r.status,
      () => j['currentEpoch']! as int,
    );
  }

  /// Says this device has re-sealed its records under [epoch] and dropped the
  /// older record keys it can spare. Once every active device has said so,
  /// the server raises the record floor.
  Future<void> ackEpoch(
    String poolId,
    String token,
    int epoch, {
    required Uint8List signature,
  }) async {
    await _send(
      'POST',
      '/v1/pools/$poolId/epochs/$epoch/ack',
      token: token,
      body: {'signature': b64u(signature)},
    );
  }

  /// The signed acknowledgements of the pool's active devices.
  Future<List<EpochAck>> epochAcks(String poolId, String token) async {
    final r = await _send('GET', '/v1/pools/$poolId/epoch-acks', token: token);
    final j = r.body;
    return _answer(
      'GET /v1/pools/{poolId}/epoch-acks',
      r.status,
      () => [
        for (final a in j['acks']! as List<Object?>)
          EpochAck.fromJson(a! as Json),
      ],
    );
  }

  Future<List<EpochBlob>> wraps(
    String poolId,
    String token, {
    required int after,
  }) async {
    final r = await _send(
      'GET',
      '/v1/pools/$poolId/wraps',
      token: token,
      query: {'after': '$after'},
    );
    final j = r.body;
    return _answer(
      'GET /v1/pools/{poolId}/wraps',
      r.status,
      () => [
        for (final w in j['wraps']! as List<Object?>)
          EpochBlob.fromJson(w! as Json),
      ],
    );
  }

  /// [chain] is the kit entry, signed by the owner.
  Future<void> putRecovery(
    String poolId,
    String token, {
    required Uint8List signPub,
    required Uint8List boxPub,
    required Uint8List wrapCommit,
    required List<EpochBlob> wraps,
    required Uint8List chain,
  }) async {
    await _send(
      'PUT',
      '/v1/pools/$poolId/recovery',
      token: token,
      body: {
        'signPub': b64u(signPub),
        'boxPub': b64u(boxPub),
        'wrapCommit': b64u(wrapCommit),
        'wraps': [for (final w in wraps) w.toJson()],
        'chain': b64u(chain),
      },
    );
  }

  /// The sealed kit package under [kitId]. Throws [SyncApiException] with
  /// status 404 when the server holds none.
  Future<Uint8List> getKit(Uint8List kitId) async {
    final r = await _send('GET', '/v1/kits/${b64u(kitId)}');
    return unb64u(r.body['package']! as String);
  }

  /// [chain] is the recover-start entry, signed by the recovery kit.
  /// Opens a recovery. The device gets no session until [recoverComplete].
  Future<RecoveryAttempt> recover(
    String poolId, {
    required DeviceIn device,
    required Uint8List chain,
  }) async {
    final r = await _send(
      'POST',
      '/v1/pools/$poolId/recover',
      body: {'device': device.toJson(), 'chain': b64u(chain)},
    );
    final j = r.body;
    return _answer(
      'POST /v1/pools/{poolId}/recover',
      r.status,
      () => RecoveryAttempt.fromJson(j['recovery']! as Json),
    );
  }

  /// Completes the open recovery once its wait has passed on the server.
  Future<Recovered> recoverComplete(
    String poolId, {
    required Uint8List chain,
  }) async {
    final r = await _send(
      'POST',
      '/v1/pools/$poolId/recover/complete',
      body: {'chain': b64u(chain)},
    );
    final j = r.body;
    return _answer(
      'POST /v1/pools/{poolId}/recover/complete',
      r.status,
      () => Recovered(
        session: Session.fromJson(j['session']! as Json),
        pool: PoolInfo.fromJson(j['pool']! as Json),
        wraps: [
          for (final w in j['wraps']! as List<Object?>)
            EpochBlob.fromJson(w! as Json),
        ],
      ),
    );
  }

  /// Vetoes the open recovery of [deviceId]. The chain entry is signed by the
  /// member making the call.
  Future<void> recoverCancel(
    String poolId,
    String deviceId,
    String token, {
    required Uint8List chain,
  }) async {
    await _send(
      'POST',
      '/v1/pools/$poolId/recover/$deviceId/cancel',
      token: token,
      body: {'chain': b64u(chain)},
    );
  }

  /// Returns the expiry in Unix seconds.
  /// [owner] is the secret that alone may later cancel the offer or collect
  /// its welcome.
  Future<int> putOffer(
    String offerId, {
    required String app,
    required Uint8List hello,
    required String owner,
  }) async {
    final r = await _send(
      'PUT',
      '/v1/offers/$offerId',
      token: owner,
      body: {'app': app, 'hello': b64u(hello)},
    );
    final j = r.body;
    return _answer(
      'PUT /v1/offers/{offerId}',
      r.status,
      () => j['expiresAt']! as int,
    );
  }

  Future<OfferInfo> getOffer(String offerId) async {
    final r = await _send('GET', '/v1/offers/$offerId');
    final j = r.body;
    return _answer(
      'GET /v1/offers/{offerId}',
      r.status,
      () => OfferInfo(
        app: j['app']! as String,
        hello: unb64u(j['hello']! as String),
        expiresAt: j['expiresAt']! as int,
        state: j['state']! as String,
        answer: j['answer'] == null ? null : unb64u(j['answer']! as String),
        reveal: j['reveal'] == null ? null : unb64u(j['reveal']! as String),
      ),
    );
  }

  Future<void> deleteOffer(String offerId, String owner) async {
    await _send('DELETE', '/v1/offers/$offerId', token: owner);
  }

  Future<void> putAnswer(
    String poolId,
    String offerId,
    String token,
    Uint8List answer,
  ) async {
    await _send(
      'PUT',
      '/v1/pools/$poolId/offers/$offerId/answer',
      token: token,
      body: {'answer': b64u(answer)},
    );
  }

  Future<void> putReveal(String offerId, String owner, Uint8List reveal) async {
    await _send(
      'PUT',
      '/v1/offers/$offerId/reveal',
      token: owner,
      body: {'reveal': b64u(reveal)},
    );
  }

  Future<void> postWelcome(
    String poolId,
    String offerId,
    String token, {
    required DeviceIn device,
    required Uint8List welcome,
    required int epoch,
    required Uint8List chain,
  }) async {
    await _send(
      'PUT',
      '/v1/pools/$poolId/offers/$offerId',
      token: token,
      body: {
        'device': device.toJson(),
        'welcome': b64u(welcome),
        'epoch': epoch,
        'chain': b64u(chain),
      },
    );
  }

  Future<WelcomePoll> getWelcome(String offerId, String owner) async {
    final r = await _send('GET', '/v1/offers/$offerId/welcome', token: owner);
    final j = r.body;
    return _answer('GET /v1/offers/{offerId}/welcome', r.status, () {
      if (r.status == 202) {
        return WelcomePoll.waiting(expiresAt: j['expiresAt'] as int?);
      }
      return WelcomePoll.ready(
        poolId: j['poolId']! as String,
        welcome: unb64u(j['welcome']! as String),
        inviteExpiresAt: j['inviteExpiresAt'] as int?,
      );
    });
  }

  /// Stores one sealed chunk. The server answers `413 chunk_too_large` or
  /// `400` for any body that is not exactly one sealed chunk.
  Future<void> putBlobChunk(
    String poolId,
    String token, {
    required String blobId,
    required int index,
    required Uint8List sealed,
    required int protocol,
  }) async {
    _check(
      await _exchange(
        'PUT',
        '/v1/pools/$poolId/blobs/$blobId/chunks/$index',
        token: token,
        raw: sealed,
        protocol: protocol,
      ),
    );
  }

  Future<Uint8List> getBlobChunk(
    String poolId,
    String token, {
    required String blobId,
    required int index,
  }) async {
    final r = _check(
      await _exchange(
        'GET',
        '/v1/pools/$poolId/blobs/$blobId/chunks/$index',
        token: token,
        maxBytes: kBlobSealedBytes,
      ),
    );
    return r.bodyBytes;
  }

  /// The chunk numbers the server holds for a blob.
  Future<Set<int>> blobChunks(
    String poolId,
    String token, {
    required String blobId,
  }) async {
    final r = await _send(
      'GET',
      '/v1/pools/$poolId/blobs/$blobId',
      token: token,
    );
    final j = r.body;
    return _answer(
      'GET /v1/pools/{poolId}/blobs/{blobId}',
      r.status,
      () => {for (final n in j['chunks']! as List<Object?>) n! as int},
    );
  }

  Future<void> deleteBlob(
    String poolId,
    String token, {
    required String blobId,
  }) async {
    await _send('DELETE', '/v1/pools/$poolId/blobs/$blobId', token: token);
  }

  Future<PushResult> pushRecords(
    String poolId,
    String token, {
    required int protocol,
    required List<RecordWrite> records,
  }) async {
    final r = await _send(
      'POST',
      '/v1/pools/$poolId/records',
      token: token,
      protocol: protocol,
      body: {
        'records': [for (final r in records) r.toJson()],
      },
    );
    final j = r.body;
    return _answer(
      'POST /v1/pools/{poolId}/records',
      r.status,
      () => PushResult(
        accepted: [
          for (final a in (j['accepted']! as List<Object?>).cast<Json>())
            Accepted(a['id']! as String, a['rev']! as int, a['seq']! as int),
        ],
        conflicts: [
          for (final c in (j['conflicts']! as List<Object?>).cast<Json>())
            RecordConflict(
              c['id']! as String,
              c['current'] == null
                  ? null
                  : ServerRecord.fromJson(c['current']! as Json),
            ),
        ],
      ),
    );
  }

  Future<PullResult> pullRecords(
    String poolId,
    String token, {
    required int after,
    int limit = 500,
  }) async {
    final r = await _send(
      'GET',
      '/v1/pools/$poolId/records',
      token: token,
      query: {'after': '$after', 'limit': '$limit'},
    );
    final j = r.body;
    return _answer('GET /v1/pools/{poolId}/records', r.status, () {
      final records = [
        for (final r in j['records']! as List<Object?>)
          ServerRecord.fromJson(r! as Json),
      ];
      // A page longer than asked for is refused, so one answer cannot hold
      // more records than the client chose to read at once.
      if (records.length > limit) {
        throw SyncApiException(
          r.status,
          'malformed_response',
          'The page holds more records than requested.',
        );
      }
      return PullResult(
        records: records,
        cursor: j['cursor']! as int,
        more: j['more']! as bool,
      );
    });
  }
}
