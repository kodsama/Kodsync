import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'codec.dart';
import 'config.dart';
import 'errors.dart';
import 'folder_store.dart' show kMaxFileBytes;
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
    if (error is TypeError || error is FormatException) {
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
/// can reach a log or a screen without changing what it says. Bidi overrides
/// and isolates go too: they reorder the text that follows them on a screen.
String _boundedText(String text) {
  final clean = text.replaceAll(_unsafeText, ' ');
  if (clean.length <= kMaxServerText) return clean;
  var cut = kMaxServerText;
  // A cut between the two halves of a surrogate pair would leave a lone half.
  final last = clean.codeUnitAt(cut - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut--;
  return '${clean.substring(0, cut)}...';
}

final RegExp _unsafeText = RegExp(
  '[\\x00-\\x1f\\x7f-\\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]',
);

/// One path segment, percent-encoded so a `/` in it stays inside it. An empty,
/// `.` or `..` segment is refused: a URL parser resolves the last two into
/// another path, and the bearer token would go with the request.
String _segment(String name) {
  if (name.isEmpty || name == '.' || name == '..') {
    throw KodsyncException('not a path segment: ${shown(name)}');
  }
  return Uri.encodeComponent(name);
}

/// [path] as its encoded segments, joined by `/`.
String _filePath(String path) => path.split('/').map(_segment).join('/');

final RegExp _writtenMsText = RegExp(r'^[0-9]+$');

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

/// What a Kodsync server reports at `GET /v1/meta`, which needs no sign-in.
class ServerMeta {
  const ServerMeta({
    required this.server,
    required this.api,
    required this.protocolMin,
    required this.protocolMax,
    required this.protocolRecommended,
    this.relay = false,
  });

  /// The server's name, `kodsync`.
  final String server;

  /// The HTTP API version.
  final int api;

  /// The oldest and the newest pool protocol the server accepts, and the one
  /// it recommends for a new pool.
  final int protocolMin;
  final int protocolMax;
  final int protocolRecommended;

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

  final int epoch;
  final Uint8List blob;
}

/// An open recovery. The times are the route's clock: [completesAt] is when
/// the device may complete, not a client estimate.
class RecoveryAttempt {
  const RecoveryAttempt({
    required this.deviceId,
    required this.client,
    required this.platform,
    required this.startedAt,
    required this.completesAt,
  });

  /// The device that started the recovery, not necessarily one the person
  /// owns.
  final String deviceId;

  /// The app and version that device reported. Null on a member: the
  /// recovery entry it reads does not name them.
  final String? client;

  /// The platform that device reported, null on a member as [client] is.
  final String? platform;

  /// When the recovery started, in UTC.
  final DateTime startedAt;

  /// When that device may complete the recovery, in UTC. The wait is 72 hours.
  final DateTime completesAt;
}

/// One method per HTTP route of API v1. Throws [SyncApiException] for a non-2xx
/// answer, and for an answer too large or of the wrong shape. A path segment
/// that is empty, `.` or `..` throws [KodsyncException] before any request.
/// A failure to reach the server throws the transport's own error (a socket,
/// HTTP client, TLS or peer-session failure), or a [TimeoutException] when the
/// answer takes longer than [requestTimeout]; the stores turn each into a
/// [RouteUnavailableException].
class SyncApi {
  SyncApi(
    this.server, {
    http.Client? client,
    this.requestTimeout = kRequestTimeout,
  }) : _http = client ?? ProfileHttpClient(),
       _ownsClient = client == null {
    checkServer(server);
  }

  final Uri server;
  final http.Client _http;
  final bool _ownsClient;

  /// The longest any call but a file transfer waits for its answer, however
  /// the client carries it. A transfer waits [kHttpExchangeMax].
  final Duration requestTimeout;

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
    int maxBytes = kMaxAnswerBytes,
    bool transfer = false,
  }) async {
    // A redirect would carry the bearer token to wherever it points.
    final request = http.Request(method, _uri(path, query))
      ..followRedirects = false;
    request.headers['Accept'] = 'application/json';
    if (token != null) request.headers['Authorization'] = 'Bearer $token';
    if (body != null) {
      request.headers['Content-Type'] = 'application/json';
      request.body = jsonEncode(body);
    }
    if (raw != null) {
      request.headers['Content-Type'] = 'application/octet-stream';
      request.bodyBytes = raw;
    }
    Future<http.Response> answered() async =>
        _readBounded(await _http.send(request), maxBytes);
    final limit = transfer ? kHttpExchangeMax : requestTimeout;
    // The bound covers the whole exchange, so it holds for any client the app
    // passes in. A client that goes on after it is let go: the client's own
    // bounds end it.
    return answered().timeout(
      limit,
      onTimeout: () =>
          throw TimeoutException('the server did not answer in time', limit),
    );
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

  Future<({int status, Json body})> _send(
    String method,
    String path, {
    String? token,
    Json? body,
    Map<String, String>? query,
  }) async {
    final response = _check(
      await _exchange(method, path, token: token, body: body, query: query),
    );
    return (status: response.statusCode, body: _parseBytes(response.bodyBytes));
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

  /// Registers a feed pool from its genesis entry. [challenge] is a fresh one
  /// from [challenge], and [signature] the device's `create-pool` signature over
  /// it. The pool's files follow through [putFile]. Returns the creator's session.
  Future<Session> createFeedPool({
    required String poolId,
    required String app,
    required int protocol,
    required DeviceIn device,
    required Uint8List chain,
    required String challenge,
    required Uint8List signature,
    List<Uint8List> entries = const [],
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
        'challenge': challenge,
        'signature': b64u(signature),
        if (entries.isNotEmpty) 'entries': [for (final e in entries) b64u(e)],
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
      '/v1/pools/${_segment(poolId)}/files',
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
      '/v1/pools/${_segment(poolId)}/files/${_filePath(path)}',
      token: token,
      maxBytes: kMaxFileBytes,
      transfer: true,
    );
    if (response.statusCode == 404) return null;
    _check(response);
    // Digits only: a sign would give a time the route never wrote.
    final text = response.headers['x-kodsync-written-ms'];
    final written = text != null && _writtenMsText.hasMatch(text)
        ? int.tryParse(text)
        : null;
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
      '/v1/pools/${_segment(poolId)}/files/${_filePath(path)}',
      token: token,
      raw: bytes,
      transfer: true,
    );
    if (response.statusCode == 409) return false;
    _check(response);
    return true;
  }

  /// Removes a feed pool file, or a folder with everything in it.
  Future<void> deleteFile(String poolId, String path, String token) async {
    await _send(
      'DELETE',
      '/v1/pools/${_segment(poolId)}/files/${_filePath(path)}',
      token: token,
    );
  }

  /// The sealed kit package under [kitId]. Throws [SyncApiException] with
  /// status 404 when the server holds none.
  Future<Uint8List> getKit(Uint8List kitId) async {
    final r = await _send('GET', '/v1/kits/${b64u(kitId)}');
    return _answer(
      'GET /v1/kits/{kitId}',
      r.status,
      () => unb64u(r.body['package']! as String),
    );
  }

  /// One sealed file of an offer: `hello`, `answer`, `reveal` or `welcome`,
  /// or null when the offer holds none (or is gone).
  Future<Uint8List?> getOfferFile(String offerId, String name) async {
    final response = await _exchange(
      'GET',
      '/v1/offers/${_segment(offerId)}/${_segment(name)}',
    );
    if (response.statusCode == 404) return null;
    _check(response);
    return response.bodyBytes;
  }

  /// Writes one sealed file of an offer once: false when the name holds one.
  /// The hello needs [owner], the secret that alone may remove the offer.
  Future<bool> putOfferFile(
    String offerId,
    String name,
    Uint8List bytes, {
    String? owner,
  }) async {
    final response = await _exchange(
      'PUT',
      '/v1/offers/${_segment(offerId)}/${_segment(name)}',
      token: owner,
      raw: bytes,
    );
    if (response.statusCode == 409) return false;
    _check(response);
    return true;
  }

  /// Removes an offer and its files.
  Future<void> deleteOffer(String offerId, String owner) async {
    await _send('DELETE', '/v1/offers/${_segment(offerId)}', token: owner);
  }
}
