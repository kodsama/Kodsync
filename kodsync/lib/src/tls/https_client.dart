import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:meta/meta.dart';

import '../codec.dart';
import '../errors.dart';
import '../peer_session.dart';
import '../peer_socket_io.dart';
import 'openssl.dart';
import 'tls_session.dart';

/// Largest response head (status line and headers) accepted.
const int kMaxHttpHeadBytes = 64 * 1024;

/// Most interim (1xx) answers read past before the final one.
const int kMaxInterimResponses = 8;

/// Most trailer fields one chunked answer may carry.
const int kMaxTrailerLines = 32;

/// Largest response body accepted unless a caller sets its own cap.
const int kDefaultMaxHttpBodyBytes = 16 * 1024 * 1024;

/// Most time one request and its answer take in all, counted from the end of
/// the TLS handshake. A peer that trickles bytes inside each read's timeout is
/// cut off here.
const Duration kHttpExchangeMax = Duration(minutes: 5);

/// Most time a server-sent event stream stays open. The client reconnects after
/// it and each reconnect resyncs, so a trickling server cannot hold the stream.
const Duration kHttpStreamMax = Duration(minutes: 10);

/// Longest silence a server-sent event stream may keep. The server sends a
/// keep-alive every 25 seconds, so this sits above that.
const Duration kHttpStreamIdle = Duration(seconds: 60);

/// HTTP/1.1 over the TLS profile. One connection per request, asking for
/// `Connection: close`, so a punch socket is free again once the answer is
/// read. Only https: plain http is refused, loopback included.
///
/// An answer's body is read in full before [send] returns, so its connection
/// is closed whatever the caller does with the response. A live event stream
/// is the exception: it is read as the caller pulls it, so each event arrives
/// when it is sent. A caller must read or cancel it; one that does neither is
/// cut off after [kHttpStreamMax].
final class ProfileHttpClient extends http.BaseClient {
  ProfileHttpClient({
    this.anchorsPem,
    this.sourcePort,
    this.timeout = kPeerTimeout,
    this.exchangeMax = kHttpExchangeMax,
    this.maxBodyBytes = kDefaultMaxHttpBodyBytes,
    this.allowLoopback = false,
    @visibleForTesting Future<PeerChannel> Function(Uri uri)? dial,
  }) : _dialFor = dial;

  /// Whether a loopback address may be dialed. Off for an origin another member
  /// supplied, since that member would choose what this device connects to.
  final bool allowLoopback;

  /// Replaces the TCP dial, so a test can hold a dial open.
  final Future<PeerChannel> Function(Uri uri)? _dialFor;

  /// PEM trust anchors for server certificates. Null uses OpenSSL's default
  /// verify paths.
  final List<String>? anchorsPem;

  /// Local TCP port to connect from, for a punch rendezvous. Null lets the
  /// system pick.
  final int? sourcePort;

  /// Bounds the dial, the handshake, and each read of a response body.
  final Duration timeout;

  /// Bounds one request and its answer in all.
  final Duration exchangeMax;

  /// Largest request and response body.
  final int maxBodyBytes;

  /// Connections of requests in flight, or of live streams the caller still
  /// reads. [close] ends them, so a closed client leaves no exchange running.
  final Set<PeerChannel> _open = {};
  bool _closed = false;

  @override
  void close() {
    _closed = true;
    final open = [..._open];
    _open.clear();
    for (final link in open) {
      unawaited(closeQuietly(link));
    }
    super.close();
  }

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final uri = request.url;
    if (_closed) throw http.ClientException('the client is closed', uri);
    final body = await _collect(request.finalize());
    // Built before the dial, so a refused header costs no connection.
    final wire = _requestBytes(request, uri, body);
    // The dial bounds itself by [timeout]. The handshake gets [timeout] from the
    // open socket; the reset after it covers the request, the answer and, for a
    // live stream, the stream.
    final link = DeadlineChannel(
      await (_dialFor?.call(uri) ??
          _dial(
            uri,
            sourcePort: sourcePort,
            timeout: timeout,
            allowLoopback: allowLoopback,
          )),
      timeout,
    );
    // A close during the dial would miss this connection, so it is checked here.
    if (_closed) {
      await closeQuietly(link);
      throw http.ClientException('the client is closed', uri);
    }
    _open.add(link);
    PeerChannel? conn;
    try {
      conn = await _secure(uri, link, anchorsPem: anchorsPem, timeout: timeout);
      link.reset(exchangeMax);
      await conn.write(wire);
      final head = await readFinalHttpHead(conn, timeout);
      final live = _isEventStream(head);
      if (live) link.reset(kHttpStreamMax);
      if (_bodiless(request.method, head)) {
        _open.remove(link);
        await closeQuietly(conn);
        return http.StreamedResponse(
          const Stream.empty(),
          head.status,
          contentLength: 0,
          headers: head.headers,
          reasonPhrase: head.reason,
          request: request,
        );
      }
      final chunked = _isChunked(head);
      final length = chunked ? null : _declaredLength(head);
      final Stream<List<int>> body;
      if (live) {
        // Nothing runs until the caller listens, so a stream it never listens
        // to is cut off by this timer instead.
        final abandoned = Timer(
          kHttpStreamMax,
          () => unawaited(closeQuietly(conn!)),
        );
        body = _untracked(
          _body(conn, kHttpStreamIdle, length, chunked, abandoned),
          () => _open.remove(link),
        );
      } else {
        final all = BytesBuilder(copy: false);
        await for (final chunk in _body(conn, timeout, length, chunked)) {
          all.add(chunk);
        }
        _open.remove(link);
        body = Stream.value(all.takeBytes());
      }
      return http.StreamedResponse(
        body,
        head.status,
        contentLength: length,
        headers: head.headers,
        reasonPhrase: head.reason,
        request: request,
      );
    } catch (_) {
      _open.remove(link);
      await closeQuietly(conn ?? link);
      rethrow;
    }
  }

  /// [stream], with [done] run once it ends, fails or is cancelled.
  Stream<List<int>> _untracked(
    Stream<List<int>> stream,
    void Function() done,
  ) async* {
    try {
      yield* stream;
    } finally {
      done();
    }
  }

  Future<Uint8List> _collect(Stream<List<int>> stream) async {
    final out = BytesBuilder(copy: false);
    await for (final chunk in stream) {
      if (out.length + chunk.length > maxBodyBytes) {
        throw const PeerException('request body is too large');
      }
      out.add(chunk);
    }
    return out.takeBytes();
  }

  Uint8List _requestBytes(http.BaseRequest request, Uri uri, Uint8List body) {
    final target = uri.hasQuery ? '${uri.path}?${uri.query}' : uri.path;
    final head = StringBuffer(
      '${request.method} ${target.isEmpty ? '/' : target} HTTP/1.1\r\n'
      'Host: ${hostHeader(uri)}\r\n'
      'Connection: close\r\n',
    );
    for (final entry in request.headers.entries) {
      final name = entry.key.toLowerCase();
      if (name == 'host' || name == 'connection' || name == 'content-length') {
        continue;
      }
      if (_hasLineBreak(entry.key) || _hasLineBreak(entry.value)) {
        throw ArgumentError.value(entry.key, 'header', 'contains a line break');
      }
      head.write('${entry.key}: ${entry.value}\r\n');
    }
    if (body.isNotEmpty ||
        request.method == 'POST' ||
        request.method == 'PUT') {
      head.write('Content-Length: ${body.length}\r\n');
    }
    head.write('\r\n');
    return (BytesBuilder(copy: false)
          ..add(utf8.encode(head.toString()))
          ..add(body))
        .takeBytes();
  }

  /// The declared length, or null when the answer names none. A length over
  /// [maxBodyBytes] is refused before any of the body is read.
  int? _declaredLength(HttpHead head) {
    final length = head['content-length'];
    if (length == null) return null;
    final n = int.tryParse(length);
    if (n == null || n < 0 || n > maxBodyBytes) {
      throw PeerException('response length "${shown(length)}" is not allowed');
    }
    return n;
  }

  /// The answer's body, pulled by the reader. Closes the connection when the
  /// body ends, fails or is cancelled, and stops [abandoned] then.
  Stream<List<int>> _body(
    PeerChannel conn,
    Duration idle,
    int? length,
    bool chunked, [
    Timer? abandoned,
  ]) async* {
    try {
      if (chunked) {
        yield* _chunkedBody(conn, idle);
      } else if (length != null) {
        if (length > 0) yield await conn.read(length, idle);
      } else {
        // A body with no length and no chunks ends at the TLS close_notify, the
        // only mark of a clean end. Plain http has no such mark, and _dial
        // refuses it.
        final tls = conn as TlsSession;
        var total = 0;
        while (true) {
          final more = await tls.readSome(idle);
          if (more == null) return;
          total += more.length;
          if (total > maxBodyBytes) {
            throw const PeerException('response body is too large');
          }
          yield more;
        }
      }
    } finally {
      abandoned?.cancel();
      await closeQuietly(conn);
    }
  }

  Stream<List<int>> _chunkedBody(PeerChannel conn, Duration idle) async* {
    var total = 0;
    while (true) {
      final sizeLine = await readLine(conn, idle, kMaxHttpHeadBytes);
      final size = int.tryParse(sizeLine.split(';').first.trim(), radix: 16);
      if (size == null || size < 0) {
        throw const PeerException('bad chunk size');
      }
      if (size == 0) {
        // Trailer fields are read and dropped, within a count and a byte cap so
        // a peer cannot hold the reader with endless trailers.
        var lines = 0;
        var bytes = 0;
        while (true) {
          final line = await readLine(conn, idle, kMaxHttpHeadBytes);
          if (line.isEmpty) return;
          lines++;
          bytes += line.length;
          if (lines > kMaxTrailerLines || bytes > kMaxHttpHeadBytes) {
            throw const PeerException('response trailers are too large');
          }
        }
      }
      if (size > maxBodyBytes - total) {
        throw const PeerException('response body is too large');
      }
      total += size;
      yield await conn.read(size, idle);
      final crlf = await conn.read(2, idle);
      if (crlf[0] != 0x0d || crlf[1] != 0x0a) {
        throw const PeerException('malformed chunk');
      }
    }
  }
}

/// A parsed HTTP/1.x status line and header block. Header names are
/// lower-case; a repeated header is joined with ", ".
final class HttpHead {
  HttpHead(this.status, this.reason, this.headers);

  final int status;
  final String reason;
  final Map<String, String> headers;

  String? operator [](String name) => headers[name.toLowerCase()];
}

/// The head of the final response: interim 1xx answers are read past, except
/// 101, which is the answer an upgrade waits for.
Future<HttpHead> readFinalHttpHead(PeerChannel conn, Duration timeout) async {
  for (var interim = 0; ; interim++) {
    final head = await readHttpHead(conn, timeout);
    final isInterim = head.status >= 100 && head.status < 200;
    if (!isInterim || head.status == 101) return head;
    if (interim >= kMaxInterimResponses) {
      throw const PeerException('too many interim responses');
    }
  }
}

/// Reads a response head from [conn], one byte at a time so that nothing
/// past the blank line is consumed.
Future<HttpHead> readHttpHead(PeerChannel conn, Duration timeout) async {
  final statusLine = await readLine(conn, timeout, kMaxHttpHeadBytes);
  final parts = statusLine.split(' ');
  final status = parts.length < 2 ? null : int.tryParse(parts[1]);
  if (!parts[0].startsWith('HTTP/1.') || status == null) {
    throw const PeerException('bad HTTP status line');
  }
  final reason = parts.length > 2 ? parts.sublist(2).join(' ') : '';
  // Values are collected per name and joined once, so a long run of one
  // repeated header copies each value once.
  final values = <String, List<String>>{};
  var budget = kMaxHttpHeadBytes - utf8.encode(statusLine).length;
  while (true) {
    final line = await readLine(conn, timeout, budget);
    budget -= utf8.encode(line).length + 2;
    if (line.isEmpty) break;
    final colon = line.indexOf(':');
    if (colon <= 0) throw const PeerException('bad HTTP header line');
    final name = line.substring(0, colon).trim().toLowerCase();
    final value = line.substring(colon + 1).trim();
    values.putIfAbsent(name, () => []).add(value);
  }
  final headers = {
    for (final entry in values.entries) entry.key: entry.value.join(', '),
  };
  return HttpHead(status, reason, headers);
}

/// One CRLF- or LF-terminated line, without its terminator. Fails past
/// [maxBytes].
Future<String> readLine(
  PeerChannel conn,
  Duration timeout,
  int maxBytes,
) async {
  final out = <int>[];
  while (true) {
    final b = (await conn.read(1, timeout))[0];
    if (b == 0x0a) break;
    if (out.length >= maxBytes) throw const PeerException('HTTP line too long');
    out.add(b);
  }
  if (out.isNotEmpty && out.last == 0x0d) out.removeLast();
  return utf8.decode(out, allowMalformed: true);
}

/// The TCP connection to the origin of [uri], from [sourcePort] when given. Only
/// https is allowed, and a loopback address only with [allowLoopback]. The
/// caller bounds what follows; see [secureProfileChannel].
Future<PeerChannel> openProfileTcp(
  Uri uri, {
  int? sourcePort,
  Duration timeout = kPeerTimeout,
  bool allowLoopback = false,
}) => _dial(
  uri,
  sourcePort: sourcePort,
  timeout: timeout,
  allowLoopback: allowLoopback,
);

/// TLS over [tcp] to the origin of [uri], checked against [anchorsPem] when
/// given.
Future<PeerChannel> secureProfileChannel(
  Uri uri,
  PeerChannel tcp, {
  List<String>? anchorsPem,
  required Duration timeout,
}) => _secure(uri, tcp, anchorsPem: anchorsPem, timeout: timeout);

Future<PeerChannel> _dial(
  Uri uri, {
  int? sourcePort,
  Duration timeout = kPeerTimeout,
  bool allowLoopback = false,
}) async {
  if (uri.scheme != 'https') {
    throw const TlsFailure('only https is allowed');
  }
  final port = uri.hasPort ? uri.port : 443;
  return sourcePort == null
      ? dialPeer(uri.host, port, timeout: timeout, allowLoopback: allowLoopback)
      : dialPeerFrom(
          uri.host,
          port,
          sourcePort,
          timeout: timeout,
          allowLoopback: allowLoopback,
        );
}

Future<PeerChannel> _secure(
  Uri uri,
  PeerChannel tcp, {
  List<String>? anchorsPem,
  required Duration timeout,
}) async {
  return TlsSession.connectChain(
    tcp,
    hostname: uri.host,
    anchorsPem: anchorsPem,
    timeout: timeout,
  );
}

bool _isEventStream(HttpHead head) =>
    head['content-type']?.toLowerCase().startsWith('text/event-stream') ??
    false;

bool _isChunked(HttpHead head) =>
    head['transfer-encoding']?.toLowerCase().contains('chunked') ?? false;

/// Such answers carry headers that describe a body they do not send.
bool _bodiless(String method, HttpHead head) =>
    method == 'HEAD' ||
    head.status == 204 ||
    head.status == 304 ||
    (head.status >= 100 && head.status < 200);

bool _hasLineBreak(String s) => s.contains('\r') || s.contains('\n');

/// The Host header for [uri]: its host, in brackets when it is an IPv6 literal,
/// with its port when it names one. The brackets keep the address's colons
/// apart from the port's (RFC 9110 section 7.2).
String hostHeader(Uri uri) {
  final host = uri.host.contains(':') ? '[${uri.host}]' : uri.host;
  return uri.hasPort ? '$host:${uri.port}' : host;
}
