import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'codec.dart';
import 'errors.dart';
import 'folder_store.dart';
import 'tls/https_client.dart';

/// A [FolderStore] over WebDAV (RFC 4918), in pure Dart. The base URL names a
/// collection on the server; every path is taken under it. Requests never
/// follow redirects: the headers carry the person's credentials, and a
/// redirect could send them elsewhere.
class WebDavStore implements FolderStore {
  /// [trustAnchorsPem] are the PEM roots the server's certificate must chain
  /// to, for a server under a private CA. Null uses the system's roots.
  /// [allowLoopback] lets [base] name a loopback address; the app sets it only
  /// for a server it configured itself, never for an origin a member supplied.
  /// A [client] the caller passes is used as it is, and its anchors and loopback
  /// policy are its own.
  WebDavStore(
    this.base, {
    this.headers = const {},
    http.Client? client,
    List<String>? trustAnchorsPem,
    bool allowLoopback = false,
  }) : _client =
           client ??
           ProfileHttpClient(
             anchorsPem: trustAnchorsPem,
             allowLoopback: allowLoopback,
           ),
       _ownsClient = client == null {
    // Credentials in the URL would reach every request and any error text, so
    // they are refused here. A query or fragment may carry a token too, so the
    // message repeats neither.
    final shown = Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: base.path,
    ).toString();
    if (base.userInfo.isNotEmpty) {
      throw ArgumentError.value(
        shown,
        'base',
        'must not carry credentials; pass them in headers',
      );
    }
    final ok =
        base.host.isNotEmpty &&
        !base.hasQuery &&
        !base.hasFragment &&
        base.scheme == 'https';
    if (!ok) {
      throw ArgumentError.value(
        shown,
        'base',
        'must be https with no query or fragment',
      );
    }
  }

  final Uri base;

  /// How many hrefs the last [list] ignored because they name another origin
  /// or another place. Counted for diagnosis; the names are not kept.
  int ignoredCount = 0;

  /// Collections this store has created or seen, so each is made once.
  final Set<String> _made = {};

  /// Sent with every request, for example `Authorization`.
  final Map<String, String> headers;
  final http.Client _client;
  final bool _ownsClient;

  /// Releases the connection pool when the store is no longer used.
  void close() {
    if (_ownsClient) _client.close();
  }

  Uri _uri(String path, {bool collection = false}) {
    final parts = [
      for (final s in base.pathSegments)
        if (s.isNotEmpty) s,
      ...path.isEmpty ? const <String>[] : path.split('/'),
      if (collection) '',
    ];
    return base.replace(pathSegments: parts);
  }

  Future<http.StreamedResponse> _send(
    String method,
    Uri uri, {
    Map<String, String> extra = const {},
    Uint8List? body,
  }) async {
    final request = http.Request(method, uri)
      ..followRedirects = false
      ..headers.addAll(headers)
      ..headers.addAll(extra);
    if (body != null) request.bodyBytes = body;
    return reachRoute('WebDAV', () => _client.send(request));
  }

  @override
  Future<List<String>> list(String dir) async {
    if (dir.isNotEmpty) checkFolderPath(dir);
    final target = _uri(dir, collection: true);
    final response = await _send(
      'PROPFIND',
      target,
      extra: const {'Depth': '1', 'Content-Type': 'application/xml'},
      body: Uint8List.fromList(
        '<?xml version="1.0"?><propfind xmlns="DAV:"><prop><resourcetype/></prop></propfind>'
            .codeUnits,
      ),
    );
    if (response.statusCode == 404) {
      await _discard(response);
      return const [];
    }
    if (response.statusCode != 207) {
      await _discard(response);
      throw _failed('PROPFIND', response.statusCode);
    }
    final text = await _listingText(response);
    final own = [
      for (final s in base.pathSegments)
        if (s.isNotEmpty) s,
      ...dir.isEmpty ? const <String>[] : dir.split('/'),
    ];
    ignoredCount = 0;
    final names = <String>{};
    for (final m in _hrefPattern.allMatches(text)) {
      final href = _unescapeXml(m.group(1)!);
      final name = _childNamed(href, target, own);
      if (name == null) {
        ignoredCount++;
        continue;
      }
      names.add(name);
      if (names.length > kMaxListingEntries) {
        throw FolderLimitException(
          '${shown(dir)} lists more than $kMaxListingEntries names',
        );
      }
    }
    return names.toList()..sort();
  }

  /// The text of a PROPFIND answer. A server's bytes are not trusted to be
  /// UTF-8, so a bad answer is this package's error, not a decoder's.
  Future<String> _listingText(http.StreamedResponse response) async {
    final bytes = await reachRoute(
      'WebDAV',
      () => readCapped(response.stream, kMaxListingBytes, 'PROPFIND answer'),
    );
    try {
      return utf8.decode(bytes);
    } on FormatException {
      throw const MalformedListingException('the PROPFIND answer is not UTF-8');
    }
  }

  /// The name an href gives directly under [own], or null when it names another
  /// origin, another place, or no child at all. A relative href is resolved
  /// against [requested], the URI the PROPFIND was sent to, as RFC 3986 resolves
  /// any relative reference. A server's listing is not trusted to stay under
  /// the base; the caller checks the name itself.
  String? _childNamed(String href, Uri requested, List<String> own) {
    final Uri target;
    try {
      target = requested.resolveUri(Uri.parse(href));
    } on FormatException {
      return null;
    }
    if (target.scheme != base.scheme ||
        target.host != base.host ||
        target.port != base.port) {
      return null;
    }
    final segs = [
      for (final s in target.pathSegments)
        if (s.isNotEmpty) s,
    ];
    if (segs.length != own.length + 1) return null;
    for (var i = 0; i < own.length; i++) {
      if (segs[i] != own[i]) return null;
    }
    // A segment decodes `%2F` to `/`, so a listed name can reach a path.
    final name = segs.last;
    return isSafeEntryName(name) ? name : null;
  }

  @override
  Future<Uint8List?> read(String path) async {
    checkFolderPath(path);
    final target = _uri(path);
    final response = await _send('GET', target);
    if (response.statusCode == 404) {
      await _discard(response);
      return null;
    }
    if (response.statusCode != 200) {
      await _discard(response);
      throw _failed('GET', response.statusCode);
    }
    return reachRoute(
      'WebDAV',
      () => readCapped(response.stream, kMaxFileBytes, 'file $path'),
    );
  }

  /// Makes each collection above [path] that this store has not made yet.
  Future<void> _makeParents(String path) async {
    final parts = path.split('/');
    for (var i = 1; i < parts.length; i++) {
      final dir = parts.sublist(0, i).join('/');
      if (_made.contains(dir)) continue;
      await _makeCollection(dir);
      _made.add(dir);
    }
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    checkFolderPath(path);
    await _makeParents(path);
    final target = _uri(path);
    // Some servers ignore `If-None-Match`, rclone among them, so a file that
    // exists is checked for first. The check and the PUT are not atomic; a
    // writer never reuses a name it wrote, so the race needs two writers on
    // one name, which the feed layout does not have (see modes.md).
    final probe = await _send('HEAD', target);
    await _discard(probe);
    if (probe.statusCode == 200) return false;
    if (probe.statusCode != 404) {
      throw _failed('HEAD', probe.statusCode);
    }
    var status = await _putOnce(target, bytes);
    if (status == 409) {
      // A collection this store made may have been removed since, by another
      // device or by the host. Make the chain again and retry once.
      _made.clear();
      await _makeParents(path);
      status = await _putOnce(target, bytes);
    }
    if (status == 412) return false;
    if (status < 200 || status > 299) throw _failed('PUT', status);
    return true;
  }

  /// The server's `getlastmodified`, which the server stamps when it stores
  /// the file. Its clock is the one the recovery wait trusts on a folder route.
  @override
  Future<int?> modifiedMs(String path) async {
    checkFolderPath(path);
    final response = await _send(
      'PROPFIND',
      _uri(path),
      extra: const {'Depth': '0', 'Content-Type': 'application/xml'},
      body: Uint8List.fromList(
        '<?xml version="1.0"?><propfind xmlns="DAV:"><prop><getlastmodified/></prop></propfind>'
            .codeUnits,
      ),
    );
    if (response.statusCode == 404) {
      await _discard(response);
      return null;
    }
    if (response.statusCode != 207) {
      await _discard(response);
      throw _failed('PROPFIND', response.statusCode);
    }
    final text = await _listingText(response);
    final match = _lastModifiedPattern.firstMatch(text);
    final ms = match == null
        ? null
        : _httpDateMs(_unescapeXml(match.group(1)!));
    if (ms == null) {
      throw KodsyncException(
        'the server gave no getlastmodified for ${shown(path)}',
      );
    }
    return ms;
  }

  @override
  Future<void> delete(String path) async {
    checkFolderPath(path);
    final target = _uri(path);
    final response = await _send('DELETE', target);
    await _discard(response);
    if (response.statusCode == 404) return;
    if (response.statusCode < 200 || response.statusCode > 299) {
      throw _failed('DELETE', response.statusCode);
    }
  }

  /// One conditional PUT, for servers that honour `If-None-Match`. Returns the
  /// status.
  Future<int> _putOnce(Uri target, Uint8List bytes) async {
    final response = await _send(
      'PUT',
      target,
      extra: const {
        'If-None-Match': '*',
        'Content-Type': 'application/octet-stream',
      },
      body: bytes,
    );
    await _discard(response);
    return response.statusCode;
  }

  /// Creates [dir] when it is missing. 405 means it exists already.
  Future<void> _makeCollection(String dir) async {
    final target = _uri(dir, collection: true);
    final response = await _send('MKCOL', target);
    await _discard(response);
    if (response.statusCode == 201 || response.statusCode == 405) return;
    throw _failed('MKCOL', response.statusCode);
  }

  /// Drops an answer whose body is not wanted, without reading it. Cancelling
  /// the body closes its connection.
  static Future<void> _discard(http.StreamedResponse response) =>
      response.stream.listen(null).cancel();

  KodsyncException _failed(String method, int status) =>
      RouteUnavailableException('WebDAV $method failed with $status');
}

final RegExp _hrefPattern = RegExp(
  r'<(?:[A-Za-z][\w.-]*:)?href>([^<]*)</(?:[A-Za-z][\w.-]*:)?href>',
);

/// Decodes the five named entities and numeric character references in one
/// pass, so `&amp;lt;` reads as `&lt;` and is not decoded twice. A reference
/// that names no character, such as a surrogate, is left as it was written.
String _unescapeXml(String s) => s.replaceAllMapped(_xmlEntity, (m) {
  final name = m[1]!;
  if (name.startsWith('#x')) {
    return _xmlChar(int.tryParse(name.substring(2), radix: 16), m[0]!);
  }
  if (name.startsWith('#')) {
    return _xmlChar(int.tryParse(name.substring(1)), m[0]!);
  }
  return _namedEntities[name] ?? m[0]!;
});

final RegExp _xmlEntity = RegExp(r'&(#x[0-9a-fA-F]+|#[0-9]+|[a-z]+);');

const Map<String, String> _namedEntities = {
  'lt': '<',
  'gt': '>',
  'quot': '"',
  'apos': "'",
  'amp': '&',
};

String _xmlChar(int? code, String written) =>
    code == null || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)
    ? written
    : String.fromCharCode(code);

final RegExp _lastModifiedPattern = RegExp(
  r'<(?:[A-Za-z][\w.-]*:)?getlastmodified>([^<]*)</(?:[A-Za-z][\w.-]*:)?getlastmodified>',
);

const List<String> _monthNames = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

/// An RFC 1123 date as WebDAV writes `getlastmodified`, for example
/// `Tue, 15 Nov 1994 08:12:31 GMT`, as milliseconds since the epoch. Null for
/// any other spelling, for a date that does not exist, and for one before 1970:
/// a route's clock is never a negative time.
int? _httpDateMs(String text) {
  final m = RegExp(
    r'^\w{3}, (\d{2}) (\w{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$',
  ).firstMatch(text.trim());
  if (m == null) return null;
  final month = _monthNames.indexOf(m.group(2)!);
  if (month < 0) return null;
  final year = int.parse(m.group(3)!);
  final day = int.parse(m.group(1)!);
  final hour = int.parse(m.group(4)!);
  final minute = int.parse(m.group(5)!);
  final second = int.parse(m.group(6)!);
  final date = DateTime.utc(year, month + 1, day, hour, minute, second);
  // DateTime.utc rolls 31 February into March and 24:00 into the next day; a
  // field that does not come back as it went in was not a date.
  if (date.year != year ||
      date.month != month + 1 ||
      date.day != day ||
      date.hour != hour ||
      date.minute != minute ||
      date.second != second) {
    return null;
  }
  final ms = date.millisecondsSinceEpoch;
  return ms < 0 ? null : ms;
}
