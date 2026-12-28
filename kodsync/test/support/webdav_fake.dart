import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/webdav_store.dart';
import 'package:kodsync/src/tls/https_client.dart';

import 'tls_front.dart';

/// A small WebDAV server on loopback for tests: the methods [WebDavStore]
/// uses, with the status codes RFC 4918 gives them. It honours
/// `If-None-Match: *` on PUT and can require an Authorization header.
class WebDavFake {
  WebDavFake._(this._server, this._front, this.root);

  final HttpServer _server;

  /// The store reaches the fake over https only, as it does any server.
  final TlsFront _front;

  /// The collection URL tests point a store at.
  final Uri root;

  final Map<String, Uint8List> files = {};

  /// The server's clock: each stored file is stamped with it, at second
  /// precision as WebDAV `getlastmodified` is.
  DateTime Function() clock = () => DateTime.now().toUtc();
  final Map<String, DateTime> modified = {};
  final Set<String> dirs = {};

  /// When set, a request without this exact Authorization value is refused.
  String? requiredAuth;

  /// When set, PUT ignores If-None-Match, as rclone's server does.
  bool ignoreConditions = false;

  /// When set, GET answers with a redirect to this path, so tests can check a
  /// store does not follow it.
  String? redirectGetTo;

  /// Test hook: called with each method and path before it is handled.
  final List<String> log = [];

  static Future<WebDavFake> start() async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final front = await TlsFront.start(server.port);
    final fake = WebDavFake._(server, front, front.url.resolve('/dav/'));
    server.listen(fake._handle);
    return fake;
  }

  /// A store on [root] that trusts the fake's certificate.
  WebDavStore store({Map<String, String> headers = const {}}) => WebDavStore(
    root,
    headers: headers,
    client: ProfileHttpClient(anchorsPem: _front.anchors, allowLoopback: true),
  );

  Future<void> close() async {
    await _front.close();
    await _server.close(force: true);
  }

  /// The server-side key for [path] relative to the collection root.
  String _key(Uri uri) {
    final prefix = root.pathSegments.where((s) => s.isNotEmpty).toList();
    final segs = uri.pathSegments.where((s) => s.isNotEmpty).toList();
    final rest = segs.sublist(prefix.length);
    return rest.join('/');
  }

  bool _isDir(String key) => key.isEmpty || dirs.contains(key);

  String _parent(String key) {
    final i = key.lastIndexOf('/');
    return i < 0 ? '' : key.substring(0, i);
  }

  Future<void> _handle(HttpRequest req) async {
    final key = _key(req.uri);
    log.add('${req.method} $key');
    final res = req.response;
    if (requiredAuth != null &&
        req.headers.value(HttpHeaders.authorizationHeader) != requiredAuth) {
      res.statusCode = HttpStatus.unauthorized;
      await res.close();
      return;
    }
    switch (req.method) {
      case 'MKCOL':
        if (dirs.contains(key) || files.containsKey(key)) {
          res.statusCode = HttpStatus.methodNotAllowed;
        } else if (!_isDir(_parent(key))) {
          res.statusCode = HttpStatus.conflict;
        } else {
          dirs.add(key);
          res.statusCode = HttpStatus.created;
        }
      case 'PUT':
        final body = await _collect(req);
        if (!_isDir(_parent(key))) {
          res.statusCode = HttpStatus.conflict;
        } else if (!ignoreConditions &&
            req.headers.value('If-None-Match') == '*' &&
            files.containsKey(key)) {
          res.statusCode = HttpStatus.preconditionFailed;
        } else {
          files[key] = body;
          modified[key] = clock().toUtc();
          res.statusCode = HttpStatus.created;
        }
      case 'HEAD':
        res.statusCode = files.containsKey(key)
            ? HttpStatus.ok
            : HttpStatus.notFound;
      case 'GET':
        if (redirectGetTo != null) {
          res.statusCode = HttpStatus.movedPermanently;
          res.headers.set(HttpHeaders.locationHeader, redirectGetTo!);
        } else if (files.containsKey(key)) {
          res.statusCode = HttpStatus.ok;
          res.add(files[key]!);
        } else {
          res.statusCode = HttpStatus.notFound;
        }
      case 'DELETE':
        if (files.remove(key) != null) {
          res.statusCode = HttpStatus.noContent;
        } else if (dirs.remove(key)) {
          final prefix = '$key/';
          files.removeWhere((k, _) => k.startsWith(prefix));
          dirs.removeWhere((d) => d.startsWith(prefix));
          res.statusCode = HttpStatus.noContent;
        } else {
          res.statusCode = HttpStatus.notFound;
        }
      case 'PROPFIND':
        if (files.containsKey(key)) {
          res.statusCode = 207;
          res.headers.contentType = ContentType('application', 'xml');
          res.write(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<d:multistatus xmlns:d="DAV:">${_response(key, dir: false)}'
            '</d:multistatus>',
          );
          break;
        }
        if (!_isDir(key)) {
          res.statusCode = HttpStatus.notFound;
          break;
        }
        res.statusCode = 207;
        res.headers.contentType = ContentType('application', 'xml');
        final entries = <String>[];
        entries.add(_response(key, dir: true));
        final prefix = key.isEmpty ? '' : '$key/';
        for (final d in dirs) {
          if (d.startsWith(prefix) &&
              !d.substring(prefix.length).contains('/')) {
            entries.add(_response(d, dir: true));
          }
        }
        for (final f in files.keys) {
          if (f.startsWith(prefix) &&
              !f.substring(prefix.length).contains('/')) {
            entries.add(_response(f, dir: false));
          }
        }
        res.write(
          '<?xml version="1.0" encoding="utf-8"?>'
          '<d:multistatus xmlns:d="DAV:">${entries.join()}</d:multistatus>',
        );
      default:
        res.statusCode = HttpStatus.methodNotAllowed;
    }
    await res.close();
  }

  String _response(String key, {required bool dir}) {
    final segs = [
      ...root.pathSegments.where((s) => s.isNotEmpty),
      ...key.split('/').where((s) => s.isNotEmpty),
    ].map(Uri.encodeComponent).join('/');
    final href = '/$segs${dir && segs.isNotEmpty ? '/' : ''}';
    final stamp = dir
        ? ''
        : '<d:getlastmodified>${HttpDate.format(modified[key] ?? clock().toUtc())}'
              '</d:getlastmodified>';
    return '<d:response><d:href>$href</d:href><d:propstat><d:prop>'
        '<d:resourcetype>${dir ? '<d:collection/>' : ''}</d:resourcetype>$stamp'
        '</d:prop></d:propstat></d:response>';
  }

  Future<Uint8List> _collect(HttpRequest req) async {
    final out = BytesBuilder(copy: false);
    await for (final chunk in req) {
      out.add(chunk);
    }
    return out.takeBytes();
  }
}
