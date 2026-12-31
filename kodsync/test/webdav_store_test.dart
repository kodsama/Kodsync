import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/tls/openssl.dart' show TlsFailure;
import 'package:kodsync/src/webdav_store.dart';
import 'package:test/test.dart';

import 'support/tls_front.dart';
import 'support/webdav_fake.dart';
import 'tls/support/tls_support.dart';

WebDavStore _store(http.Response Function(http.Request) answer) => WebDavStore(
  Uri.parse('https://dav.example.com/root'),
  client: MockClient((r) async => answer(r)),
  allowLoopback: true,
);

http.Response _multistatus(List<String> hrefs) => http.Response(
  '<?xml version="1.0"?><multistatus xmlns="DAV:">'
  '${[for (final h in hrefs) '<response><href>$h</href></response>'].join()}'
  '</multistatus>',
  207,
);

Matcher _failedWith(String text) => throwsA(
  isA<KodsyncException>().having((e) => e.message, 'message', contains(text)),
);

void main() {
  group('over TLS from a private CA', () {
    late HttpServer plain;
    late TlsFront front;

    setUpAll(() {
      if (openSslSkip == null) loadOpenSsl();
    });
    setUp(() async {
      plain = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      plain.listen((request) async {
        request.response.statusCode = 404;
        await request.response.close();
      });
      front = await TlsFront.start(plain.port);
    });
    tearDown(() async {
      await front.close();
      await plain.close(force: true);
    });

    test(
      'the anchors the store is given are the ones it verifies with',
      () async {
        final store = WebDavStore(
          front.url,
          trustAnchorsPem: front.anchors,
          allowLoopback: true,
        );
        addTearDown(store.close);
        expect(await store.read('feeds/dev/0.seg'), isNull);
      },
      skip: openSslSkip,
    );

    test('without anchors the private CA is not trusted', () async {
      final store = WebDavStore(front.url, allowLoopback: true);
      addTearDown(store.close);
      await expectLater(
        store.read('feeds/dev/0.seg'),
        throwsA(isA<KodsyncException>()),
      );
    }, skip: openSslSkip);
  });

  test('a write makes each missing collection once per store', () async {
    final made = <String>[];
    final store = WebDavStore(
      Uri.parse('https://dav.example.com/root'),
      client: MockClient((r) async {
        if (r.method == 'MKCOL') made.add(r.url.path);
        return http.Response('', r.method == 'HEAD' ? 404 : 201);
      }),
      allowLoopback: true,
    );
    await store.writeOnce('feeds/dev/a', Uint8List(1));
    await store.writeOnce('feeds/dev/b', Uint8List(1));
    expect(made, ['/root/feeds/', '/root/feeds/dev/']);
  });

  test('a listing over the entry cap is refused', () async {
    final xml = StringBuffer('<?xml version="1.0"?><multistatus xmlns="DAV:">');
    for (var i = 0; i <= kMaxListingEntries; i++) {
      xml.write('<response><href>/root/feeds/d$i/</href></response>');
    }
    xml.write('</multistatus>');
    final store = _store((_) => http.Response(xml.toString(), 207));
    await expectLater(
      store.list('feeds'),
      throwsA(isA<FolderLimitException>()),
    );
  });

  test('close leaves a client the store was given open', () {
    final given = _TrackingClient();
    WebDavStore(
      Uri.parse('https://dav.example.com'),
      client: given,
      allowLoopback: true,
    ).close();
    expect(given.closed, isFalse);
    WebDavStore(
      Uri.parse('https://dav.example.com'),
      allowLoopback: true,
    ).close();
  });

  test('a refused base does not repeat its query or credentials', () {
    for (final base in [
      'https://dav.example.com/root?token=s3cret',
      'http://dav.example.com/root#s3cret',
      'https://me:s3cret@dav.example.com/root',
    ]) {
      expect(
        () => WebDavStore(Uri.parse(base), client: _TrackingClient()),
        throwsA(
          isA<ArgumentError>().having(
            (e) => e.toString(),
            'text',
            allOf(contains('dav.example.com'), isNot(contains('s3cret'))),
          ),
        ),
      );
    }
  });

  test('list refuses an answer that is neither 207 nor 404', () async {
    final store = _store((_) => http.Response('', 500));
    await expectLater(
      store.list('feeds'),
      _failedWith('PROPFIND failed with 500'),
    );
  });

  test(
    'list refuses an answer that is not UTF-8 as this package\'s error',
    () async {
      final store = _store((_) => http.Response.bytes([0xff, 0xfe, 0x41], 207));
      await expectLater(store.list('feeds'), throwsA(isA<KodsyncException>()));
    },
  );

  test('writeOnce refuses a HEAD answer that is neither 200 nor 404', () async {
    final store = _store((_) => http.Response('', 500));
    await expectLater(
      store.writeOnce('a.bin', Uint8List(1)),
      _failedWith('HEAD failed with 500'),
    );
  });

  test('writeOnce reports a PUT the server refuses', () async {
    final store = _store(
      (r) => http.Response('', r.method == 'HEAD' ? 404 : 500),
    );
    await expectLater(
      store.writeOnce('a.bin', Uint8List(1)),
      _failedWith('PUT failed with 500'),
    );
  });

  test('modifiedMs refuses an answer that is neither 207 nor 404', () async {
    final store = _store((_) => http.Response('', 500));
    await expectLater(
      store.modifiedMs('a.bin'),
      _failedWith('PROPFIND failed with 500'),
    );
  });

  test('modifiedMs fails when the server gives no getlastmodified', () async {
    final store = _store(
      (_) => http.Response('<multistatus xmlns="DAV:"/>', 207),
    );
    await expectLater(
      store.modifiedMs('a.bin'),
      _failedWith('no getlastmodified for a.bin'),
    );
  });

  test('delete reports a refusal other than 404', () async {
    final store = _store((_) => http.Response('', 500));
    await expectLater(
      store.delete('a.bin'),
      _failedWith('DELETE failed with 500'),
    );
  });
  test(
    'a write after a collection was removed on the server makes it again',
    () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final store = fake.store();
      addTearDown(store.close);
      expect(await store.writeOnce('feeds/dev/1.seg', Uint8List(1)), isTrue);
      fake.files.clear();
      fake.dirs.clear();
      expect(await store.writeOnce('feeds/dev/2.seg', Uint8List(1)), isTrue);
      expect(fake.files.keys, contains('feeds/dev/2.seg'));
    },
  );

  test('a listed name that decodes to a path is not an entry', () async {
    final store = _store(
      (_) => http.Response(
        '<?xml version="1.0"?><multistatus xmlns="DAV:">'
        '<response><href>/root/feeds/a%2Fb</href></response>'
        '<response><href>/root/feeds/ok</href></response>'
        '</multistatus>',
        207,
      ),
    );
    expect(await store.list('feeds'), ['ok']);
  });

  test('a relative href names a child of the collection it lists', () async {
    final store = _store((_) => _multistatus(['ok']));
    expect(await store.list('feeds'), ['ok']);
  });

  test(
    'character references in an href decode once, numeric ones too',
    () async {
      final store = _store(
        (_) =>
            _multistatus(['/root/feeds/&#111;&#x6b;', '/root/feeds/x&amp;lt;']),
      );
      expect(await store.list('feeds'), ['ok', 'x&lt;']);
    },
  );

  group('a route that cannot be reached', () {
    for (final error in [
      const PeerUnreachableException('no address for dav.example.com'),
      const TlsFailure('the handshake was refused'),
      const SocketException('connection refused'),
    ]) {
      test('$error is a RouteUnavailableException for each call', () async {
        final store = _store((_) => throw error);
        await expectLater(
          store.list('feeds'),
          throwsA(
            isA<RouteUnavailableException>().having(
              (e) => e.cause,
              'cause',
              same(error),
            ),
          ),
        );
        await expectLater(
          store.read('a.bin'),
          throwsA(isA<RouteUnavailableException>()),
        );
        await expectLater(
          store.writeOnce('a.bin', Uint8List(1)),
          throwsA(isA<RouteUnavailableException>()),
        );
        await expectLater(
          store.modifiedMs('a.bin'),
          throwsA(isA<RouteUnavailableException>()),
        );
        await expectLater(
          store.delete('a.bin'),
          throwsA(isA<RouteUnavailableException>()),
        );
      });
    }

    test(
      'a connection that drops while the body arrives is the same',
      () async {
        final store = WebDavStore(
          Uri.parse('https://dav.example.com/root'),
          client: MockClient.streaming(
            (_, _) async => http.StreamedResponse(
              Stream.error(const PeerUnreachableException('connection reset')),
              207,
            ),
          ),
          allowLoopback: true,
        );
        await expectLater(
          store.list('feeds'),
          throwsA(isA<RouteUnavailableException>()),
        );
      },
    );
  });

  group('getlastmodified', () {
    Future<int?> modified(String date) => _store(
      (_) => http.Response(
        '<multistatus xmlns="DAV:"><getlastmodified>$date</getlastmodified>'
        '</multistatus>',
        207,
      ),
    ).modifiedMs('a.bin');

    test('a date that exists is its time', () async {
      expect(
        await modified('Tue, 15 Nov 1994 08:12:31 GMT'),
        DateTime.utc(1994, 11, 15, 8, 12, 31).millisecondsSinceEpoch,
      );
    });

    for (final date in [
      'Tue, 31 Feb 2020 08:12:31 GMT',
      'Tue, 15 Nov 1994 24:00:00 GMT',
      'Tue, 15 Nov 1994 08:12:60 GMT',
      'Thu, 01 Jan 1960 00:00:00 GMT',
    ]) {
      test('$date is refused, not rolled over or made negative', () async {
        await expectLater(
          modified(date),
          _failedWith('no getlastmodified for a.bin'),
        );
      });
    }
  });
}

class _TrackingClient extends http.BaseClient {
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      throw UnimplementedError();

  @override
  void close() => closed = true;
}
