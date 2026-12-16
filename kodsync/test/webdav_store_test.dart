import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/webdav_store.dart';
import 'package:test/test.dart';

import 'support/webdav_fake.dart';

WebDavStore _store(http.Response Function(http.Request) answer) => WebDavStore(
  Uri.parse('https://dav.example.com/root'),
  client: MockClient((r) async => answer(r)),
);

Matcher _failedWith(String text) => throwsA(
  isA<KodsyncException>().having((e) => e.message, 'message', contains(text)),
);

void main() {
  test('a write makes each missing collection once per store', () async {
    final made = <String>[];
    final store = WebDavStore(
      Uri.parse('https://dav.example.com/root'),
      client: MockClient((r) async {
        if (r.method == 'MKCOL') made.add(r.url.path);
        return http.Response('', r.method == 'HEAD' ? 404 : 201);
      }),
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
    WebDavStore(Uri.parse('https://dav.example.com'), client: given).close();
    expect(given.closed, isFalse);
    WebDavStore(Uri.parse('https://dav.example.com')).close();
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
      final store = WebDavStore(fake.root);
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
}

class _TrackingClient extends http.BaseClient {
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      throw UnimplementedError();

  @override
  void close() => closed = true;
}
