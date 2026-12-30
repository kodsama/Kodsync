import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/src/directory_store.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/webdav_store.dart';
import 'package:test/test.dart';

String _propfind(List<String> hrefs) =>
    '<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">'
    '${[for (final h in hrefs) '<D:response><D:href>$h</D:href></D:response>'].join()}'
    '</D:multistatus>';

WebDavStore _store(http.Client client) => WebDavStore(
  Uri.parse('https://sync.test/dav/'),
  client: client,
  allowLoopback: true,
);

void main() {
  group('listing hrefs', () {
    test('names only the children under the base origin and path', () async {
      final xml = _propfind([
        'http://evil.example/dav/feeds/dev1/',
        '/dav/feeds/dev2/',
        'https://sync.test/dav/feeds/dev3/',
        'https://sync.test:444/dav/feeds/dev4/',
        'http://sync.test/dav/feeds/dev6/',
        '/other/feeds/dev5/',
      ]);
      final store = _store(MockClient((_) async => http.Response(xml, 207)));
      expect(await store.list('feeds'), ['dev2', 'dev3']);
      expect(store.ignoredCount, 4);
    });

    test('an href that does not parse is ignored, not thrown', () async {
      final xml = _propfind(['http://[::1', '/dav/feeds/dev1/']);
      final store = _store(MockClient((_) async => http.Response(xml, 207)));
      expect(await store.list('feeds'), ['dev1']);
    });

    test('a name that decodes to a path is dropped from the listing', () async {
      final xml = _propfind(['/dav/feeds/..%2F..%2Fx/', '/dav/feeds/dev1/']);
      final store = _store(MockClient((_) async => http.Response(xml, 207)));
      expect(await store.list('feeds'), ['dev1']);
    });
  });

  group('isSafeEntryName', () {
    test('refuses names that are not one entry', () {
      for (final bad in [
        '',
        '.',
        '..',
        '../../x',
        'a/b',
        r'a\b',
        'a\u0000b',
        'a\nb',
      ]) {
        expect(isSafeEntryName(bad), isFalse, reason: bad);
      }
    });

    test('refuses names Win32 cannot hold, on every OS', () {
      for (final bad in [
        'a*b',
        'a?b',
        'a"b',
        'a<b',
        'a>b',
        'a|b',
        'CONIN\$',
        'conout\$',
        'conin\$.txt',
        'CONOUT\$.log',
      ]) {
        expect(isSafeEntryName(bad), isFalse, reason: bad);
      }
    });

    test('accepts the names the feed layout writes', () {
      for (final good in ['dev1', '0.seg', 'x y', 'Ab-_9']) {
        expect(isSafeEntryName(good), isTrue, reason: good);
      }
    });
  });

  group('size caps', () {
    test('a file over the segment cap is refused, not buffered', () async {
      final big = Uint8List(kMaxFileBytes + 1);
      final store = _store(
        MockClient((_) async => http.Response.bytes(big, 200)),
      );
      await expectLater(
        store.read('feeds/dev1/0.seg'),
        throwsA(isA<FolderLimitException>()),
      );
    });

    test('a file at the cap is read whole', () async {
      final ok = Uint8List(1024);
      final store = _store(
        MockClient((_) async => http.Response.bytes(ok, 200)),
      );
      expect(await store.read('feeds/dev1/0.seg'), ok);
    });

    test('a listing over the cap is refused, not parsed', () async {
      final huge = Uint8List(kMaxListingBytes + 1);
      final store = _store(
        MockClient((_) async => http.Response.bytes(huge, 207)),
      );
      await expectLater(
        store.list('feeds'),
        throwsA(isA<FolderLimitException>()),
      );
    });
  });

  group('base URL', () {
    test('userinfo is refused and the message does not repeat it', () {
      final url = Uri.parse('https://user:hunter2@sync.test/dav/');
      expect(
        () => WebDavStore(url, allowLoopback: true),
        throwsA(
          isA<ArgumentError>().having(
            (e) => e.toString(),
            'message',
            isNot(contains('hunter2')),
          ),
        ),
      );
    });

    test('userinfo on plain http is refused too', () {
      expect(
        () => WebDavStore(
          Uri.parse('http://user:hunter2@127.0.0.1/dav/'),
          allowLoopback: true,
        ),
        throwsArgumentError,
      );
    });
  });

  group('nested listings a reader follows', () {
    late Directory tmp;
    late String root;
    late DirectoryStore store;

    setUp(() {
      tmp = Directory.systemTemp.createTempSync('kodsync-listing-');
      root = '${tmp.path}/folder';
      Directory(root).createSync();
      store = DirectoryStore(root);
    });
    tearDown(() => tmp.deleteSync(recursive: true));

    void file(String path) {
      Directory(path).parent.createSync(recursive: true);
      File(path).writeAsBytesSync([1]);
    }

    test('a name that is not one entry is left out of the walk', () async {
      file('$root/feeds/a:b/0.seg');
      file('$root/feeds/dev1/0.seg');
      expect(await filesUnder(store, 'feeds'), ['feeds/dev1/0.seg']);
    });

    test('a link the store refuses to list is left out of the walk', () async {
      final outside = Directory('${tmp.path}/outside')..createSync();
      file('$root/feeds/dev1/0.seg');
      Link('$root/feeds/dev2').createSync(outside.path);
      expect(await filesUnder(store, 'feeds'), ['feeds/dev1/0.seg']);
      expect(await listReadable(store, 'feeds/dev2'), isNull);
    });

    test('a listing over its cap reads as refused, not as empty', () async {
      final capped = DirectoryStore(root, maxEntries: 1);
      file('$root/feeds/dev1/0.seg');
      file('$root/feeds/dev2/0.seg');
      expect(await listReadable(capped, 'feeds'), isNull);
      expect(await filesUnder(capped, 'feeds'), isEmpty);
    });

    test('a walk stops at the depth of a pool\'s files', () async {
      file('$root/wraps/2/auth/dev1.wrap');
      file('$root/wraps/2/auth/deeper/x');
      expect(await filesUnder(store, 'wraps'), ['wraps/2/auth/dev1.wrap']);
    });

    test('a walk past its path budget is refused', () async {
      file('$root/feeds/dev1/0.seg');
      file('$root/feeds/dev1/1.seg');
      await expectLater(
        filesUnder(store, 'feeds', maxPaths: 2),
        throwsA(isA<FolderLimitException>()),
      );
      expect(await filesUnder(store, 'feeds', maxPaths: 3), hasLength(2));
    });

    test('a route failure passes through the listing', () async {
      await expectLater(
        listReadable(_OfflineFolder(), 'feeds'),
        throwsA(isA<RouteUnavailableException>()),
      );
    });
  });
}

/// A folder whose provider cannot be reached.
class _OfflineFolder extends MemoryFolderStore {
  @override
  Future<List<String>> list(String dir) async =>
      throw const RouteUnavailableException('the folder is offline');
}
