import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/directory_store.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/webdav_store.dart';
import 'package:test/test.dart';

import 'support/webdav_fake.dart';

Uint8List _bytes(String s) => Uint8List.fromList(s.codeUnits);

/// Every store must pass these: they are what the feed layer relies on.
void folderStoreContract(
  String name,
  Future<FolderStore> Function() make, {
  // Clears what an earlier test left, for a server that cannot start empty.
  Future<void> Function(FolderStore)? reset,
}) {
  group('$name contract', () {
    late FolderStore store;

    setUp(() async {
      store = await make();
      await reset?.call(store);
    });

    test('writes a file and reads it back', () async {
      expect(await store.writeOnce('feeds/BOB/0.seg', _bytes('one')), isTrue);
      expect(await store.read('feeds/BOB/0.seg'), _bytes('one'));
    });

    test(
      'a second write to the same path is refused and changes nothing',
      () async {
        await store.writeOnce('feeds/BOB/0.seg', _bytes('first'));
        expect(
          await store.writeOnce('feeds/BOB/0.seg', _bytes('second')),
          isFalse,
        );
        expect(await store.read('feeds/BOB/0.seg'), _bytes('first'));
      },
    );

    test(
      'a missing file reads as null and a missing folder lists empty',
      () async {
        expect(await store.read('feeds/NOBODY/9.seg'), isNull);
        expect(await store.list('feeds/NOBODY'), isEmpty);
      },
    );

    test('lists one level, files and folders alike, sorted', () async {
      await store.writeOnce('feeds/BOB/1.seg', _bytes('b1'));
      await store.writeOnce('feeds/BOB/0.seg', _bytes('b0'));
      await store.writeOnce('feeds/ALICE/0.seg', _bytes('a0'));
      await store.writeOnce('feeds/BOB/deep/x.seg', _bytes('x'));
      expect(await store.list('feeds'), ['ALICE', 'BOB']);
      expect(await store.list('feeds/BOB'), ['0.seg', '1.seg', 'deep']);
    });

    test('delete removes a file and a missing file is no error', () async {
      await store.writeOnce('offers/x.hello', _bytes('h'));
      await store.delete('offers/x.hello');
      expect(await store.read('offers/x.hello'), isNull);
      await store.delete('offers/x.hello');
    });

    test(
      'a path that could leave the folder is refused before any request',
      () async {
        for (final bad in ['../escape', 'a/../b', '/abs', 'a//b', 'a\\b', '']) {
          expect(
            () => store.read(bad),
            throwsA(isA<KodsyncException>()),
            reason: bad,
          );
          expect(
            () => store.writeOnce(bad, _bytes('x')),
            throwsA(isA<KodsyncException>()),
            reason: bad,
          );
        }
      },
    );

    test(
      'modifiedMs is null for a missing file and a time once written',
      () async {
        expect(await store.modifiedMs('feeds/NOBODY/9.seg'), isNull);
        final before = DateTime.now().toUtc().millisecondsSinceEpoch;
        await store.writeOnce('feeds/BOB/0.seg', _bytes('one'));
        final ms = await store.modifiedMs('feeds/BOB/0.seg');
        expect(ms, isNotNull);
        expect(ms!, greaterThan(before - 2000));
        expect(ms, lessThan(DateTime.now().millisecondsSinceEpoch + 2000));
      },
    );

    test('binary content survives unchanged', () async {
      final all = Uint8List.fromList([for (var i = 0; i < 256; i++) i]);
      await store.writeOnce('blobs/x/0.chunk', all);
      expect(await store.read('blobs/x/0.chunk'), all);
    });
  });
}

void main() {
  // A real server, when the run names one: the same contract, against a
  // folder the run created. Example: rclone serve webdav DIR --addr 127.0.0.1:28772.
  final realUrl = Platform.environment['KODSYNC_WEBDAV_URL'];
  if (realUrl != null) {
    folderStoreContract(
      'WebDavStore (real server)',
      () async => WebDavStore(Uri.parse(realUrl), allowLoopback: true),
      reset: (s) async {
        for (final dir in ['feeds', 'offers', 'blobs']) {
          await s.delete(dir);
        }
      },
    );
  }

  late Directory tmp;

  setUp(() => tmp = Directory.systemTemp.createTempSync('kodsync-folder-'));
  tearDown(() => tmp.deleteSync(recursive: true));

  folderStoreContract(
    'DirectoryStore',
    () async => DirectoryStore('${tmp.path}/kodsync-notes-pool'),
  );

  group('DirectoryStore writes', () {
    test('a write whose temp name is too long fails and leaves no temp file '
        'behind', () async {
      final store = DirectoryStore('${tmp.path}/pool');
      // The temp name adds more than the 255-byte name limit allows.
      final name = 'x' * 250;
      await expectLater(
        store.writeOnce('feeds/BOB/$name', _bytes('one')),
        throwsA(isA<FileSystemException>()),
      );
      final names = Directory('${tmp.path}/pool/feeds/BOB')
          .listSync()
          .map((e) => e.uri.pathSegments.last)
          .toList();
      expect(names.where((n) => n.endsWith('.tmp')), isEmpty);
      expect(
        names,
        isNot(contains(name)),
        reason: 'the empty claim is removed',
      );
    });
  });

  group('DirectoryStore caps', () {
    test('a file over the read cap is refused while it is read', () async {
      final store = DirectoryStore('${tmp.path}/pool');
      await store.writeOnce('feeds/BOB/0.seg', Uint8List(kMaxFileBytes + 1));
      await expectLater(
        store.read('feeds/BOB/0.seg'),
        throwsA(isA<FolderLimitException>()),
      );
    });

    test('a listing over the entry cap is refused', () async {
      final store = DirectoryStore('${tmp.path}/pool', maxEntries: 2);
      for (final name in ['a', 'b', 'c']) {
        await store.writeOnce('feeds/$name/0.seg', _bytes('x'));
      }
      await expectLater(
        store.list('feeds'),
        throwsA(isA<FolderLimitException>()),
      );
    });
  });

  group('WebDavStore', () {
    late WebDavFake fake;
    late WebDavStore store;

    setUp(() async {
      fake = await WebDavFake.start();
      store = fake.store();
    });
    tearDown(() => fake.close());

    folderStoreContract('WebDavStore', () async => fake.store());

    test('modifiedMs reads the server clock, at second precision', () async {
      fake.clock = () => DateTime.utc(1994, 11, 15, 8, 12, 31);
      await store.writeOnce('feeds/BOB/0.seg', _bytes('one'));
      expect(
        await store.modifiedMs('feeds/BOB/0.seg'),
        DateTime.utc(1994, 11, 15, 8, 12, 31).millisecondsSinceEpoch,
      );
    });

    test('sends the headers it is given on every request', () async {
      fake.requiredAuth = 'Basic dGVzdDp0ZXN0';
      final store = fake.store(
        headers: const {'Authorization': 'Basic dGVzdDp0ZXN0'},
      );
      expect(await store.writeOnce('offers/a.hello', _bytes('h')), isTrue);
      expect(await store.read('offers/a.hello'), _bytes('h'));
    });

    test(
      'without the credentials the server refuses, and the store fails',
      () async {
        fake.requiredAuth = 'Basic dGVzdDp0ZXN0';
        final store = fake.store();
        expect(
          () => store.read('offers/a.hello'),
          throwsA(isA<KodsyncException>()),
        );
      },
    );

    test(
      'does not follow a redirect, so credentials stay on the base host',
      () async {
        fake.redirectGetTo = '/elsewhere/leak';
        final store = fake.store();
        await expectLater(
          store.read('feeds/BOB/0.seg'),
          throwsA(isA<KodsyncException>()),
        );
        expect(fake.log.where((l) => l.contains('leak')), isEmpty);
      },
    );

    test('refuses a plain http base, loopback included', () {
      for (final base in [
        'http://files.example.com/dav/',
        'http://127.0.0.1:8080/dav/',
        'http://localhost/dav/',
      ]) {
        expect(
          () => WebDavStore(Uri.parse(base), allowLoopback: true),
          throwsArgumentError,
          reason: base,
        );
      }
    });

    test(
      'a write creates the folders above it, and a second write is refused',
      () async {
        expect(await store.writeOnce('feeds/BOB/0.seg', _bytes('x')), isTrue);
        expect(fake.dirs, containsAll(['feeds', 'feeds/BOB']));
        expect(await store.writeOnce('feeds/BOB/0.seg', _bytes('y')), isFalse);
      },
    );

    test(
      'a server that ignores If-None-Match still never replaces a file',
      () async {
        // The rclone case: the condition is ignored, so the store must check.
        fake.ignoreConditions = true;
        await store.writeOnce('feeds/BOB/0.seg', _bytes('first'));
        expect(
          await store.writeOnce('feeds/BOB/0.seg', _bytes('second')),
          isFalse,
        );
        expect(await store.read('feeds/BOB/0.seg'), _bytes('first'));
      },
    );

    test(
      'a file the server refuses to create is an error, not a silent drop',
      () async {
        // A parent that is a file, not a folder: the server answers 409.
        fake.files['feeds'] = _bytes('not a folder');
        await expectLater(
          store.writeOnce('feeds/BOB/0.seg', _bytes('x')),
          throwsA(isA<KodsyncException>()),
        );
      },
    );
  });
}
