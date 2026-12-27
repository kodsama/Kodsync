import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/directory_store.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

Uint8List _bytes(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  late Directory tmp;
  late Directory root;
  late Directory outside;
  late DirectoryStore store;

  setUp(() {
    tmp = Directory.systemTemp.createTempSync('kodsync-links-');
    root = Directory('${tmp.path}/folder')..createSync();
    outside = Directory('${tmp.path}/outside')..createSync();
    store = DirectoryStore(root.path);
  });

  tearDown(() => tmp.deleteSync(recursive: true));

  void planted(String inside, String target) {
    Directory(inside).parent.createSync(recursive: true);
    Link(inside).createSync(target);
  }

  test(
    'a named pipe in the folder reads as absent instead of blocking',
    () async {
      final pipe = '${root.path}/pipe';
      expect(Process.runSync('mkfifo', [pipe]).exitCode, 0);
      expect(
        await store.read('pipe').timeout(const Duration(seconds: 5)),
        isNull,
      );
    },
  );

  test('a symlinked segment is not read', () async {
    final victim = File('${outside.path}/secret')..writeAsStringSync('secret');
    planted('${root.path}/feeds/dev1/0.seg', victim.path);
    await expectLater(
      store.read('feeds/dev1/0.seg'),
      throwsA(isA<KodsyncException>()),
    );
  });

  test('a write through a symlinked segment changes nothing outside', () async {
    final victim = File('${outside.path}/secret')..writeAsStringSync('keep');
    planted('${root.path}/feeds/dev1/0.seg', victim.path);
    await expectLater(
      store.writeOnce('feeds/dev1/0.seg', _bytes('evil')),
      throwsA(isA<KodsyncException>()),
    );
    expect(victim.readAsStringSync(), 'keep');
  });

  test('a symlinked feed directory is refused on write', () async {
    planted('${root.path}/feeds/dev1', outside.path);
    await expectLater(
      store.writeOnce('feeds/dev1/0.seg', _bytes('evil')),
      throwsA(isA<KodsyncException>()),
    );
    expect(outside.listSync(), isEmpty);
  });

  test('delete removes a symlink itself, never its target', () async {
    final victim = File('${outside.path}/keep')..writeAsStringSync('keep');
    planted('${root.path}/feeds/dev1/0.seg', victim.path);
    await store.delete('feeds/dev1/0.seg');
    expect(victim.existsSync(), isTrue);
    expect(
      FileSystemEntity.typeSync(
        '${root.path}/feeds/dev1/0.seg',
        followLinks: false,
      ),
      FileSystemEntityType.notFound,
    );
  });

  test('a written file is owner-only and leaves no temp file behind', () async {
    expect(await store.writeOnce('feeds/dev1/0.seg', _bytes('one')), isTrue);
    final path = '${root.path}/feeds/dev1/0.seg';
    expect(FileStat.statSync(path).mode & 0x1FF, 0x180);
    expect(Directory('${root.path}/feeds/dev1').listSync().map((e) => e.path), [
      path,
    ]);
  }, skip: Platform.isWindows ? 'no file modes on Windows' : false);

  test(
    'a name held by a directory is not written, and the directory stays',
    () async {
      Directory('${root.path}/feeds/dev1/0.seg').createSync(recursive: true);
      expect(await store.writeOnce('feeds/dev1/0.seg', _bytes('x')), isFalse);
      expect(
        FileSystemEntity.typeSync('${root.path}/feeds/dev1/0.seg'),
        FileSystemEntityType.directory,
      );
    },
  );

  test('the owner-only mode is 0600, and a file system that refuses it is not '
      'an error', () async {
    final modes = <int>[];
    expect(
      () => makeOwnerOnly(
        '${root.path}/a.tmp',
        chmod: (path, mode) {
          modes.add(mode);
          return -1;
        },
      ),
      returnsNormally,
    );
    expect(modes, [0x180]);
  }, skip: Platform.isWindows ? 'no file modes on Windows' : false);

  test('delete removes a directory with what it holds', () async {
    await store.writeOnce('feeds/dev1/0.seg', _bytes('a'));
    await store.delete('feeds/dev1');
    expect(Directory('${root.path}/feeds/dev1').existsSync(), isFalse);
    expect(await store.read('feeds/dev1/0.seg'), isNull);
  });

  test(
    'delete of a folder removes a link inside it and keeps what it names',
    () async {
      final keep = File('${outside.path}/keep')..writeAsStringSync('keep');
      await store.writeOnce('feeds/dev1/0.seg', _bytes('a'));
      planted('${root.path}/feeds/dev1/inner', outside.path);
      await store.delete('feeds/dev1');
      expect(keep.readAsStringSync(), 'keep');
      expect(Directory('${root.path}/feeds/dev1').existsSync(), isFalse);
    },
  );

  test(
    'owner-only mode is never set through a link, so the file it names keeps '
    'its mode',
    () async {
      final victim = File('${outside.path}/secret')..writeAsStringSync('keep');
      Process.runSync('chmod', ['644', victim.path]);
      final planted = '${root.path}/a.tmp';
      Link(planted).createSync(victim.path);
      expect(() => makeOwnerOnly(planted), throwsA(isA<KodsyncException>()));
      expect(FileStat.statSync(victim.path).mode & 0x1FF, 0x1A4);
    },
    skip: Platform.isWindows ? 'no file modes on Windows' : false,
  );
}
