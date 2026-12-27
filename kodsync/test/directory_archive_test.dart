import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

Uint8List _bytes(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  late Directory root;

  setUp(() {
    root = Directory.systemTemp.createTempSync('kodsync-archive-');
  });

  tearDown(() {
    if (root.existsSync()) root.deleteSync(recursive: true);
  });

  test('a restarted device still knows what it verified', () async {
    final before = DirectoryFeedArchive('${root.path}/archive');
    await before.store('BOBAAAAAAAAAAAAAAAAAAA', 0, _bytes('zero'));
    await before.store('BOBAAAAAAAAAAAAAAAAAAA', 1, _bytes('one'));

    // A new instance stands for the app after a restart.
    final after = DirectoryFeedArchive('${root.path}/archive');
    expect(await after.highestSeq('BOBAAAAAAAAAAAAAAAAAAA'), 1);
    expect(await after.segment('BOBAAAAAAAAAAAAAAAAAAA', 0), _bytes('zero'));
    expect(await after.highestSeq('CAROLAAAAAAAAAAAAAAAAA'), isNull);
  });

  test('a stored segment is owner-only', () async {
    final archive = DirectoryFeedArchive('${root.path}/archive');
    await archive.store('BOBAAAAAAAAAAAAAAAAAAA', 0, _bytes('zero'));
    final path = '${root.path}/archive/BOBAAAAAAAAAAAAAAAAAAA/0.seg';
    expect(FileStat.statSync(path).mode & 0x1FF, 0x180);
  }, skip: Platform.isWindows ? 'no file modes on Windows' : false);

  test('a rollback is visible: the archive keeps the higher seq', () async {
    // The feed layer refuses a folder that shows less than this. The archive
    // must not forget it, or a restart would accept the lower view.
    final archive = DirectoryFeedArchive('${root.path}/archive');
    await archive.store('BOBAAAAAAAAAAAAAAAAAAA', 2, _bytes('two'));
    final restarted = DirectoryFeedArchive('${root.path}/archive');
    expect(await restarted.highestSeq('BOBAAAAAAAAAAAAAAAAAAA'), 2);
  });

  test('different bytes under an archived seq are refused', () async {
    final archive = DirectoryFeedArchive('${root.path}/archive');
    await archive.store('BOBAAAAAAAAAAAAAAAAAAA', 0, _bytes('signed'));
    await archive.store('BOBAAAAAAAAAAAAAAAAAAA', 0, _bytes('signed'));
    await expectLater(
      archive.store('BOBAAAAAAAAAAAAAAAAAAA', 0, _bytes('forked')),
      throwsA(isA<IntegrityException>()),
    );
    expect(
      await archive.segment('BOBAAAAAAAAAAAAAAAAAAA', 0),
      _bytes('signed'),
    );
  });

  test('a second process writing the same seq cannot be overwritten', () async {
    const id = 'BOBAAAAAAAAAAAAAAAAAAA';
    final dir = Directory('${root.path}/archive/$id')
      ..createSync(recursive: true);
    // The other process holds the device's lock, writes its own segment 0
    // while this one waits, then lets go.
    final script = File('${root.path}/other.dart')
      ..writeAsStringSync('''
import 'dart:io';
Future<void> main() async {
  final lock = await File('${dir.path}/.lock').open(mode: FileMode.append);
  await lock.lock(FileLock.blockingExclusive);
  stdout.writeln('locked');
  await stdout.flush();
  await Future<void>.delayed(const Duration(milliseconds: 500));
  File('${dir.path}/0.seg').writeAsStringSync('theirs');
  await lock.close();
}
''');
    final other = await Process.start(Platform.resolvedExecutable, [
      script.path,
    ]);
    await other.stdout.firstWhere((line) => line.isNotEmpty);

    final archive = DirectoryFeedArchive('${root.path}/archive');
    await expectLater(
      archive.store(id, 0, _bytes('ours')),
      throwsA(isA<IntegrityException>()),
    );
    expect(await other.exitCode, 0);
    expect(await archive.segment(id, 0), _bytes('theirs'));
  }, testOn: '!windows');

  test('a torn write under a temp name is not counted', () async {
    final archive = DirectoryFeedArchive('${root.path}/archive');
    await archive.store('BOBAAAAAAAAAAAAAAAAAAA', 0, _bytes('zero'));
    // A crash between the temp write and the rename leaves this behind.
    File('${root.path}/archive/BOBAAAAAAAAAAAAAAAAAAA/1.seg.123.tmp')
        .writeAsBytesSync([1, 2]);
    expect(await archive.highestSeq('BOBAAAAAAAAAAAAAAAAAAA'), 0);
    expect(await archive.segment('BOBAAAAAAAAAAAAAAAAAAA', 1), isNull);
  });

  test('a device id that could escape the archive is refused', () async {
    final archive = DirectoryFeedArchive('${root.path}/archive');
    for (final bad in ['../x', 'a/b', '', '.', 'a\\b']) {
      await expectLater(
        archive.store(bad, 0, _bytes('x')),
        throwsA(isA<KodsyncException>()),
        reason: bad,
      );
    }
    expect(root.listSync(recursive: true).whereType<File>(), isEmpty);
  });

  group('a link in the archive', () {
    const id = 'BOBAAAAAAAAAAAAAAAAAAA';
    late Directory outside;
    late File victim;

    setUp(() {
      outside = Directory('${root.path}/outside')..createSync();
      victim = File('${outside.path}/secret')..writeAsStringSync('keep');
    });

    test(
      'a device directory that is a link is refused, never entered',
      () async {
        final archive = DirectoryFeedArchive('${root.path}/archive');
        Directory('${root.path}/archive').createSync();
        Link('${root.path}/archive/$id').createSync(outside.path);
        await expectLater(
          archive.store(id, 0, _bytes('evil')),
          throwsA(isA<KodsyncException>()),
        );
        await expectLater(
          archive.highestSeq(id),
          throwsA(isA<KodsyncException>()),
        );
        expect(outside.listSync().map((e) => e.path), [victim.path]);
      },
    );

    test(
      'a segment that is a link is neither read nor written through',
      () async {
        final archive = DirectoryFeedArchive('${root.path}/archive');
        await archive.store(id, 1, _bytes('one'));
        Link('${root.path}/archive/$id/0.seg').createSync(victim.path);
        await expectLater(
          archive.segment(id, 0),
          throwsA(isA<KodsyncException>()),
        );
        await expectLater(
          archive.store(id, 0, _bytes('evil')),
          throwsA(isA<KodsyncException>()),
        );
        expect(victim.readAsStringSync(), 'keep');
      },
    );

    test(
      'a link named like a segment is no segment the archive holds',
      () async {
        final archive = DirectoryFeedArchive('${root.path}/archive');
        await archive.store(id, 0, _bytes('zero'));
        Link('${root.path}/archive/$id/5.seg').createSync(victim.path);
        expect(await archive.highestSeq(id), 0);
      },
    );

    test('a lock that is a link is not opened', () async {
      final archive = DirectoryFeedArchive('${root.path}/archive');
      Directory('${root.path}/archive/$id').createSync(recursive: true);
      Link('${root.path}/archive/$id/.lock').createSync(victim.path);
      await expectLater(
        archive.store(id, 0, _bytes('evil')),
        throwsA(isA<KodsyncException>()),
      );
      expect(victim.readAsStringSync(), 'keep');
    });
  });
}
