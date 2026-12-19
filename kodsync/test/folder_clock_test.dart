import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/directory_store.dart';
import 'package:kodsync/src/folder_clock.dart';
import 'package:kodsync/src/webdav_store.dart';
import 'package:test/test.dart';

import 'support/webdav_fake.dart';

final Uint8List _entry = Uint8List.fromList(List.filled(40, 3));

void main() {
  group('folder recovery clock', () {
    test('on WebDAV the server clock decides the wait', () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final store = WebDavStore(fake.root);
      final start = DateTime.utc(2026, 12, 1, 9);
      fake.clock = () => start;
      await publishRecoverStart(store, _entry);
      final hash = await sha512(_entry);
      final clock = folderRecoveryClock(store: store, random: Random(1));

      fake.clock = () => start.add(const Duration(hours: 72, seconds: -1));
      expect(await clock(hash), isFalse);

      fake.clock = () => start.add(const Duration(hours: 72));
      expect(await clock(hash), isTrue);
    });

    test('a probe is removed after each read', () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final store = WebDavStore(fake.root);
      await publishRecoverStart(store, _entry);
      final clock = folderRecoveryClock(store: store, random: Random(2));
      await clock(await sha512(_entry));
      expect(fake.files.keys.where((k) => k.startsWith('clock/')), isEmpty);
    });

    test('a start that was never published does not elapse', () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final clock = folderRecoveryClock(
        store: WebDavStore(fake.root),
        random: Random(3),
      );
      expect(await clock(await sha512(_entry)), isFalse);
    });

    test(
      'on a local folder the file time is the device clock, and it decides',
      () async {
        final tmp = Directory.systemTemp.createTempSync('kodsync-clock-');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final store = DirectoryStore('${tmp.path}/kodsync-notes-pool');
        await publishRecoverStart(store, _entry);
        final hash = await sha512(_entry);
        final anchor = File(
          '${tmp.path}/kodsync-notes-pool/${recoverStartPath(hash)}',
        );
        final clock = folderRecoveryClock(store: store, random: Random(4));

        await anchor.setLastModified(
          DateTime.now().subtract(const Duration(hours: 1)),
        );
        expect(await clock(hash), isFalse);

        await anchor.setLastModified(
          DateTime.now().subtract(const Duration(hours: 73)),
        );
        expect(await clock(hash), isTrue);
      },
    );

    test('a completion file that is not a chain entry is not an end', () async {
      final tmp = Directory.systemTemp.createTempSync('kodsync-clock-');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final root = '${tmp.path}/kodsync-notes-pool';
      final store = DirectoryStore(root);
      await publishRecoverStart(store, _entry);
      final hash = await sha512(_entry);
      await File('$root/${recoverStartPath(hash)}')
          .setLastModified(DateTime.now().subtract(const Duration(hours: 2)));
      await store.writeOnce('recover/junk.complete', Uint8List.fromList([1]));
      await store.writeOnce('feeds/other/0.seg', Uint8List.fromList([1]));
      expect(await folderWritesAfterStart(store)(hash, 'dev'), isTrue);
    });
  });
}
