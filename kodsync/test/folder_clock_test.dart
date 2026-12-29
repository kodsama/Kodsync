import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/chain_state.dart' show kRecoveryMinWait;
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/directory_store.dart';
import 'package:kodsync/src/folder_clock.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/models.dart' show PoolRoute;
import 'package:kodsync/src/pool_store.dart';
import 'package:test/test.dart';

import 'support/webdav_fake.dart';

final Uint8List _entry = Uint8List.fromList(List.filled(40, 3));

void main() {
  group('folder recovery clock', () {
    test('on WebDAV the server clock decides the wait', () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final store = fake.store();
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

    test('with several routes the wait passes only when it has on each, so '
        'one route that dates the start back does not end it', () async {
      final hostile = await WebDavFake.start();
      final honest = await WebDavFake.start();
      addTearDown(hostile.close);
      addTearDown(honest.close);
      final now = DateTime.utc(2026, 12, 1, 9);
      hostile.clock = () => now.subtract(const Duration(hours: 100));
      honest.clock = () => now.subtract(const Duration(hours: 1));
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(const PoolRoute.peers(), hostile.store()),
        OpenRoute(const PoolRoute.peers(), honest.store()),
      ]);
      await publishRecoverStart(store, _entry);
      hostile.clock = () => now;
      honest.clock = () => now;
      final clock = folderRecoveryClock(store: store, random: Random(4));
      expect(await clock(await sha512(_entry)), isFalse);
    });

    test('with several routes any route that shows no completion contests '
        'the recovery, whatever another route dates', () async {
      final hostile = await WebDavFake.start();
      final honest = await WebDavFake.start();
      addTearDown(hostile.close);
      addTearDown(honest.close);
      final complete = Uint8List.fromList(List.filled(40, 4));
      final start = DateTime.utc(2026, 12, 1, 9);
      hostile.clock = () => start;
      await publishRecoverStart(hostile.store(), _entry);
      await publishRecoverStart(honest.store(), _entry);
      hostile.clock = () => start.add(const Duration(hours: 100));
      final completeHash = await sha512(complete);
      await hostile.store().writeOnce(
        recoverCompletePath(completeHash),
        complete,
      );
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(const PoolRoute.peers(), hostile.store()),
        OpenRoute(const PoolRoute.peers(), honest.store()),
      ]);
      final contested = folderWritesAfterStart(store);
      expect(
        await contested(await sha512(_entry), 'recovering', completeHash),
        isTrue,
      );
    });

    test('a route that could not be opened holds the wait and contests the '
        'recovery, whatever the other routes show', () async {
      final honest = await WebDavFake.start();
      addTearDown(honest.close);
      final start = DateTime.utc(2026, 12, 1, 9);
      honest.clock = () => start;
      await publishRecoverStart(honest.store(), _entry);
      honest.clock = () => start.add(const Duration(hours: 100));
      final complete = Uint8List.fromList(List.filled(40, 5));
      final completeHash = await sha512(complete);
      await honest.store().writeOnce(
        recoverCompletePath(completeHash),
        complete,
      );
      final store = PoolStore(
        MemoryFolderStore(),
        [OpenRoute(const PoolRoute.peers(), honest.store())],
        unopened: {
          const PoolRoute.folder({'folder': 'gone'}): 'refused',
        },
      );
      final hash = await sha512(_entry);
      expect(
        await folderRecoveryClock(store: store, random: Random(5))(hash),
        isFalse,
      );
      expect(
        await folderWritesAfterStart(store)(hash, 'recovering', completeHash),
        isTrue,
      );
    });

    test('a probe is removed after each read', () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final store = fake.store();
      await publishRecoverStart(store, _entry);
      final clock = folderRecoveryClock(store: store, random: Random(2));
      await clock(await sha512(_entry));
      expect(fake.files.keys.where((k) => k.startsWith('clock/')), isEmpty);
    });

    test('a start that was never published does not elapse', () async {
      final fake = await WebDavFake.start();
      addTearDown(fake.close);
      final clock = folderRecoveryClock(store: fake.store(), random: Random(3));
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
      final completeHash = await sha512(Uint8List.fromList([7]));
      expect(
        await folderWritesAfterStart(store)(hash, 'dev', completeHash),
        isTrue,
      );
    });

    test('a planted completion file cannot end the contest early', () async {
      // The chain accepts only the completion the kit signed, so the end of
      // the contest is that file's time. A planted file dated before a member
      // wrote must not hide the write.
      final tmp = Directory.systemTemp.createTempSync('kodsync-clock-');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final root = '${tmp.path}/kodsync-notes-pool';
      final store = DirectoryStore(root);
      await publishRecoverStart(store, _entry);
      final hash = await sha512(_entry);
      final completion = await buildChainEntry(
        app: 'notes',
        poolId: 'K7M2XD4RTPV9QW3H',
        seq: 9,
        prev: Uint8List(64),
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        payload: ChainPayload.recoverComplete(
          deviceId: 'dev',
          attester: '',
          attestSig: null,
        ),
        signer: SignKey.fromSeed(Uint8List(32)),
        random: Random(5),
      );
      final completeHash = await sha512(completion);
      await store.writeOnce(recoverCompletePath(completeHash), completion);
      // Signed by a key other than the kit's, so the chain never accepts it.
      final planted = await buildChainEntry(
        app: 'notes',
        poolId: 'K7M2XD4RTPV9QW3H',
        seq: 9,
        prev: Uint8List(64),
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        payload: ChainPayload.recoverComplete(
          deviceId: 'dev',
          attester: '',
          attestSig: null,
        ),
        signer: SignKey.fromSeed(Uint8List.fromList(List.filled(32, 2))),
        random: Random(6),
      );
      final plantedHash = await sha512(planted);
      await store.writeOnce(recoverCompletePath(plantedHash), planted);
      await store.writeOnce(
        'feeds/AAAAAAAAAAAAAAAAAAAAAA/0.seg',
        Uint8List.fromList([1]),
      );
      final now = DateTime.now();
      await File('$root/${recoverStartPath(hash)}')
          .setLastModified(now.subtract(const Duration(hours: 100)));
      await File('$root/feeds/AAAAAAAAAAAAAAAAAAAAAA/0.seg')
          .setLastModified(now.subtract(const Duration(hours: 3)));
      await File('$root/${recoverCompletePath(plantedHash)}')
          .setLastModified(now.subtract(const Duration(hours: 4)));
      await File('$root/${recoverCompletePath(completeHash)}')
          .setLastModified(now.subtract(const Duration(hours: 1)));
      expect(
        await folderWritesAfterStart(store)(hash, 'dev', completeHash),
        isTrue,
      );
    });

    test(
      'the recovering device\'s own writes do not contest its recovery',
      () async {
        final tmp = Directory.systemTemp.createTempSync('kodsync-clock-');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final root = '${tmp.path}/kodsync-notes-pool';
        final store = DirectoryStore(root);
        await publishRecoverStart(store, _entry);
        final hash = await sha512(_entry);
        final completion = Uint8List.fromList(List.filled(40, 7));
        final completeHash = await sha512(completion);
        await store.writeOnce(recoverCompletePath(completeHash), completion);
        await store.writeOnce('feeds/dev/0.seg', Uint8List.fromList([1]));
        final now = DateTime.now();
        await File('$root/${recoverStartPath(hash)}')
            .setLastModified(now.subtract(const Duration(hours: 100)));
        await File('$root/feeds/dev/0.seg')
            .setLastModified(now.subtract(const Duration(hours: 3)));
        await File('$root/${recoverCompletePath(completeHash)}')
            .setLastModified(now.subtract(const Duration(hours: 1)));
        expect(
          await folderWritesAfterStart(store)(hash, 'dev', completeHash),
          isFalse,
        );
      },
    );

    test('a member segment re-stored after the start is found', () async {
      // Repair writes an old segment back, so the provider's times do not rise
      // with seq. The write after the start is the oldest segment's.
      final tmp = Directory.systemTemp.createTempSync('kodsync-clock-');
      addTearDown(() => tmp.deleteSync(recursive: true));
      final root = '${tmp.path}/kodsync-notes-pool';
      final store = DirectoryStore(root);
      await publishRecoverStart(store, _entry);
      final hash = await sha512(_entry);
      final completion = Uint8List.fromList(List.filled(40, 8));
      final completeHash = await sha512(completion);
      await store.writeOnce(recoverCompletePath(completeHash), completion);
      await store.writeOnce(
        'feeds/AAAAAAAAAAAAAAAAAAAAAA/notes.txt',
        Uint8List.fromList([1]),
      );
      final now = DateTime.now();
      for (var seq = 0; seq < 4; seq++) {
        await store.writeOnce(
          'feeds/AAAAAAAAAAAAAAAAAAAAAA/$seq.seg',
          Uint8List.fromList([seq]),
        );
        await File('$root/feeds/AAAAAAAAAAAAAAAAAAAAAA/$seq.seg')
            .setLastModified(now.subtract(Duration(hours: 10 - seq)));
      }
      await File('$root/${recoverStartPath(hash)}')
          .setLastModified(now.subtract(const Duration(hours: 100)));
      await File('$root/feeds/AAAAAAAAAAAAAAAAAAAAAA/0.seg')
          .setLastModified(now.subtract(const Duration(hours: 1)));
      await File('$root/${recoverCompletePath(completeHash)}')
          .setLastModified(now);
      expect(
        await folderWritesAfterStart(store)(hash, 'dev', completeHash),
        isTrue,
      );
    });

    group('a completion counts only a full wait after the start', () {
      final base = DateTime.utc(2026, 12, 1, 9);

      // Anchors a start at [base] and a completion [after] it, with no member
      // write, on a local folder.
      Future<
        ({
          String root,
          DirectoryStore store,
          Uint8List hash,
          Uint8List completeHash,
        })
      >
      recoveryCompletedAfter(Duration after) async {
        final tmp = Directory.systemTemp.createTempSync('kodsync-clock-');
        addTearDown(() => tmp.deleteSync(recursive: true));
        final root = '${tmp.path}/kodsync-notes-pool';
        final store = DirectoryStore(root);
        await publishRecoverStart(store, _entry);
        final hash = await sha512(_entry);
        final completion = Uint8List.fromList(List.filled(40, 9));
        final completeHash = await sha512(completion);
        await store.writeOnce(recoverCompletePath(completeHash), completion);
        await File('$root/${recoverStartPath(hash)}').setLastModified(base);
        await File('$root/${recoverCompletePath(completeHash)}')
            .setLastModified(base.add(after));
        return (
          store: store,
          root: root,
          hash: hash,
          completeHash: completeHash,
        );
      }

      test('a completion written a second after the start is contested, '
          'though the clock has run out', () async {
        final r = await recoveryCompletedAfter(const Duration(seconds: 1));
        expect(
          await folderWritesAfterStart(r.store)(r.hash, 'dev', r.completeHash),
          isTrue,
        );
        final clock = folderRecoveryClock(
          store: r.store,
          random: Random(7),
          wait: kRecoveryMinWait,
        );
        expect(await clock(r.hash), isTrue);
      });

      test('a completion just short of the wait is contested', () async {
        final r = await recoveryCompletedAfter(
          kRecoveryMinWait - const Duration(seconds: 1),
        );
        expect(
          await folderWritesAfterStart(r.store)(r.hash, 'dev', r.completeHash),
          isTrue,
        );
      });

      test('a completion a full wait after the start, with no member write, '
          'is not contested', () async {
        final r = await recoveryCompletedAfter(kRecoveryMinWait);
        expect(
          await folderWritesAfterStart(r.store)(r.hash, 'dev', r.completeHash),
          isFalse,
        );
      });

      // A segment timed inside the contest window, so only the feed's name or
      // its link decides whether it contests.
      void segmentInWindow(String root, String device) {
        final dir = Directory('$root/feeds/$device')
          ..createSync(recursive: true);
        File('${dir.path}/0.seg')
          ..writeAsBytesSync([1])
          ..setLastModifiedSync(base.add(const Duration(hours: 1)));
      }

      const member = 'AAAAAAAAAAAAAAAAAAAAAA';

      test(
        'a feed name that is not a device id is not a member write',
        () async {
          final r = await recoveryCompletedAfter(kRecoveryMinWait);
          segmentInWindow(r.root, 'a:b');
          expect(
            await folderWritesAfterStart(r.store)(
              r.hash,
              'dev',
              r.completeHash,
            ),
            isFalse,
          );
        },
      );

      test('a member write inside the window still contests', () async {
        final r = await recoveryCompletedAfter(kRecoveryMinWait);
        segmentInWindow(r.root, member);
        expect(
          await folderWritesAfterStart(r.store)(r.hash, 'dev', r.completeHash),
          isTrue,
        );
      });

      test(
        'a member feed the store refuses to list keeps the contest open',
        () async {
          final r = await recoveryCompletedAfter(kRecoveryMinWait);
          final outside = Directory('${Directory(r.root).parent.path}/outside')
            ..createSync();
          Directory('${r.root}/feeds').createSync(recursive: true);
          Link('${r.root}/feeds/$member').createSync(outside.path);
          expect(
            await folderWritesAfterStart(r.store)(
              r.hash,
              'dev',
              r.completeHash,
            ),
            isTrue,
          );
        },
      );
    });
  });
}
