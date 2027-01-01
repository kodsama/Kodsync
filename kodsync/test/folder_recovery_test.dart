import 'dart:convert';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';

import 'package:kodsync/testing.dart';

// A completed recovery spends the kit, so each test makes its own pool.

const _wait = Duration(hours: 72);

Duration _after(Duration d) => d + const Duration(seconds: 1);

Map<String, Object?> _folderOf(FolderGroup g) => folderDescriptor(g.folder);

/// Once a member has written a segment, the provider clock no longer completes
/// a recovery: only a countersign does (`docs/modes.md`, "Recovery in folder
/// mode"). So the member first sees the open start, and countersigns after the
/// wait on its own clock.
Future<void> _memberCountersigns(
  FolderGroup g,
  TestClock clock, {
  bool sawStart = false,
}) async {
  if (!sawStart) await g.devices[1].sync(g.adapters[1]);
  clock.ms += _after(_wait).inMilliseconds;
  await g.devices[1].sync(g.adapters[1]);
  expect(_attests(g), isNotEmpty);
}

/// The countersign files the folder holds, which earlier tests of the group
/// may have left.
Set<String> _attests(FolderGroup g) =>
    g.folder.files.keys.where((k) => k.contains('.attest.')).toSet();

/// A folder where someone else already wrote every new name under [prefix],
/// with bytes of their own.
class _RefusingFolder extends MemoryFolderStore {
  _RefusingFolder(this.prefix);

  final String prefix;
  bool refuse = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (refuse && path.startsWith(prefix)) {
      await super.writeOnce(path, Uint8List(bytes.length));
      return false;
    }
    return super.writeOnce(path, bytes);
  }
}

/// A folder that refuses new recovery starts once [refuse] is set, as a
/// provider that lets this device read but not write them would.
class _NoStartWrites extends ClockFolderStore {
  _NoStartWrites(super.clock);

  bool refuse = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (refuse && path.endsWith('.start')) {
      throw const KodsyncException('the folder refuses the write');
    }
    return super.writeOnce(path, bytes);
  }
}

/// A secret store whose next write fails, as a locked keychain would.
class _FailOnceSecrets extends MemorySecretStore {
  bool failNext = false;

  @override
  Future<void> write(String key, Uint8List value) async {
    if (failNext) {
      failNext = false;
      throw StateError('the secret store is locked');
    }
    await super.write(key, value);
  }
}

void main() {
  group('recovery in a folder pool', () {
    late TestClock clock;
    late FolderGroup g;

    setUp(() async {
      clock = TestClock();
      g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
    });

    test(
      'a recovery completes once a member countersigns after the wait',
      () async {
        final r = folderDevice('recovering', 9, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await _memberCountersigns(g, clock);

        final adapter = MemoryAdapter();
        await r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: adapter,
          route: PoolRoute.folder(_folderOf(g)),
        );
        expect(r.pool, isNotNull);
        final report = await r.sync(adapter);
        expect(report.unreadable, 0);
      },
    );

    test(
      'a rotation while the kit is spent writes no wrap for the kit',
      () async {
        final r = folderDevice('recovering', 9, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await g.devices[0].vetoRecovery(r.device.id);
        await g.devices[0].removeDevice(g.devices[1].device.id);
        final names = [
          for (final d in await g.folder.list('wraps/2'))
            ...await g.folder.list('wraps/2/$d'),
        ];
        expect(names, isNotEmpty);
        expect(names.where((n) => n.startsWith('recovery')), isEmpty);
      },
    );

    test(
      'a completed recovery spends the words and holds new ones to confirm',
      () async {
        final r = folderDevice('recovering', 9, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await _memberCountersigns(g, clock);
        final adapter = MemoryAdapter();
        await r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: adapter,
          route: PoolRoute.folder(_folderOf(g)),
        );
        final fresh = await r.pendingRecoveryKit();
        expect(fresh, isNotNull);
        expect(fresh!.wordsText, isNot(g.wordsText));
        expect((await r.status()).recoveryKitSpent, isTrue);

        final again = folderDevice('again', 10, clock: clock.call);
        await again.open();
        await expectLater(
          again.recover(
            poolId: g.poolId,
            words: g.wordsText,
            route: PoolRoute.folder(_folderOf(g)),
          ),
          throwsA(isA<KodsyncException>()),
        );

        await r.confirmRecoveryKit();
        expect(await r.pendingRecoveryKit(), isNull);
        expect((await r.status()).recoveryKitSpent, isFalse);
        expect(await r.checkRecoveryWords(fresh.wordsText), isTrue);
        final attempt = await again.recover(
          poolId: g.poolId,
          words: fresh.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        expect(attempt.deviceId, again.device.id);
      },
    );

    test('a store that fails after admission leaves a retry that finishes '
        'the join', () async {
      final secrets = _FailOnceSecrets();
      final deviceFolder = FolderMode(
        store: MemoryFolderStore(),
        archive: MemoryFeedArchive(),
      );
      final r = folderDevice(
        'recovering',
        9,
        clock: clock.call,
        secrets: secrets,
        deviceFolder: deviceFolder,
      );
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);

      // The first secret write of completeRecovery keeps the pool, after the
      // complete is in the folder.
      secrets.failNext = true;
      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsStateError,
      );
      expect(r.pool, isNull);

      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: MemoryAdapter(),
        route: PoolRoute.folder(_folderOf(g)),
      );
      expect(r.pool, isNotNull);
      expect(
        (await r.status()).members.singleWhere((m) => m.isThisDevice).status,
        'active',
      );
      expect((await r.sync(MemoryAdapter())).unreadable, 0);
    });

    test('a recovery does not complete before the minimum wait', () async {
      final r = folderDevice('recovering', 10, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await g.devices[1].sync(g.adapters[1]);
      clock.ms += const Duration(hours: 71).inMilliseconds;

      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(isA<KodsyncException>()),
      );
      expect(r.pool, isNull);

      await _memberCountersigns(g, clock, sawStart: true);
      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: MemoryAdapter(),
        route: PoolRoute.folder(_folderOf(g)),
      );
      expect(r.pool, isNotNull);
    });

    test(
      'a junk countersign file does not block the member countersign',
      () async {
        final r = folderDevice('recovering', 12, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        final startName = g.folder.files.keys.singleWhere(
          (k) => k.startsWith('recover/') && k.endsWith('.start'),
        );
        final key = startName.substring(
          'recover/'.length,
          startName.length - '.start'.length,
        );
        g.folder.files['recover/$key.attest.${g.devices[1].device.id}'] =
            Uint8List.fromList([1, 2, 3]);

        await _memberCountersigns(g, clock);
        final adapter = MemoryAdapter();
        await r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: adapter,
          route: PoolRoute.folder(_folderOf(g)),
        );
        expect(r.pool, isNotNull);
      },
    );

    test('a withheld epoch-1 kit wrap refuses the recovery', () async {
      final r = folderDevice('recovering', 13, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      final withheld = g.folder.files.keys
          .where((k) => k.startsWith('wraps/1/') && k.contains('recovery'))
          .toList();
      expect(withheld, isNotEmpty);
      g.folder.files.removeWhere((k, _) => withheld.contains(k));

      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(r.pool, isNull);
      expect(
        g.folder.files.keys.where((k) => k.endsWith('.complete')),
        isEmpty,
        reason: 'a kit that does not open admits no device',
      );
    });

    test('a veto of a device that has no recovery open is refused', () async {
      await expectLater(
        g.devices[1].vetoRecovery('NOSUCHDEVICE'),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            contains('no recovery of NOSUCHDEVICE is open'),
          ),
        ),
      );
    });

    test('a member veto stops the countersign it names', () async {
      final r = folderDevice('recovering', 11, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await g.devices[1].sync(g.adapters[1]);
      final attests = _attests(g);
      await g.devices[1].vetoRecovery(r.device.id);
      clock.ms += _after(_wait).inMilliseconds;
      await g.devices[1].sync(g.adapters[1]);
      expect(_attests(g), attests);

      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(isA<KodsyncException>()),
      );
      expect(r.pool, isNull);
    });
  });

  group('a member countersign in a folder pool', () {
    test('does not shorten the minimum wait, and completes after it', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      // The member first sees the start now. Before its wait has run on its
      // own clock it has nothing to countersign, so the recovery stays open.
      await g.devices[1].sync(g.adapters[1]);
      clock.ms += const Duration(hours: 71).inMilliseconds;
      await g.devices[1].sync(g.adapters[1]);
      expect(_attests(g), isEmpty);
      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(isA<KodsyncException>()),
      );

      clock.ms += _after(const Duration(hours: 1)).inMilliseconds;
      await g.devices[1].sync(g.adapters[1]);
      expect(_attests(g), isNotEmpty);
      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: MemoryAdapter(),
        route: PoolRoute.folder(_folderOf(g)),
      );
      expect(r.pool, isNotNull);
    });

    test('a start a member first sees after the wait is a coded wait, and '
        'completes once that member countersigns', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      // The folder's clock passes the wait, but the member first sees the start
      // now, so it contests it until its own wait has run.
      clock.ms += _after(_wait).inMilliseconds;
      await g.devices[1].sync(g.adapters[1]);
      expect(_attests(g), isEmpty);
      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(
          isA<KodsyncException>()
              .having((e) => e, 'type', isNot(isA<IntegrityException>()))
              .having((e) => e.code, 'code', 'recovery_waiting'),
        ),
      );

      clock.ms += _after(_wait).inMilliseconds;
      await g.devices[1].sync(g.adapters[1]);
      expect(_attests(g), isNotEmpty);
      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: MemoryAdapter(),
        route: PoolRoute.folder(_folderOf(g)),
      );
      expect(r.pool, isNotNull);
    });

    test('a member writes one countersign however often it syncs', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await g.devices[1].sync(g.adapters[1]);
      clock.ms += _after(_wait).inMilliseconds;
      for (var i = 0; i < 3; i++) {
        await g.devices[1].sync(g.adapters[1]);
      }
      expect(_attests(g), hasLength(1));
    });

    test(
      'a member that saw a start keeps it, and writes back a deleted one',
      () async {
        final clock = TestClock();
        final g = await folderGroup(
          2,
          folder: ClockFolderStore(clock),
          clock: clock.call,
        );
        final r = folderDevice('recovering', 9, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await g.devices[1].sync(g.adapters[1]);
        final start = g.folder.files.keys.singleWhere(
          (k) => k.endsWith('.start'),
        );
        final bytes = g.folder.files.remove(start)!;

        await _memberCountersigns(g, clock, sawStart: true);
        expect(g.folder.files[start], bytes);
      },
    );

    test(
      'a member that cannot write a deleted start back still reads it',
      () async {
        final clock = TestClock();
        final folder = _NoStartWrites(clock);
        final g = await folderGroup(2, folder: folder, clock: clock.call);
        final r = folderDevice('recovering', 9, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await g.devices[1].sync(g.adapters[1]);
        final start = folder.files.keys.singleWhere(
          (k) => k.endsWith('.start'),
        );
        folder.files.remove(start);
        folder.refuse = true;

        await _memberCountersigns(g, clock, sawStart: true);
        expect(folder.files.containsKey(start), isFalse);
      },
    );

    test('a member keeps the first sight of the open start alone', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      const key = 'kodsync.notes.recover-seen';
      await g.secrets[1].write(
        key,
        Uint8List.fromList(utf8.encode(jsonEncode({'old-start': 1}))),
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await g.devices[1].sync(g.adapters[1]);
      final seen =
          jsonDecode(utf8.decode((await g.secrets[1].read(key))!)) as Map;
      expect(seen.keys, isNot(contains('old-start')));
      expect(seen, hasLength(1));
    });
  });

  group('the stored chain after a countersigned recovery', () {
    test('advances to the completion and verifies a later delete', () async {
      final clock = TestClock();
      const minWait = _wait;
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      final startSeq = await storedHeadSeq(g.secrets[1]);

      clock.ms += _after(minWait - _wait).inMilliseconds;
      final adapter = MemoryAdapter();
      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: adapter,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await g.devices[1].sync(g.adapters[1]);
      expect(await storedHeadSeq(g.secrets[1]), greaterThan(startSeq));

      // The recovered device is the owner now, so it deletes the pool.
      await r.deletePool();
      final wipes0 = g.adapters[1].wipes;
      await expectLater(
        g.devices[1].sync(g.adapters[1]),
        throwsA(isA<DeviceRemovedException>()),
      );
      expect(g.devices[1].pool, isNull);
      expect(g.adapters[1].wipes, wipes0);
    });

    test('the recovered device is the owner and may delete the pool', () async {
      final clock = TestClock();
      const minWait = _wait;
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      clock.ms += _after(minWait - _wait).inMilliseconds;
      final adapter = MemoryAdapter();
      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: adapter,
        route: PoolRoute.folder(_folderOf(g)),
      );

      // Any member deletes a folder pool, so the completed device may.
      await r.deletePool();
      expect(r.pool, isNull);
    });

    test('the recovered device wipes on a delete before any sync', () async {
      final clock = TestClock();
      const minWait = _wait;
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      clock.ms += _after(minWait - _wait).inMilliseconds;
      final adapter = MemoryAdapter();
      await r.completeRecovery(
        poolId: g.poolId,
        words: g.wordsText,
        adapter: adapter,
        route: PoolRoute.folder(_folderOf(g)),
      );

      // The recovered device has not synced since it completed. Its stored chain
      // must already hold the completion, or the owner's delete does not extend
      // it. Completing the recovery wiped the adapter once already.
      await r.deletePool();
      expect(r.pool, isNull);
    });
  });

  group('the recovery kit of a folder pool', () {
    test('after a veto any member replaces the kit, and the chain is no longer '
        'spent', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );

      await g.devices[1].vetoRecovery(r.device.id);
      await g.devices[1].sync(g.adapters[1]);
      expect(
        (await storedPoolJson(g.secrets[1]))['chain']! as Map<String, Object?>,
        containsPair('kitSpent', true),
      );

      final fresh = await g.devices[1].newRecoveryKit();
      await g.devices[1].confirmRecoveryKit();
      await g.devices[1].sync(g.adapters[1]);
      await g.owner.sync(g.adapters[0]);
      expect(await g.owner.checkRecoveryWords(fresh.wordsText), isTrue);
      expect(
        (await storedPoolJson(g.secrets[1]))['chain']! as Map<String, Object?>,
        containsPair('kitSpent', false),
      );
    });

    test('a new kit made by any member replaces the old words', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final fresh = await g.devices[1].newRecoveryKit();
      await g.devices[1].confirmRecoveryKit();
      expect(await g.devices[1].checkRecoveryWords(g.wordsText), isFalse);
      expect(await g.devices[1].checkRecoveryWords(fresh.wordsText), isTrue);

      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: fresh.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      await r.completeRecovery(
        poolId: g.poolId,
        words: fresh.wordsText,
        adapter: MemoryAdapter(),
        route: PoolRoute.folder(_folderOf(g)),
      );
      expect(r.pool, isNotNull);
    });
  });

  group('a veto that replaces the kit', () {
    test('stops the recovery and holds new words that a member made', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final r = folderDevice('recovering', 9, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await g.devices[1].sync(g.adapters[1]);
      final fresh = await g.devices[1].vetoRecoveryAndReplaceKit(r.device.id);
      await g.devices[1].confirmRecoveryKit();
      expect(fresh.wordsText, isNot(g.wordsText));
      expect(await g.devices[1].checkRecoveryWords(fresh.wordsText), isTrue);
      expect(await g.devices[1].checkRecoveryWords(g.wordsText), isFalse);
    });
  });

  group('a recovery kit made after a rotation', () {
    test('is refused when a wrap for its recipient already exists', () async {
      final store = _RefusingFolder('wraps/2/');
      final g = await folderGroup(3, folder: store);
      await g.owner.removeDevice(g.devices[2].device.id);
      await g.owner.newRecoveryKit();
      store.refuse = true;
      await expectLater(
        g.owner.confirmRecoveryKit(),
        throwsA(isA<KodsyncException>()),
      );
    });
  });

  group('a route that withholds the first wraps of a kit', () {
    test('refuses the recovery with a code the app can retry, after a rotation '
        'has moved the pool past epoch 1', () async {
      final clock = TestClock();
      final g = await folderGroup(
        3,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      await g.owner.removeDevice(g.devices[2].device.id);
      final r = folderDevice('recovering', 14, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: g.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      final withheld = g.folder.files.keys
          .where((k) => k.startsWith('wraps/1/') && k.contains('recovery'))
          .toList();
      expect(withheld, isNotEmpty);
      expect(
        g.folder.files.keys.where((k) => k.startsWith('wraps/2/')),
        isNotEmpty,
        reason: 'the later epochs must still be there to skip to',
      );
      g.folder.files.removeWhere((k, _) => withheld.contains(k));

      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: g.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.code,
            'code',
            'recovery_wraps_incomplete',
          ),
        ),
      );
      expect(r.pool, isNull);
    });
  });

  group('a kit made by a device that joined after a rotation', () {
    /// Admits [joiner] through the owner, as a folder group does for its own
    /// devices.
    Future<void> admit(
      FolderGroup g,
      Kodsync joiner,
      MemoryAdapter adapter,
    ) async {
      await joiner.open();
      final offer = await joiner.openOffer(adapter: adapter);
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      final (incoming, _) = await admitOffer(g.owner, approval, joiner, offer);
      await joiner.acceptWelcome(
        incoming!,
        digits: incoming.digits,
        adapter: adapter,
      );
    }

    test('recovers every record its maker can read, across the rotations that '
        'follow the kit', () async {
      final clock = TestClock();
      final store = ClockFolderStore(clock);
      final g = await folderGroup(3, folder: store, clock: clock.call);
      await g.owner.removeDevice(g.devices[1].device.id);
      // Epoch 1 is dropped once every remaining member has read the rotation.
      await g.devices[2].sync(g.adapters[2]);
      await g.owner.sync(MemoryAdapter());

      final lateSecrets = MemorySecretStore();
      final late = folderDevice(
        'late',
        20,
        secrets: lateSecrets,
        folder: store,
        clock: clock.call,
      );
      final lateAdapter = MemoryAdapter();
      await admit(g, late, lateAdapter);
      await late.sync(lateAdapter);
      // The joiner holds only the epochs from its join on, so the kit it makes
      // cannot start at epoch 1.
      expect(await heldEpochs(lateSecrets, folderTestApp), {2});

      final kit = await late.newRecoveryKit();
      await late.confirmRecoveryKit();
      lateAdapter.put('notes', 'before', 'sealed at epoch 2', modifiedMs: 1);
      await late.sync(lateAdapter);

      // A later rotation is made by the device that holds the new kit.
      await late.removeDevice(g.devices[2].device.id);
      await late.sync(lateAdapter);
      lateAdapter.put('notes', 'after', 'sealed at epoch 3', modifiedMs: 2);
      await late.sync(lateAdapter);

      // Only the kit and the folder remain.
      final r = folderDevice('recovering', 21, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: kit.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      clock.ms += _after(_wait).inMilliseconds;
      final adapter = MemoryAdapter();
      await r.completeRecovery(
        poolId: g.poolId,
        words: kit.wordsText,
        adapter: adapter,
        route: PoolRoute.folder(_folderOf(g)),
      );
      final report = await r.sync(adapter);
      expect(report.unreadable, 0);
      expect(adapter.text('notes', 'before'), 'sealed at epoch 2');
      expect(adapter.text('notes', 'after'), 'sealed at epoch 3');
    });
  });

  group('the floor file of a recovery kit', () {
    test('a withheld epoch-1 wrap of a kit made later is refused with the '
        'retryable code', () async {
      final clock = TestClock();
      final g = await folderGroup(
        2,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      final kit = await g.owner.newRecoveryKit();
      await g.owner.confirmRecoveryKit();
      final withheld = g.folder.files.keys
          .where((k) => k.startsWith('wraps/1/') && k.contains('recovery-'))
          .toList();
      expect(withheld, isNotEmpty);
      g.folder.files.removeWhere((k, _) => withheld.contains(k));

      final r = folderDevice('recovering', 22, clock: clock.call);
      await r.open();
      await r.recover(
        poolId: g.poolId,
        words: kit.wordsText,
        route: PoolRoute.folder(_folderOf(g)),
      );
      await _memberCountersigns(g, clock);
      await expectLater(
        r.completeRecovery(
          poolId: g.poolId,
          words: kit.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        ),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.code,
            'code',
            'recovery_wraps_incomplete',
          ),
        ),
      );
      expect(r.pool, isNull);
    });

    test(
      'a kit without a floor file recovers as it did before floor files',
      () async {
        final clock = TestClock();
        final g = await folderGroup(
          2,
          folder: ClockFolderStore(clock),
          clock: clock.call,
        );
        final kit = await g.owner.newRecoveryKit();
        await g.owner.confirmRecoveryKit();
        g.folder.files.removeWhere((k, _) => k.endsWith('.floor'));

        final r = folderDevice('recovering', 23, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: kit.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await _memberCountersigns(g, clock);
        await r.completeRecovery(
          poolId: g.poolId,
          words: kit.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        );
        expect(r.pool, isNotNull);
      },
    );

    test(
      'a junk floor file that a route plants does not change the kit',
      () async {
        final clock = TestClock();
        final g = await folderGroup(
          2,
          folder: ClockFolderStore(clock),
          clock: clock.call,
        );
        final kit = await g.owner.newRecoveryKit();
        await g.owner.confirmRecoveryKit();
        final path = g.folder.files.keys.singleWhere(
          (k) => k.endsWith('.floor'),
        );
        g.folder.files[path] = Uint8List.fromList([1, 2, 3]);

        final r = folderDevice('recovering', 24, clock: clock.call);
        await r.open();
        await r.recover(
          poolId: g.poolId,
          words: kit.wordsText,
          route: PoolRoute.folder(_folderOf(g)),
        );
        await _memberCountersigns(g, clock);
        await r.completeRecovery(
          poolId: g.poolId,
          words: kit.wordsText,
          adapter: MemoryAdapter(),
          route: PoolRoute.folder(_folderOf(g)),
        );
        expect(r.pool, isNotNull);
      },
    );
  });

  group('a removal by a device that holds a replaced kit', () {
    test('removes the device and leaves the rotation to the holder of the '
        'chain\'s kit', () async {
      final clock = TestClock();
      final g = await folderGroup(
        3,
        folder: ClockFolderStore(clock),
        clock: clock.call,
      );
      await g.devices[1].newRecoveryKit();
      await g.devices[1].confirmRecoveryKit();

      // The owner has not synced since the replacement, so it still holds
      // the creation kit.
      await g.owner.removeDevice(g.devices[2].device.id);

      expect((await g.owner.status()).rotationDue, isTrue);
      await g.devices[1].sync(g.adapters[1]);
      expect((await g.devices[1].status()).rotationDue, isFalse);
      expect((await g.devices[1].status()).currentEpoch, 2);
    });
  });
}
