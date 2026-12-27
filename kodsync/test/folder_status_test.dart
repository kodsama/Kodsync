import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemorySecretStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';

// Every device here points at an unresolvable server. A folder pool that
// reached for it would fail, so each assertion below also proves that no call
// on a folder pool went to the server.
Kodsync _liveDevice(String name, int seed, MemoryFolderStore folder) => Kodsync(
  deviceFolder: replicaOf(),
  openFolder: openTestFolder(MemoryFeedArchive()),
  joinFolders: [folderDescriptor(folder)],
  config: SyncConfig(
    appId: folderTestApp,
    server: Uri.parse('https://sync.invalid'),
    client: 'notes/1',
    platform: 'test',
    deviceName: name,
  ),
  secrets: MemorySecretStore(),
  random: Random(seed),
  sleep: (d) => Future<void>.delayed(d),
);

/// A folder whose wrap writes fail while [failWraps] is set, as a provider
/// that drops the owner's rotation would. The removal entry lands before the
/// rotation, so the chain is left with a rotation due.
class _WrapFailingStore extends MemoryFolderStore {
  bool failWraps = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (failWraps && path.startsWith('wraps/')) {
      throw StateError('the provider dropped the wrap');
    }
    return super.writeOnce(path, bytes);
  }
}

void main() {
  test('a member is last seen when its newest segment first reached this '
      'device, and that survives a restart', () async {
    final clock = TestClock();
    final g = await folderGroup(2, clock: clock.call);
    await g.syncAll();
    final member = g.devices[1].device.id;
    clock.ms += 60000;
    g.adapters[1].put('notes', 'n1', 'new', modifiedMs: 1);
    await g.devices[1].sync(g.adapters[1]);
    final reached = clock.ms += 60000;
    await g.owner.sync(g.ownerAdapter);
    MemberView seen(PoolStatus s) =>
        s.members.singleWhere((m) => m.id == member);
    expect(
      seen(await g.owner.status()).lastSeen,
      DateTime.fromMillisecondsSinceEpoch(reached),
    );
    // A later sync that brings nothing new from the member keeps the time.
    clock.ms += 60000;
    await g.owner.sync(g.ownerAdapter);
    expect(
      seen(await g.owner.status()).lastSeen,
      DateTime.fromMillisecondsSinceEpoch(reached),
    );
    final stored =
        (await storedPoolJson(g.secrets[0]))['memberSeen']!
            as Map<String, Object?>;
    expect((stored[member]! as List<Object?>)[1], reached);
  });

  test('a replacement kit is pending until it is confirmed', () async {
    final g = await folderGroup(2);
    await g.syncAll();
    expect((await g.owner.status()).recoveryKitPending, isFalse);
    await g.owner.newRecoveryKit();
    expect((await g.owner.status()).recoveryKitPending, isTrue);
    await g.owner.confirmRecoveryKit();
    expect((await g.owner.status()).recoveryKitPending, isFalse);
  });

  group('status on a folder pool', () {
    test('lists the chain members with the owner verified', () async {
      final g = await folderGroup(3);
      final s = await g.owner.status();
      final ids = {for (final m in s.members) m.id};
      expect(ids, {for (final d in g.devices) d.device.id});
      final self = s.members.singleWhere((m) => m.isThisDevice);
      expect(self.id, g.owner.device.id);
      expect(s.members.every((m) => m.verified), isTrue);
      expect(s.members.every((m) => m.status == 'active'), isTrue);
      expect(s.singleActiveDevice, isFalse);
      expect(s.currentEpoch, 1);
      expect(s.protocol, isNonNegative);
    });

    test('reports no server fields and the folder read caps', () async {
      final g = await folderGroup(2);
      final s = await g.owner.status();
      expect(s.serverWarnings, isEmpty);
      expect(s.bytes, greaterThan(0));
      expect(s.recordCount, greaterThanOrEqualTo(0));
      expect(s.refusals, isEmpty);
      expect(s.silentMembers, isEmpty);
    });

    test(
      'lastFullSync is null until a sync reads the folder to its end',
      () async {
        final g = await folderGroup(2);
        final owner = g.owner;
        expect((await owner.status()).lastFullSync, isNull);
        await owner.sync(g.ownerAdapter);
        final synced = (await owner.status()).lastFullSync;
        expect(synced, isNotNull);
        expect(DateTime.now().difference(synced!).inMinutes.abs(), lessThan(5));
      },
    );

    test('reports a refused feed entry from the folder read', () async {
      final g = await folderGroup(2);
      final member = g.devices[1].device.id;
      g.folder.files['feeds/$member/bad\u0001.seg'] = Uint8List(4);
      final s = await g.owner.status();
      expect(
        s.refusals.where(
          (r) => r.kind == FolderRefusalKind.malformed && r.deviceId == member,
        ),
        isNotEmpty,
      );
    });

    test('a sync refuses a feed directory with an unsafe name and still '
        'applies the rest', () async {
      final g = await folderGroup(2);
      g.folder.files['feeds/evil\u0001dir/0.seg'] = Uint8List(4);
      g.adapters[1].put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.devices[1].sync(g.adapters[1]);

      final report = await g.owner.sync(g.ownerAdapter);

      expect(
        report.refusals.where(
          (r) => r.kind == FolderRefusalKind.malformed && r.deviceId == null,
        ),
        hasLength(1),
      );
      expect(report.pulled, 1);
    });

    test(
      'a sync skips an unparseable segment when it checks for a delete',
      () async {
        final g = await folderGroup(2);
        final member = g.devices[1].device.id;
        g.folder.files['feeds/$member/77.seg'] = Uint8List.fromList([1, 2, 3]);

        final report = await g.owner.sync(g.ownerAdapter);

        expect(g.owner.pool, isNotNull);
        expect(
          report.refusals.map((r) => r.kind),
          isNot(contains(FolderRefusalKind.emptied)),
        );
      },
    );

    test(
      'reports an active member with no accepted segment as silent',
      () async {
        final g = await folderGroup(2);
        final member = g.devices[1].device.id;
        g.folder.files.removeWhere((k, _) => k.startsWith('feeds/$member/'));
        final s = await g.owner.status();
        expect(s.silentMembers, contains(member));
      },
    );

    test('reports writes held while a removal rotation is due', () async {
      final store = _WrapFailingStore();
      final g = await folderGroup(3, folder: store);
      final removed = g.devices[2].device.id;
      store.failWraps = true;
      await expectLater(g.owner.removeDevice(removed), throwsStateError);
      final held = await g.devices[1].status();
      expect(held.rotationDue, isTrue);
      expect(held.writesHeld, isTrue);
      expect(
        held.members.singleWhere((m) => m.id == removed).status,
        'removed',
      );

      store.failWraps = false;
      await g.owner.sync(g.ownerAdapter);
      // The rotation landed, but this member's keys still sit at the old epoch
      // until it reads the new wrap, so its writes stay held.
      final lagging = await g.devices[1].status();
      expect(lagging.rotationDue, isFalse);
      expect(lagging.writesHeld, isTrue);

      await g.devices[1].sync(g.adapters[1]);
      final landed = await g.devices[1].status();
      expect(landed.writesHeld, isFalse);
    });

    test(
      'reports a recovery the folder holds, and none once there is none',
      () async {
        final g = await folderGroup(2);
        expect((await g.owner.status()).recoveryAttempt, isNull);
        await g.syncAll();
        expect(
          (await g.owner.status()).members.map((m) => m.platform).toSet(),
          {'test'},
          reason: 'every member record names its platform',
        );
        final recoverer = _liveDevice('recoverer', 77, g.folder);
        await recoverer.open();
        await recoverer.recover(
          poolId: g.poolId,
          words: g.wordsText,
          route: PoolRoute.folder(folderDescriptor(g.folder)),
        );
        final attempt = (await g.owner.status()).recoveryAttempt;
        expect(attempt, isNotNull);
        expect(attempt!.deviceId, recoverer.device.id);
        expect(attempt.platform, isNull, reason: 'a member cannot know it');
        expect(attempt.client, isNull);
        expect(attempt.completesAt.isAfter(attempt.startedAt), isTrue);
      },
    );
  });

  group('other public calls on a folder pool', () {
    test('checkRecoveryWords accepts the pool kit and refuses another', () async {
      final g = await folderGroup(2);
      // Another seed: the same seed would make the same kit and the same words.
      final other = await folderGroup(1, seed: 9);
      expect(await g.owner.checkRecoveryWords(g.wordsText), isTrue);
      expect(await g.owner.checkRecoveryWords(other.wordsText), isFalse);
    });

    test(
      'checkRecoveryWords refuses text that is not a recovery phrase',
      () async {
        final g = await folderGroup(2);
        expect(
          await g.owner.checkRecoveryWords('not a recovery phrase'),
          isFalse,
        );
      },
    );

    test(
      'leavePool forgets the pool and the owner lists the device as removed',
      () async {
        final g = await folderGroup(3);
        final leaver = g.devices[1];
        await leaver.leavePool(adapter: g.adapters[1]);
        await expectLater(leaver.status(), throwsA(isA<NotInPoolException>()));
        final s = await g.owner.status();
        expect(
          s.members.singleWhere((m) => m.id == leaver.device.id).status,
          'removed',
        );
      },
    );

    test('changes reports a resync, then the record a member writes', () async {
      // The owner polls on real timers: the group's devices sleep without
      // waiting, and a poll loop that never yields to timers would starve.
      final g = await folderGroup(
        2,
        ownerSleep: (d) => Future<void>.delayed(d),
      );
      final seen = <PoolChange>[];
      final listened = g.owner
          .changes(pollEvery: const Duration(milliseconds: 100))
          .listen(seen.add);
      addTearDown(listened.cancel);
      await _settle(() => seen.isNotEmpty, 'the first resync');
      g.adapters[1].put('notes', 'n-poll', 'v-poll', modifiedMs: 3);
      await g.devices[1].sync(g.adapters[1]);
      await _settle(
        () => seen.any((c) => c.kind == PoolChangeKind.records),
        'a records change',
      );
      expect(seen.first.kind, PoolChangeKind.resync);
    });

    test('changes reports a membership change, then keeps polling past an '
        'unreadable folder', () async {
      final store = _CountingFolder();
      final g = await folderGroup(
        2,
        folder: store,
        ownerSleep: (d) => Future<void>.delayed(d),
      );
      final seen = <PoolChange>[];
      final errors = <Object>[];
      final first = store.feedListings;
      final listened = g.owner
          .changes(pollEvery: const Duration(milliseconds: 100))
          .listen(seen.add, onError: errors.add);
      addTearDown(listened.cancel);
      // Two listings mean the baseline read is done.
      await _settle(() => store.feedListings >= first + 2, 'the baseline');
      await g.owner.removeDevice(g.devices[1].device.id);
      await _settle(
        () => seen.any((c) => c.kind == PoolChangeKind.membership),
        'a membership change',
      );

      store.unreadable = true;
      await _settle(
        () => errors.isNotEmpty,
        'an error for the unreadable folder',
      );
      expect(errors.first, isA<KodsyncException>());
      store.unreadable = false;
      final seenBefore = seen.length;
      g.ownerAdapter.put('notes', 'n-after', 'v', modifiedMs: 9);
      await g.owner.sync(g.ownerAdapter);
      await _settle(() => seen.length > seenBefore, 'polling to go on');
    });

    test('changes reports a deleted pool and ends', () async {
      final g = await folderGroup(
        1,
        ownerSleep: (d) => Future<void>.delayed(d),
      );
      final errors = <Object>[];
      final done = Completer<void>();
      final listened = g.owner
          .changes(pollEvery: const Duration(milliseconds: 100))
          .listen((_) {}, onError: errors.add, onDone: done.complete);
      addTearDown(listened.cancel);
      await g.owner.deletePool();
      await done.future.timeout(const Duration(seconds: 20));
      expect(errors.last, isA<NotInPoolException>());
    });
  });
}

Future<void> _settle(bool Function() done, String what) async {
  final deadline = DateTime.now().add(const Duration(seconds: 20));
  while (!done()) {
    if (DateTime.now().isAfter(deadline)) fail('timed out waiting for $what');
    await Future<void>.delayed(const Duration(milliseconds: 2));
  }
}

class _CountingFolder extends MemoryFolderStore {
  int feedListings = 0;

  /// Refuses the feed listing, as a folder whose listing cannot be read.
  bool unreadable = false;

  @override
  Future<List<String>> list(String dir) {
    if (dir == 'feeds') {
      feedListings++;
      if (unreadable) throw const KodsyncException('the listing is unreadable');
    }
    return super.list(dir);
  }
}
