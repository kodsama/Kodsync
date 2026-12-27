import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/feed.dart' show FeedKind, Segment, parseSeenVector;
import 'package:kodsync/src/folder_pairing.dart' show answerPath, welcomePath;
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

/// A store that takes the writes of wrap files away, as a provider that drops
/// them does, so an owner's rotation never lands.
class _WrapDroppingFolder extends MemoryFolderStore {
  bool dropWraps = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (dropWraps && path.startsWith('wraps/')) {
      throw StateError('the provider dropped the wrap');
    }
    return super.writeOnce(path, bytes);
  }
}

/// A view of [inner] that does not show [hidden], as a route withholding one
/// segment does. Everything else reads through unchanged.
class _WithholdingFolder implements FolderStore {
  _WithholdingFolder(this._inner, [this.hidden]);

  final FolderStore _inner;

  /// The path the route withholds, or null for none.
  String? hidden;

  @override
  Future<List<String>> list(String dir) async => [
    for (final n in await _inner.list(dir))
      if ('$dir/$n' != hidden) n,
  ];

  @override
  Future<Uint8List?> read(String path) async =>
      path == hidden ? null : _inner.read(path);

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) =>
      _inner.writeOnce(path, bytes);

  @override
  Future<void> delete(String path) => _inner.delete(path);

  @override
  Future<int?> modifiedMs(String path) => _inner.modifiedMs(path);
}

/// A feed archive that remembers nothing.
class _ForgetfulArchive implements FeedArchive {
  @override
  Future<int?> highestSeq(String deviceId) async => null;

  @override
  Future<Uint8List?> segment(String deviceId, int seq) async => null;

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) async {}
}

/// The path of the newest segment of [device] that holds a chain entry.
String _newestChainSegment(MemoryFolderStore folder, String device) {
  final seqs =
      folder.files.keys
          .where((p) => p.startsWith('feeds/$device/'))
          .map((p) => int.parse(p.split('/').last.split('.').first))
          .toList()
        ..sort((a, b) => b.compareTo(a));
  for (final seq in seqs) {
    final path = 'feeds/$device/$seq.seg';
    final segment = Segment.parse(folder.files[path]!);
    if (segment.entries.any((e) => e.kind == FeedKind.chain)) return path;
  }
  throw StateError('$device wrote no chain segment');
}

void main() {
  group('a read the device refused to adopt', () {
    test('holds the writes of a device that adopted a removal the route now '
        'withholds', () async {
      final folder = _WrapDroppingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final ownerId = g.owner.device.id;
      folder.dropWraps = true;
      await expectLater(
        g.owner.removeDevice(g.devices[2].device.id),
        throwsStateError,
      );
      // The member reads the removal and holds the kit, so it finishes the due
      // rotation at this sync. Its epoch is the one the removed device may hold.
      await g.devices[1].sync(g.adapters[1]);
      expect((await g.devices[1].status()).rotationDue, isFalse);

      // The route now withholds the owner's newest segment, the one with the
      // removal. This member reads from the route alone.
      final withheld = 'feeds/$ownerId/${highestSeqOf(folder, ownerId)}.seg';
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        openFolder: (_) => FolderMode(
          store: _WithholdingFolder(folder, withheld),
          archive: MemoryFeedArchive(),
        ),
      );
      await member.open();
      final memberId = member.device.id;
      final before = highestSeqOf(folder, memberId);
      final adapter = MemoryAdapter()
        ..put('notes', 'n1', 'written under the held epoch', modifiedMs: 1);

      final report = await member.sync(adapter);

      expect(report.writesHeld, isTrue);
      expect(
        report.refusals.map((r) => r.kind),
        contains(FolderRefusalKind.staleChain),
      );
      expect(highestSeqOf(folder, memberId), before);
      expect((await member.status()).writesHeld, isTrue);
      expect(member.pool, isNotNull);
    });

    test('applies no record of a device the adopted chain removed, from a '
        'read older than that chain', () async {
      final folder = _RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final removedId = g.devices[2].device.id;
      // The removed device writes after the owner's last read of its feed, so
      // the removal's cut does not reach this record. The removal's rotation
      // never lands, so the member keeps the epoch the record is sealed under.
      folder.dropWraps = true;
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () async {
        g.adapters[2].put(
          'notes',
          'n1',
          'written after the owner read it',
          modifiedMs: 1,
        );
        await g.devices[2].sync(g.adapters[2]);
      };
      await expectLater(g.owner.removeDevice(removedId), throwsStateError);
      await g.devices[1].sync(g.adapters[1]);
      expect(g.adapters[1].text('notes', 'n1'), isNull);
      final ownerId = g.owner.device.id;
      // The route shows the folder as it was before the removal: the owner's
      // newest segment, with the removal, is hidden.
      final withheld = 'feeds/$ownerId/${highestSeqOf(folder, ownerId)}.seg';
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        openFolder: (_) => FolderMode(
          store: _WithholdingFolder(folder, withheld),
          archive: MemoryFeedArchive(),
        ),
      );
      await member.open();
      final adapter = MemoryAdapter();

      final report = await member.sync(adapter);

      expect(
        report.refusals.map((r) => r.kind),
        contains(FolderRefusalKind.staleChain),
      );
      expect(adapter.text('notes', 'n1'), isNull);
    });

    test('keeps the pool keys when the read lacks the entry that admitted the '
        'device', () async {
      final folder = MemoryFolderStore();
      final g = await folderGroup(2, folder: folder);
      final ownerId = g.owner.device.id;
      // The owner's newest segment is the one that admitted the member.
      final withheld = 'feeds/$ownerId/${highestSeqOf(folder, ownerId)}.seg';
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        openFolder: (_) => FolderMode(
          store: _WithholdingFolder(folder, withheld),
          archive: MemoryFeedArchive(),
        ),
      );
      await member.open();

      final report = await member.sync(MemoryAdapter());

      expect(member.pool, isNotNull);
      expect(
        report.refusals.map((r) => r.kind),
        contains(FolderRefusalKind.staleChain),
      );
    });
  });

  group('a member admitting on a read it refused', () {
    test('does not welcome a removed device whose removal the route hides', () async {
      final folder = MemoryFolderStore();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final ownerId = g.owner.device.id;
      final removed = g.devices[2];
      await g.owner.removeDevice(removed.device.id);
      // The member adopts the removal, then its route hides the owner's newest
      // segment, the one that holds it.
      await g.devices[1].sync(g.adapters[1]);
      final withheld = 'feeds/$ownerId/${highestSeqOf(folder, ownerId)}.seg';
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        openFolder: (_) => FolderMode(
          store: _WithholdingFolder(folder, withheld),
          archive: MemoryFeedArchive(),
        ),
      );
      await member.open();
      // The removed device forgets the pool and offers again with its keys.
      await removed.forgetPool(adapter: g.adapters[2]);
      final offer = await removed.openOffer(adapter: MemoryAdapter());

      await expectLater(
        member.approveOffer(await member.readOffer(offer.qrText)),
        throwsA(isA<KodsyncException>()),
      );
      expect(
        folder.files.containsKey(answerPath(offer.keys.offerId)),
        isFalse,
        reason: 'no answer is written for the removed device',
      );
    });

    test('does not admit a device on a read that lacks the entry the member '
        'adopted, and seals no welcome', () async {
      final folder = MemoryFolderStore();
      final g = await folderGroup(2, folder: folder);
      final ownerId = g.owner.device.id;
      final route = _WithholdingFolder(folder);
      // The member keeps no record of the segments it verified, so the route
      // alone decides what it reads, as it would after a restart.
      final forgetful = _ForgetfulArchive();
      final member = folderDevice(
        'member1',
        2,
        secrets: g.secrets[1],
        archive: forgetful,
        openFolder: (_) => FolderMode(store: route, archive: forgetful),
      );
      await member.open();

      final joiner = folderDevice('joiner', 9, folder: folder);
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await member.approveOffer(
        await member.readOffer(offer.qrText),
      );
      await revealOffer(member, approval, joiner, offer);
      route.hidden = _newestChainSegment(folder, ownerId);

      await expectLater(
        member.admitDevice(approval),
        throwsA(isA<KodsyncException>()),
      );
      expect(
        folder.files.containsKey(welcomePath(offer.keys.offerId)),
        isFalse,
        reason: 'no welcome is sealed on a read the member refused',
      );
    });
  });

  group('a member whose own entry lost a fork', () {
    test('stores the winner, publishes its head and writes again', () async {
      final folder = _RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final member = g.devices[1];
      // A member's sync after the others' last writes publishes its vector, so
      // the sync in the race changes only the head it publishes.
      await member.sync(g.adapters[1]);
      final before = await storedHeadSeq(g.secrets[1]);
      // The joiner's offer is made before the race, so the member's admission
      // of it is the member's own entry.
      final joiner = folderDevice('joiner', 9, folder: folder);
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await member.approveOffer(
        await member.readOffer(offer.qrText),
      );
      await revealOffer(member, approval, joiner, offer);
      // The owner's removal of the third device is written after the member's
      // admission lands at the same seq, and the member's sync reads that
      // admission before the removal is in the folder: the member stores it.
      var storedAtRace = -1;
      int? seenAtRace;
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () async {
        await member.admitDevice(approval);
        await member.sync(g.adapters[1]);
        storedAtRace = await storedHeadSeq(g.secrets[1]);
        seenAtRace = newestSeenHeadSeq(folder, member.device.id);
      };
      await g.owner.removeDevice(g.devices[2].device.id);
      expect(storedAtRace, before + 1);
      // The sync that stored the admission published its head in that sync.
      expect(seenAtRace, before + 1);

      // The owner's removal wins the seq, so the admission is not in the chain.
      // The member follows the winner and can write.
      final report = await member.sync(g.adapters[1]);
      expect(report.writesHeld, isFalse);
      expect(report.refusals.map((r) => r.kind), [FolderRefusalKind.fork]);
      expect(await storedHeadSeq(g.secrets[1]), before + 2);
      expect(newestSeenHeadSeq(folder, member.device.id), before + 2);
      g.adapters[1].put(
        'notes',
        'after',
        'written after the fork',
        modifiedMs: 5,
      );
      final written = await member.sync(g.adapters[1]);
      expect(written.writesHeld, isFalse);
      await g.owner.sync(g.adapters[0]);
      expect(g.adapters[0].text('notes', 'after'), 'written after the fork');
    });
  });
}

/// A store that runs [beforeWrite] once, before the first write under [prefix],
/// as a provider does when another device writes into the same seq meanwhile.
class _RacingFolder extends _WrapDroppingFolder {
  Future<void> Function()? beforeWrite;
  String prefix = '';

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final hook = beforeWrite;
    if (hook != null && path.startsWith(prefix)) {
      beforeWrite = null;
      await hook();
    }
    return super.writeOnce(path, bytes);
  }
}

/// The seq of the chain head in the newest seen entry of [device]'s feed, or
/// null when the folder holds none.
int? newestSeenHeadSeq(MemoryFolderStore folder, String device) {
  final seqs =
      folder.files.keys
          .where((p) => p.startsWith('feeds/$device/'))
          .map((p) => int.parse(p.split('/').last.split('.').first))
          .toList()
        ..sort((a, b) => b.compareTo(a));
  for (final seq in seqs) {
    final segment = Segment.parse(folder.files['feeds/$device/$seq.seg']!);
    for (final e in segment.entries) {
      if (e.kind == FeedKind.seen) return parseSeenVector(e.bytes).head.seq;
    }
  }
  return null;
}
