import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/feed.dart' show FeedKind, Segment;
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
}
