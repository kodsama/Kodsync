import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart' show ChainEntry, ChainKind;
import 'package:kodsync/src/feed.dart' show FeedKind, Segment;
import 'package:kodsync/src/feed_state.dart' show ChainView, evaluateChain;
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';

/// The chain the folder's segments make, read on their own.
Future<ChainView> _folderChain(MemoryFolderStore folder, String poolId) async {
  final raw = <Uint8List>[];
  for (final path in folder.files.keys) {
    if (!path.startsWith('feeds/')) continue;
    for (final e in Segment.parse(folder.files[path]!).entries) {
      if (e.kind == FeedKind.chain) raw.add(e.bytes);
    }
  }
  return evaluateChain(app: folderTestApp, poolId: poolId, raw: raw);
}

String _statusOf(PoolStatus status, String id) =>
    status.members.singleWhere((m) => m.id == id).status;

/// Records whether the folder's chain said deleted when the first file of the
/// folder went, so a test can tell a delete that landed from one that did not.
class _DeleteWatch extends RacingFolder {
  /// Set once the pool exists, before any delete can run.
  late String poolId;
  bool? deletedAtFirstRemoval;

  @override
  Future<void> delete(String path) async {
    deletedAtFirstRemoval ??= (await _folderChain(this, poolId)).deleted;
    await super.delete(path);
  }
}

/// A route that refuses every call once a write under [downAfter] has landed.
class _FallingRoute extends MemoryFolderStore {
  bool down = false;
  String? downAfter;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (down) throw http.ClientException('the route is down');
    final wrote = await super.writeOnce(path, bytes);
    if (downAfter != null && path.startsWith(downAfter!)) down = true;
    return wrote;
  }

  @override
  Future<List<String>> list(String dir) async {
    if (down) throw http.ClientException('the route is down');
    return super.list(dir);
  }
}

void main() {
  group('a chain entry that loses its seq', () {
    test('a removal that loses its seq to a concurrent entry is written again '
        'and lands', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final remover = g.devices[1];
      final target = g.devices[2].device.id;
      // The owner's rotate takes the seq the removal names. The owner is the
      // more senior member, so its entry wins the fork.
      folder.prefix = 'feeds/${remover.device.id}/';
      folder.beforeWrite = () => g.owner.rotateDeviceKeys();

      await remover.removeDevice(target);

      await g.owner.sync(g.ownerAdapter);
      expect(_statusOf(await g.owner.status(), target), 'removed');
    });

    test(
      'a kit replacement that loses its seq is written again and lands',
      () async {
        final folder = RacingFolder();
        final g = await folderGroup(3, folder: folder);
        await g.syncAll();
        final member = g.devices[1];
        final kit = await member.newRecoveryKit();
        folder.prefix = 'feeds/${member.device.id}/';
        folder.beforeWrite = () => g.owner.rotateDeviceKeys();

        await member.confirmRecoveryKit();

        await g.owner.sync(g.ownerAdapter);
        expect(await g.owner.checkRecoveryWords(kit.words.join(' ')), isTrue);
      },
    );

    test('a leave that loses its seq is written again until the leaving device '
        'is out of the chain', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final leaver = g.devices[2];
      folder.prefix = 'feeds/${leaver.device.id}/';
      folder.beforeWrite = () => g.owner.rotateDeviceKeys();

      await leaver.leavePool(adapter: g.adapters[2]);

      await g.owner.sync(g.ownerAdapter);
      expect(_statusOf(await g.owner.status(), leaver.device.id), 'removed');
    });

    test('a leave that loses every write it makes throws, and the device keeps '
        'the pool', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final leaver = g.devices[2];
      folder.prefix = 'feeds/${leaver.device.id}/';
      folder.repeat = true;
      // Each attempt loses its seq to a rotate of the owner's, which the owner
      // makes at the same head.
      folder.beforeWrite = () => g.owner.rotateDeviceKeys();

      await expectLater(
        leaver.leavePool(adapter: g.adapters[2]),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            'the chain entry did not land',
          ),
        ),
      );
      expect(leaver.pool, isNotNull);
    });

    test('a delete that loses its seq is written again before any file is '
        'removed', () async {
      final folder = _DeleteWatch();
      final g = await folderGroup(3, folder: folder);
      folder.poolId = normalizePoolId(g.poolId)!;
      await g.syncAll();
      final deleter = g.devices[1];
      folder.prefix = 'feeds/${deleter.device.id}/';
      folder.beforeWrite = () => g.owner.rotateDeviceKeys();

      await deleter.deletePool();

      expect(deleter.pool, isNull);
      expect(folder.deletedAtFirstRemoval, isTrue);
    });
  });

  group('a leave or delete that lost its fork', () {
    test('the senior applies a leave that lost its fork while the leaving device '
        'forgot the pool', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final leaver = g.devices[2];
      // The leave lands first and the device forgets the pool. The owner's rotate
      // then takes the same seq and wins, so the leave is no longer in the chain.
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () => leaver.leavePool(adapter: g.adapters[2]);
      await g.owner.rotateDeviceKeys();
      expect(leaver.pool, isNull);

      // Another member reads the lost leave first and leaves it to the senior.
      await g.devices[1].sync(g.adapters[1]);
      expect(
        _statusOf(await g.devices[1].status(), leaver.device.id),
        'active',
      );

      await g.owner.sync(g.ownerAdapter);

      expect(_statusOf(await g.owner.status(), leaver.device.id), 'removed');
    });

    test('the senior applies a delete that lost its fork while the deleting '
        'device forgot the pool', () async {
      final folder = RacingFolder();
      final g = await folderGroup(3, folder: folder);
      await g.syncAll();
      final deleter = g.devices[2];
      // The delete removes the files of the owner's feed, so the owner's rotate
      // reads back a rollback of its own feed. The next sync repairs that feed.
      folder.prefix = 'feeds/${g.owner.device.id}/';
      folder.beforeWrite = () => deleter.deletePool();
      try {
        await g.owner.rotateDeviceKeys();
      } on KodsyncException {
        // The owner's read after its rotate may refuse its own feed, which the
        // delete removed. The rotate is in the folder either way.
      }
      expect(deleter.pool, isNull);

      // Another member reads the lost delete first and leaves it to the senior.
      await g.devices[1].sync(g.adapters[1]);
      expect(g.devices[1].pool, isNotNull);

      await expectLater(
        g.owner.sync(g.ownerAdapter),
        throwsA(isA<DeviceRemovedException>()),
      );
      expect(g.owner.pool, isNull);
    });
  });

  group('the creator leaves through a route that fails', () {
    test('a retried leave of the former creator only pushes its removal on', () async {
      final route = _FallingRoute();
      final g = await folderGroup(3, folder: route);
      await g.syncAll();
      final creator = g.owner.device.id;
      final poolId = normalizePoolId(g.poolId)!;
      route.downAfter = 'feeds/$creator/';

      // The route refuses the copy that follows the removal, so the leave fails
      // with the pool still held.
      await expectLater(
        g.owner.leavePool(adapter: g.ownerAdapter),
        throwsA(isA<http.ClientException>()),
      );
      expect(g.owner.pool, isNotNull);
      route.down = false;

      await g.owner.leavePool(adapter: g.ownerAdapter);
      expect(g.owner.pool, isNull);

      var removals = 0;
      for (final path in route.files.keys) {
        if (!path.startsWith('feeds/$creator/')) continue;
        for (final e in Segment.parse(route.files[path]!).entries) {
          if (e.kind != FeedKind.chain) continue;
          final entry = ChainEntry.parse(e.bytes);
          if (entry.kind == ChainKind.remove && entry.actor == creator) {
            removals++;
          }
        }
      }
      expect(removals, 1);

      await g.devices[1].sync(g.adapters[1]);
      final chain = await _folderChain(route, poolId);
      expect(chain.senior, g.devices[1].device.id);
      expect(chain.isActive(creator), isFalse);
    });
  });
}
