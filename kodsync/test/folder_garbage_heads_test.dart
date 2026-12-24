import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/config.dart' show kProtocolMin;
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/envelope.dart' show kHeaderBytes;
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_writer.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/models.dart' show FolderMode;
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/pool_scope.dart';
import 'package:kodsync/testing.dart' show MemorySecretStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

/// Random bytes under a valid version and [epoch]: a head that fails to open,
/// as a member writes it to garble a record.
Uint8List _garbage(int epoch, Random random) {
  final bytes = Uint8List.fromList(
    List.generate(kHeaderBytes + 64, (_) => random.nextInt(256)),
  );
  bytes[0] = kProtocolMin;
  ByteData.sublistView(bytes).setUint32(2, epoch);
  return bytes;
}

/// Appends [entry] to the owner's feed, as the owner's own device would.
Future<void> _writeAsOwner(
  FolderGroup g,
  MemoryFeedArchive archive,
  FeedEntry entry,
  int seed,
) async {
  final pool = await storedPoolJson(g.secrets[0]);
  final poolId = pool['poolId']! as String;
  final device = jsonDecode(
    utf8.decode((await g.secrets[0].read('kodsync.notes.device'))!),
  ) as Map<String, Object?>;
  await FeedWriter(
    app: folderTestApp,
    poolId: poolId,
    deviceId: g.owner.device.id,
    archive: scopeToPool(
      FolderMode(store: MemoryFolderStore(), archive: archive),
      poolId,
      replica: true,
    ).archive,
    folder: g.folder,
    signer: SignKey.fromSeed(unb64u(device['signSeed']! as String)),
    random: Random(seed),
    marker: PublishMarker(MemorySecretStore(), 'garbage'),
  ).append([entry]);
}

/// The owner's keys as the stored pool holds them.
Future<PoolKeys> _ownerKeys(FolderGroup g) async {
  final pool = await storedPoolJson(g.secrets[0]);
  Map<int, Uint8List> held(String field) => {
    for (final e in (pool[field]! as Map<String, Object?>).entries)
      int.parse(e.key): unb64u(e.value! as String),
  };
  return PoolKeys(
    app: folderTestApp,
    poolId: pool['poolId']! as String,
    naming: unb64u(pool['naming']! as String),
    epochs: held('epochs'),
    auths: held('auths'),
  );
}

Future<FeedEntry> _garbageRecord(
  PoolKeys keys,
  String localId,
  int epoch,
  int seed,
) async {
  final recordId = await keys.recordId('notes', localId);
  return FeedEntry(
    FeedKind.record,
    RecordVersion(
      recordId: recordId,
      parents: const [],
      envelope: _garbage(epoch, Random(seed)),
    ).encode(),
  );
}

void main() {
  test('a garbage head under the current epoch does not hold a local edit to '
      'the record', () async {
    final archive = MemoryFeedArchive();
    final g = await folderGroup(1, ownerArchive: archive);
    g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
    await g.owner.sync(g.ownerAdapter);

    final keys = await _ownerKeys(g);
    await _writeAsOwner(
      g,
      archive,
      await _garbageRecord(keys, 'n1', keys.currentEpoch, 7),
      8,
    );

    g.ownerAdapter.put('notes', 'n1', 'v2', modifiedMs: 2);
    final report = await g.owner.sync(g.ownerAdapter);
    expect(report.unreadable, 1);
    expect(report.pushed, 1);
    expect(await g.ownerAdapter.pendingChanges(limit: 10), isEmpty);
  });

  test(
    'a record whose only head is garbage does not hold a local edit',
    () async {
      final archive = MemoryFeedArchive();
      final g = await folderGroup(1, ownerArchive: archive);
      final keys = await _ownerKeys(g);
      await _writeAsOwner(
        g,
        archive,
        await _garbageRecord(keys, 'n2', keys.currentEpoch, 9),
        10,
      );

      g.ownerAdapter.put('notes', 'n2', 'fresh', modifiedMs: 1);
      final report = await g.owner.sync(g.ownerAdapter);
      expect(report.pushed, 1);
      expect(await g.ownerAdapter.pendingChanges(limit: 10), isEmpty);
    },
  );

  test('a garbage head under an epoch the chain has not reached does not hold '
      'the record', () async {
    final archive = MemoryFeedArchive();
    final g = await folderGroup(1, ownerArchive: archive);
    g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
    await g.owner.sync(g.ownerAdapter);

    // No member holds a key for the next epoch, so nothing sealed under it
    // can ever open: waiting for it would freeze the record for good.
    final keys = await _ownerKeys(g);
    await _writeAsOwner(
      g,
      archive,
      await _garbageRecord(keys, 'n1', keys.currentEpoch + 1, 11),
      12,
    );

    g.ownerAdapter.put('notes', 'n1', 'v2', modifiedMs: 2);
    final report = await g.owner.sync(g.ownerAdapter);
    expect(report.unreadable, 1);
    expect(report.pushed, 1);
    expect(await g.ownerAdapter.pendingChanges(limit: 10), isEmpty);
  });

  test('a head sealed under an epoch the chain reached but this device lacks '
      'holds a local edit to the record', () async {
    final archive = MemoryFeedArchive();
    final g = await folderGroup(2, ownerArchive: archive);
    g.adapters[1].put('notes', 'n1', 'from the member', modifiedMs: 1);
    await g.syncAll();
    // The removal rotates the pool to epoch 2; the member's head stays under
    // epoch 1, which the owner then loses before it can seal it again.
    await g.owner.removeDevice(g.devices[1].device.id);
    final pool = await storedPoolJson(g.secrets[0]);
    (pool['epochs']! as Map<String, Object?>).remove('1');
    (pool['auths']! as Map<String, Object?>).remove('1');
    await writeStoredPoolJson(g.secrets[0], pool);
    final owner = folderDevice(
      'owner',
      1,
      secrets: g.secrets[0],
      folder: g.folder,
      archive: archive,
    );
    await owner.open();

    g.ownerAdapter.put('notes', 'n1', 'edited blind', modifiedMs: 5);
    final report = await owner.sync(g.ownerAdapter);
    expect(report.pushed, 0);
    expect(await g.ownerAdapter.pendingChanges(limit: 10), hasLength(1));
  });
}
