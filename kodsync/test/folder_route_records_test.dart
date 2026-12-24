import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_writer.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/members.dart'
    show MemberRecord, kMemberCollection, kRouteCollection;
import 'package:kodsync/src/pool_scope.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter, MemorySecretStore;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';
import 'support/utf8_bytes.dart';

void main() {
  test('a route record a member wrote in a shape this build cannot read is '
      'left out, and the routes it can read stay', () async {
    final archive = MemoryFeedArchive();
    final g = await folderGroup(1, ownerArchive: archive);
    final pool = await storedPoolJson(g.secrets[0]);
    Map<int, Uint8List> held(String field) => {
      for (final e in (pool[field]! as Map<String, Object?>).entries)
        int.parse(e.key): unb64u(e.value! as String),
    };
    final keys = PoolKeys(
      app: folderTestApp,
      poolId: pool['poolId']! as String,
      naming: unb64u(pool['naming']! as String),
      epochs: held('epochs'),
      auths: held('auths'),
    );
    final device = jsonDecode(
      utf8.decode((await g.secrets[0].read('kodsync.notes.device'))!),
    ) as Map<String, Object?>;
    final version = await sealRecordVersion(
      keys: keys,
      collection: kRouteCollection,
      localId: 'from-a-newer-build',
      body: utf8Bytes(jsonEncode({'kind': 'carrier-pigeon'})),
      modifiedMs: 5,
      schema: 0,
      writerDeviceId: g.owner.device.id,
      parents: const [],
      writerHead: ChainHead(0, ChainHead.zeroHash),
      random: Random(3),
    );
    await FeedWriter(
      app: folderTestApp,
      poolId: keys.poolId,
      deviceId: g.owner.device.id,
      archive: scopeToPool(
        FolderMode(store: MemoryFolderStore(), archive: archive),
        keys.poolId,
        replica: true,
      ).archive,
      folder: g.folder,
      signer: SignKey.fromSeed(unb64u(device['signSeed']! as String)),
      random: Random(4),
      marker: PublishMarker(MemorySecretStore(), 'forged'),
    ).append([FeedEntry(FeedKind.record, version.encode())]);

    final before = g.owner.pool!.routes;
    final report = await g.owner.sync(g.ownerAdapter);
    expect(report.refusals, isEmpty);
    expect(g.owner.pool!.routes, before);
  });

  test('a route the device holds with no record in the feeds stays: only its '
      'own delete drops it', () async {
    final g = await folderGroup(1);
    final record = await storedPoolJson(g.secrets[0]);
    // As a 1.1 device held it: listed on the device, never written as a record.
    record['routes'] = [
      ...record['routes']! as List<Object?>,
      const PoolRoute.peers().toJson(),
    ];
    await writeStoredPoolJson(g.secrets[0], record);
    final again = folderDevice(
      'owner',
      1,
      secrets: g.secrets[0],
      folder: g.folder,
    );
    await again.open();
    expect(again.pool!.routes, hasLength(2));
    await again.sync(g.ownerAdapter);
    expect(again.pool!.routes, contains(const PoolRoute.peers()));
  });

  test('a member record from a device that neither is the member nor '
      'admitted it is not read', () async {
    final archive = MemoryFeedArchive();
    final g = await folderGroup(2, ownerArchive: archive);
    // The second member admits a third device, so the owner is neither.
    final member = g.devices[1];
    final late = folderDevice('late', 30, folder: g.folder);
    await late.open();
    final ad = MemoryAdapter();
    final offer = await late.openOffer(adapter: ad);
    final approval = await member.approveOffer(
      await member.readOffer(offer.qrText),
    );
    final digits = await revealOffer(member, approval, late, offer);
    await member.admitDevice(approval);
    await late.acceptWelcome(
      (await late.waitForWelcome(offer))!,
      digits: digits,
      adapter: ad,
    );
    await g.owner.sync(g.ownerAdapter);

    final pool = await storedPoolJson(g.secrets[0]);
    Map<int, Uint8List> held(String field) => {
      for (final e in (pool[field]! as Map<String, Object?>).entries)
        int.parse(e.key): unb64u(e.value! as String),
    };
    final keys = PoolKeys(
      app: folderTestApp,
      poolId: pool['poolId']! as String,
      naming: unb64u(pool['naming']! as String),
      epochs: held('epochs'),
      auths: held('auths'),
    );
    // The forged version follows every version the folder holds, so it is
    // the record's only head.
    final recordId = await keys.recordId(kMemberCollection, late.device.id);
    final parents = <Uint8List>[];
    for (final e in g.folder.files.entries) {
      if (!e.key.endsWith('.seg')) continue;
      for (final entry in Segment.parse(e.value).entries) {
        if (entry.kind != FeedKind.record) continue;
        final version = RecordVersion.parse(entry.bytes);
        if (version.recordId == recordId) parents.add(await version.id());
      }
    }
    final device = jsonDecode(
      utf8.decode((await g.secrets[0].read('kodsync.notes.device'))!),
    ) as Map<String, Object?>;
    final forged = await sealRecordVersion(
      keys: keys,
      collection: kMemberCollection,
      localId: late.device.id,
      body: utf8Bytes(
        jsonEncode(
          const MemberRecord(
            name: 'spoofed',
            platform: 'test',
            client: 'x/1',
            library: '0',
            protocolMin: 1,
            protocolMax: 1,
          ).toJson(),
        ),
      ),
      modifiedMs: 1 << 40,
      schema: 0,
      writerDeviceId: g.owner.device.id,
      parents: parents,
      writerHead: ChainHead(0, ChainHead.zeroHash),
      random: Random(5),
    );
    await FeedWriter(
      app: folderTestApp,
      poolId: keys.poolId,
      deviceId: g.owner.device.id,
      archive: scopeToPool(
        FolderMode(store: MemoryFolderStore(), archive: archive),
        keys.poolId,
        replica: true,
      ).archive,
      folder: g.folder,
      signer: SignKey.fromSeed(unb64u(device['signSeed']! as String)),
      random: Random(6),
      marker: PublishMarker(MemorySecretStore(), 'forged'),
    ).append([FeedEntry(FeedKind.record, forged.encode())]);

    await g.owner.sync(g.ownerAdapter);
    final names = {
      for (final m in (await g.owner.status()).members) m.id: m.name,
    };
    expect(names[late.device.id], isNot('spoofed'));
  });
}
