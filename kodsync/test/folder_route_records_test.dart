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
import 'package:kodsync/src/members.dart' show kRouteCollection;
import 'package:kodsync/src/pool_scope.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/testing.dart' show MemorySecretStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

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
}
