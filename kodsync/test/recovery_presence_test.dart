import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerTesting;

void main() {
  test('a member that holds no kit in memory serves the chain package in its '
      'presence', () async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final dir = Directory.systemTemp.createTempSync('kodsync-presence-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final store = DirectoryStore(dir.path);
    final a = await TestDevice.create(
      env,
      'A',
      deviceFolder: FolderMode(store: store, archive: MemoryFeedArchive()),
    );
    final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final serve = await a.sync.servePeers(
      adapter: a.adapter,
      host: '127.0.0.1',
    );
    addTearDown(serve.close);

    // A restarts over the same storage: nothing from the kit's creation is in
    // memory, so the presence can only carry the package the chain holds.
    final again = folderDevice(
      'A',
      3,
      secrets: a.secrets,
      deviceFolder: FolderMode(store: store, archive: MemoryFeedArchive()),
      httpClient: env.client,
    );
    await again.open();
    await again.exchangePresences([serve.endpoint]);

    final c = await TestDevice.create(env, 'C', sleep: (_) async {});
    final found = await c.sync.recoveryPeerEndpoints(
      poolId: kit.poolId,
      words: kit.wordsText,
      server: env.server,
    );
    expect(found, [serve.endpoint]);
  });

  test('a recovery presence with a malformed endpoint offers only the dialable ones', () async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final dir = Directory.systemTemp.createTempSync('kodsync-presence-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final store = DirectoryStore(dir.path);
    final a = await TestDevice.create(
      env,
      'A',
      deviceFolder: FolderMode(store: store, archive: MemoryFeedArchive()),
    );
    final kit = await a.sync.createPool(routes: const [PoolRoute.peers()]);
    final again = folderDevice(
      'A',
      3,
      secrets: a.secrets,
      deviceFolder: FolderMode(store: store, archive: MemoryFeedArchive()),
      httpClient: env.client,
    );
    await again.open();
    await again.exchangePresences(['junk', '127.0.0.1:4001']);

    final c = await TestDevice.create(env, 'C', sleep: (_) async {});
    final found = await c.sync.recoveryPeerEndpoints(
      poolId: kit.poolId,
      words: kit.wordsText,
      server: env.server,
    );
    expect(found, ['127.0.0.1:4001']);
  });
}
