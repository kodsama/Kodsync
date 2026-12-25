import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

/// A 1.1 library kept one folder or one peer flag in the pool record, not a
/// list of routes, and kept no server records at all in a hosted pool. A 1.0
/// library kept no folder descriptor: the app passed the open folder.
void main() {
  Future<(FolderGroup, Map<String, Object?>)> oneDevice() async {
    final g = await folderGroup(1);
    final record = await storedPoolJson(g.secrets[0]);
    return (g, record);
  }

  Kodsync reopen(FolderGroup g) =>
      folderDevice('owner', 1, secrets: g.secrets[0], folder: g.folder);

  test('a 1.1 folder record opens as one folder route, and a chain it did '
      'not store is read again from the folder', () async {
    final (g, record) = await oneDevice();
    final route = (record['routes']! as List<Object?>).single! as Map;
    record
      ..remove('routes')
      ..remove('chain')
      ..['mode'] = 'folder'
      ..['folder'] = route['descriptor'];
    await writeStoredPoolJson(g.secrets[0], record);

    final again = reopen(g);
    await again.open();
    final routes = again.pool!.routes;
    expect(routes.single, isA<FolderPoolRoute>());
    expect((routes.single as FolderPoolRoute).descriptor, route['descriptor']);
    await again.sync(g.ownerAdapter);
    expect(await storedHeadSeq(g.secrets[0]), greaterThanOrEqualTo(0));
    expect((await again.status()).members, hasLength(1));
  });

  test('a stored chain that still names a pool owner and a rotation holder '
      'opens, and its members are read as before', () async {
    final (g, record) = await oneDevice();
    final chain = record['chain']! as Map<String, Object?>;
    chain
      ..['owner'] = g.owner.device.id
      ..['rotationDueBy'] = null;
    await writeStoredPoolJson(g.secrets[0], record);

    final again = reopen(g);
    await again.open();
    expect((await again.status()).members, hasLength(1));
    expect(await storedHeadSeq(g.secrets[0]), greaterThanOrEqualTo(0));
  });

  test('a 1.1 folder record without its folder is refused', () async {
    final (g, record) = await oneDevice();
    record
      ..remove('routes')
      ..['mode'] = 'folder';
    await writeStoredPoolJson(g.secrets[0], record);
    await expectLater(
      reopen(g).open(),
      throwsA(isA<FolderRequiredException>()),
    );
  });

  test('a 1.0 folder record opens with the folder the app gives, and keeps '
      'it for later starts', () async {
    final (g, record) = await oneDevice();
    final route = (record['routes']! as List<Object?>).single! as Map;
    final descriptor = route['descriptor']! as Map<String, Object?>;
    record
      ..remove('routes')
      ..['mode'] = 'folder';
    await writeStoredPoolJson(g.secrets[0], record);

    final first = folderDevice(
      'owner',
      1,
      secrets: g.secrets[0],
      folder: g.folder,
      legacyFolder: descriptor,
    );
    await first.open();
    await first.sync(g.ownerAdapter);
    expect((await first.status()).members, hasLength(1));

    final later = reopen(g);
    await later.open();
    expect(
      (later.pool!.routes.single as FolderPoolRoute).descriptor,
      descriptor,
    );
  });

  test(
    'a 1.1 hosted record is forgotten and the device starts clean',
    () async {
      final (g, record) = await oneDevice();
      record
        ..remove('routes')
        ..remove('mode');
      await writeStoredPoolJson(g.secrets[0], record);
      final again = reopen(g);
      await again.open();
      expect(again.pool, isNull);
      expect(await g.secrets[0].read('kodsync.notes.pool'), isNull);
    },
  );
}
