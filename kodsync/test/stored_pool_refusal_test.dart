import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

/// A pool record names its routes. The forms that kept one folder, a peer flag
/// or no storage at all are not read, and a refused record is left as it was.
void main() {
  late FolderGroup g;
  late Map<String, Object?> record;

  setUp(() async {
    g = await folderGroup(1);
    record = await storedPoolJson(g.secrets[0]);
  });

  Future<void> expectRefused() async {
    await writeStoredPoolJson(g.secrets[0], record);
    final again = folderDevice(
      'owner',
      1,
      secrets: g.secrets[0],
      folder: g.folder,
    );
    await expectLater(
      again.open(),
      throwsA(
        isA<UnreadableStateException>().having(
          (e) => e.code,
          'code',
          'unreadable_state',
        ),
      ),
    );
    expect(await g.secrets[0].read('kodsync.notes.pool'), isNotNull);
    expect(await storedPoolJson(g.secrets[0]), record);
  }

  test('a record that keeps one folder instead of routes is refused', () async {
    final route = (record['routes']! as List<Object?>).single! as Map;
    record
      ..remove('routes')
      ..['mode'] = 'folder'
      ..['folder'] = route['descriptor'];
    await expectRefused();
  });

  test('a record that keeps a folder without its descriptor is refused', () {
    record
      ..remove('routes')
      ..['mode'] = 'folder';
    return expectRefused();
  });

  test('a record that keeps a peer flag instead of routes is refused', () {
    record
      ..remove('routes')
      ..['mode'] = 'folder'
      ..['peer'] = true;
    return expectRefused();
  });

  test('a hosted record, which keeps no routes, is refused', () {
    record
      ..remove('routes')
      ..remove('mode');
    return expectRefused();
  });

  for (final field in ['chain', 'folderSnapshotSeq', 'members']) {
    test('a record without its $field is refused', () {
      record.remove(field);
      return expectRefused();
    });
  }

  // An older build wrote no orphan keys and no acks, and its feeds hold seen
  // entries without a head, which no longer parse: its pool is refused whole.
  test('a record without its orphan keys is refused', () {
    record.remove('orphans');
    return expectRefused();
  });

  for (final field in ['acks', 'confirmed']) {
    test('a record whose chain has no $field is refused', () {
      (record['chain']! as Map<String, Object?>).remove(field);
      return expectRefused();
    });
  }

  test('a record that keeps a shared archive for its folder is refused', () {
    record['folderArchive'] = true;
    return expectRefused();
  });

  test(
    'a record this build wrote opens and holds none of those fields',
    () async {
      final again = folderDevice(
        'owner',
        1,
        secrets: g.secrets[0],
        folder: g.folder,
      );
      await again.open();
      expect(again.pool!.routes, hasLength(1));
      for (final key in ['mode', 'folder', 'peer', 'scoped', 'folderArchive']) {
        expect(record, isNot(contains(key)));
      }
    },
  );
}
