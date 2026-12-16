import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

/// A folder that lists names a provider may list, and refuses what the real
/// stores refuse: a link, a name that is not one entry, and a file over its cap.
class _HostileFolder extends MemoryFolderStore {
  final Map<String, List<String>> extraNames = {};
  final Set<String> links = {};
  final Set<String> overLimit = {};

  @override
  Future<List<String>> list(String dir) async {
    if (links.contains(dir)) {
      throw KodsyncException('a link in the folder is refused: $dir');
    }
    final names = {...await super.list(dir), ...?extraNames[dir]};
    return names.toList()..sort();
  }

  @override
  Future<Uint8List?> read(String path) async {
    checkFolderPath(path);
    if (overLimit.contains(path)) {
      throw FolderLimitException('file $path is over the cap');
    }
    return super.read(path);
  }
}

/// The members write first, then the owner reads what they wrote.
Future<void> _round(FolderGroup g) async {
  for (var i = g.devices.length - 1; i >= 0; i--) {
    await g.devices[i].sync(g.adapters[i]);
  }
}

void main() {
  late Directory root;

  setUp(() => root = Directory.systemTemp.createTempSync('kodsync-hostile-'));
  tearDown(() => root.deleteSync(recursive: true));

  test(
    'a recovery name that is not one entry does not stop the sync',
    () async {
      final store = _HostileFolder()..extraNames['recover'] = ['../a.start'];
      final g = await folderGroup(2, folder: store);
      g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
      await _round(g);
      expect(g.ownerAdapter.text('notes', 'm1'), 'v1');
    },
  );

  test(
    'a feed directory that is not a device id refuses only that feed',
    () async {
      final store = _HostileFolder();
      final g = await folderGroup(
        2,
        folder: store,
        ownerArchive: DirectoryFeedArchive('${root.path}/owner-archive'),
      );
      store.files['feeds/x y/0.seg'] = Uint8List.fromList([1, 2, 3]);
      g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
      await _round(g);
      expect(g.ownerAdapter.text('notes', 'm1'), 'v1');
    },
  );

  test('a feed directory that is a link refuses only that feed', () async {
    final store = _HostileFolder();
    final g = await folderGroup(3, folder: store);
    g.adapters[2].put('notes', 'k1', 'v2', modifiedMs: 1);
    await g.devices[2].sync(g.adapters[2]);
    store.links.add('feeds/${g.devices[1].device.id}');
    await g.devices[0].sync(g.ownerAdapter);
    expect(g.ownerAdapter.text('notes', 'k1'), 'v2');
  });

  test('a feed over the read cap found by the tombstone check refuses only '
      'that feed', () async {
    final store = _HostileFolder();
    final g = await folderGroup(2, folder: store);
    final member = g.devices[1].device.id;
    g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
    await g.devices[1].sync(g.adapters[1]);
    store.overLimit.add('feeds/$member/${highestSeqOf(store, member)}.seg');
    final report = await g.devices[0].sync(g.ownerAdapter);
    expect(
      report.refusals.any(
        (r) => r.kind == FolderRefusalKind.overLimit && r.deviceId == member,
      ),
      isTrue,
    );
  });

  test('a removed device whose newest segment is deleted is refused, not '
      'thrown', () async {
    final store = _HostileFolder();
    final g = await folderGroup(2, folder: store);
    final gone = g.devices[1].device.id;
    g.adapters[1].put('notes', 'm1', 'v1', modifiedMs: 1);
    await _round(g);
    await g.devices[0].removeDevice(gone);
    store.files.remove('feeds/$gone/${highestSeqOf(store, gone)}.seg');
    g.ownerAdapter.put('notes', 'o1', 'v0', modifiedMs: 5);
    await g.devices[0].sync(g.ownerAdapter);
    expect(await g.ownerAdapter.pendingChanges(limit: 10), isEmpty);
  });

  test('foreign bytes at the next segment path stop the feed instead of hiding a later write', () async {
    final store = _HostileFolder();
    final g = await folderGroup(2, folder: store);
    final dev = g.devices[1];
    final ad = g.adapters[1];
    final id = dev.device.id;
    ad.put('notes', 'n1', 'first', modifiedMs: 1);
    await _round(g);

    final next = highestSeqOf(store, id) + 1;
    store.files['feeds/$id/$next.seg'] = Uint8List.fromList([1, 2, 3]);
    ad.put('notes', 'n2', 'second', modifiedMs: 2);
    await expectLater(dev.sync(ad), throwsA(isA<IntegrityException>()));
    ad.put('notes', 'n3', 'third', modifiedMs: 3);
    await expectLater(dev.sync(ad), throwsA(isA<IntegrityException>()));
    expect(store.files.containsKey('feeds/$id/${next + 1}.seg'), isFalse);
  });
}
