import 'dart:typed_data';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/folder_group.dart';

/// A folder whose wrap files a device cannot read, as a route that withholds
/// them does. Everything else reads through unchanged.
class _WrapHidingFolder extends MemoryFolderStore {
  bool hideWraps = false;

  @override
  Future<Uint8List?> read(String path) async {
    if (hideWraps && path.startsWith('wraps/')) return null;
    return super.read(path);
  }
}

void main() {
  test('a device whose keys lag the chain epoch holds its writes', () async {
    final folder = _WrapHidingFolder();
    final g = await folderGroup(3, folder: folder);
    await g.syncAll();
    // Member 1 removes member 2 and rotates to epoch 2. The owner never reads
    // the rotation's wrap, so it stays at epoch 1.
    await g.devices[1].removeDevice(g.devices[2].device.id);
    folder.hideWraps = true;
    g.ownerAdapter.put('notes', 'o1', 'written behind', modifiedMs: 9);

    final report = await g.owner.sync(g.ownerAdapter);

    expect(report.writesHeld, isTrue);
    expect(report.pushed, 0);
    expect((await g.owner.status()).writesHeld, isTrue);
  });
}
