import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

void main() {
  test('a device that lost its replica reports an emptied folder and reads '
      'nothing, rather than taking the empty folder for a rollback', () async {
    final archive = MemoryFeedArchive();
    final g = await folderGroup(1, ownerArchive: archive);
    g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
    await g.owner.sync(g.ownerAdapter);
    g.folder.files.clear();

    // The same archive and secrets, with a replica that holds nothing.
    final again = folderDevice(
      'owner',
      1,
      secrets: g.secrets[0],
      archive: archive,
    );
    await again.open();
    final report = await again.sync(g.ownerAdapter);
    expect(report.pushed, 0);
    expect(report.pulled, 0);
    expect(report.refusals.map((r) => r.kind), [FolderRefusalKind.emptied]);

    final status = await again.status();
    expect(status.refusals.map((r) => r.kind), [FolderRefusalKind.emptied]);
    expect(status.members, isEmpty);
    expect(status.recordCount, 0);
    expect(g.folder.files, isEmpty);
  });
}
