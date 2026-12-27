import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show kFullCheckEvery;
import 'package:kodsync/src/feed.dart' show Segment, buildSegment;
import 'package:kodsync/src/feed_writer.dart' show segmentPath;
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/member_key.dart';

void main() {
  test('a folder copy of an archived segment that is signed again is '
      'equivocation for a device that archived the first copy', () async {
    final folder = MemoryFolderStore();
    final clock = TestClock();
    final g = await folderGroup(2, folder: folder, clock: clock.call);
    final member = g.devices[1].device.id;
    g.adapters[1].put('notes', 'n1', 'v1', modifiedMs: 1);
    await g.syncAll();
    await g.owner.sync(g.ownerAdapter);

    // The member signs the same entries again. The new bytes differ and still
    // verify, so the folder holds two signed copies of seq 0.
    final path = segmentPath(member, 0);
    final first = Segment.parse(folder.files[path]!);
    folder.files[path] = await buildSegment(
      app: folderTestApp,
      poolId: first.poolId,
      deviceId: member,
      seq: 0,
      prev: first.prev,
      entries: first.entries,
      signer: await storedSignKey(g.secrets[1], folderTestApp),
      random: Random(7),
    );
    clock.ms += kFullCheckEvery.inMilliseconds;

    final report = await g.owner.sync(g.ownerAdapter);

    expect(
      report.refusals.any(
        (r) => r.kind == FolderRefusalKind.equivocation && r.deviceId == member,
      ),
      isTrue,
    );
    expect(report.changedSegments, {
      member: [0],
    });
  });
}
