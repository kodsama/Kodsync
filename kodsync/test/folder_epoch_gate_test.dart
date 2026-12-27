import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';

/// A pool whose owner has not read the rotation that removing [g]'s third
/// device made. Member 1 did the removal, so it holds epoch 2 and the owner
/// still holds epoch 1.
Future<FolderGroup> _behindOwner(MemoryFolderStore folder) async {
  final g = await folderGroup(3, folder: folder);
  await g.syncAll();
  await g.devices[1].removeDevice(g.devices[2].device.id);
  return g;
}

void main() {
  group('a device behind the pool epoch', () {
    test('does not admit a new device', () async {
      final folder = MemoryFolderStore();
      final g = await _behindOwner(folder);
      final joiner = folderDevice('joiner', 5, folder: folder);
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      await revealOffer(g.owner, approval, joiner, offer);

      await expectLater(
        g.owner.admitDevice(approval),
        throwsA(isA<KodsyncException>()),
      );
    });

    test('does not make a recovery kit that lacks the rotation', () async {
      final g = await _behindOwner(MemoryFolderStore());

      await g.owner.newRecoveryKit();

      await expectLater(
        g.owner.confirmRecoveryKit(),
        throwsA(isA<KodsyncException>()),
      );
    });
  });
}
