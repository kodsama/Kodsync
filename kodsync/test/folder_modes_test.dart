import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

void main() {
  group('folder ownership and protocol', () {
    test('an owner transfer moves the owner role for every device', () async {
      final g = await folderGroup(3);
      final owner = g.owner;
      final next = g.devices[1];
      await owner.transferOwnership(next.device.id);
      await g.syncAll();
      // The new owner can now transfer back: the chain made it the owner.
      await next.transferOwnership(owner.device.id);
      await g.syncAll();
      // Given back, the old owner is the owner again and the new one is not.
      await expectLater(
        next.transferOwnership(owner.device.id),
        throwsA(isA<KodsyncException>()),
      );
    });

    test('only the owner transfers, and only to an active member', () async {
      final g = await folderGroup(3);
      await expectLater(
        g.devices[1].transferOwnership(g.devices[2].device.id),
        throwsA(isA<KodsyncException>()),
      );
      await g.owner.removeDevice(g.devices[2].device.id);
      await expectLater(
        g.owner.transferOwnership(g.devices[2].device.id),
        throwsA(isA<KodsyncException>()),
      );
      // A refused transfer writes nothing: the owner still owns the pool.
      await g.owner.transferOwnership(g.devices[1].device.id);
    });

    test('an owner by transfer takes the kit from its record, so its removal '
        'rotates the epoch', () async {
      final g = await folderGroup(3);
      await g.owner.transferOwnership(g.devices[1].device.id);
      await g.syncAll();
      final before = (await g.devices[1].status()).currentEpoch;
      await g.devices[1].removeDevice(g.devices[2].device.id);
      await g.devices[1].sync(g.adapters[1]);
      expect((await g.devices[1].status()).currentEpoch, before + 1);
      expect((await g.devices[1].status()).rotationDue, isFalse);
    });
  });
}
