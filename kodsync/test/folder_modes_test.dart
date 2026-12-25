import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

void main() {
  group('folder membership without an owner', () {
    test('a member other than the creator removes the creator, which is then '
        'out of the pool', () async {
      final g = await folderGroup(3);
      await g.devices[1].removeDevice(g.owner.device.id);
      await g.devices[2].sync(g.adapters[2]);
      final seen = await g.devices[2].status();
      expect(
        seen.members.singleWhere((m) => m.id == g.owner.device.id).status,
        'removed',
      );
      expect(seen.members.where((m) => m.status == 'active'), hasLength(2));
    });

    test('a removed device is refused as the remover', () async {
      final g = await folderGroup(3);
      await g.owner.removeDevice(g.devices[2].device.id);
      await expectLater(
        g.devices[2].removeDevice(g.devices[1].device.id),
        throwsA(isA<KodsyncException>()),
      );
    });

    test('a member that did not make the kit removes a device, and the epoch '
        'rotates', () async {
      final g = await folderGroup(3);
      final before = (await g.devices[1].status()).currentEpoch;
      await g.devices[1].removeDevice(g.devices[2].device.id);
      await g.devices[1].sync(g.adapters[1]);
      expect((await g.devices[1].status()).currentEpoch, before + 1);
      expect((await g.devices[1].status()).rotationDue, isFalse);
    });
  });
}
