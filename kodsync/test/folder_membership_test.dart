import 'package:test/test.dart';

import 'support/folder_group.dart';

/// The issue's steps in a folder pool: the creator leaves while another device
/// is active, and nothing is left to delete until the last device goes.
void main() {
  test('the creator leaves with deletePoolIfLast while another device is '
      'active, and that device keeps syncing and may leave last', () async {
    final g = await folderGroup(2);
    await g.syncAll();
    final creator = g.owner.device.id;

    await g.owner.leavePool(adapter: g.ownerAdapter, deletePoolIfLast: true);
    expect(g.owner.pool, isNull);

    await g.devices[1].sync(g.adapters[1]);
    final seen = await g.devices[1].status();
    expect(seen.members.singleWhere((m) => m.id == creator).status, 'removed');
    expect(g.devices[1].pool, isNotNull);

    g.adapters[1].put('notes', 'n1', 'still syncing', modifiedMs: 1);
    await g.devices[1].sync(g.adapters[1]);
    expect(g.devices[1].pool, isNotNull);

    await g.devices[1].leavePool(
      adapter: g.adapters[1],
      deletePoolIfLast: true,
    );
    expect(g.devices[1].pool, isNull);
  });

  test('after the creator leaves, a member that holds the kit rotates the due '
      'pool at its next sync', () async {
    final g = await folderGroup(3);
    await g.syncAll();
    await g.owner.leavePool(adapter: g.ownerAdapter);
    await g.devices[1].sync(g.adapters[1]);
    expect((await g.devices[1].status()).rotationDue, isFalse);
    expect((await g.devices[1].status()).currentEpoch, 2);
  });
}
