import 'package:test/test.dart';

import 'support/folder_group.dart';

void main() {
  group('an edit made during a sync', () {
    test(
      'survives a pulled change to its row, and the next sync pushes it',
      () async {
        final g = await folderGroup(2);
        final member = g.devices[1];
        final memberAdapter = g.adapters[1];
        g.ownerAdapter.put('notes', 'r1', 'v1', modifiedMs: 10);
        await g.syncAll();

        // The owner changes the row, so the member's next read sees a new head.
        g.ownerAdapter.put('notes', 'r1', 'v2', modifiedMs: 20);
        await g.owner.sync(g.ownerAdapter);

        // The member has a change to push. Right after that push, the person
        // edits the row the owner changed, before the pulled changes apply.
        memberAdapter.put('notes', 'other', 'x', modifiedMs: 30);
        memberAdapter.onMarkPushed = () {
          memberAdapter.onMarkPushed = null;
          memberAdapter.put('notes', 'r1', 'local', modifiedMs: 50);
        };
        await member.sync(memberAdapter);
        expect(memberAdapter.text('notes', 'r1'), 'local');

        await member.sync(memberAdapter);
        await g.owner.sync(g.ownerAdapter);
        expect(g.ownerAdapter.text('notes', 'r1'), 'local');
      },
    );

    test('a pulled change to a row without an edit still applies', () async {
      final g = await folderGroup(2);
      g.ownerAdapter.put('notes', 'r1', 'v1', modifiedMs: 10);
      await g.syncAll();
      g.ownerAdapter.put('notes', 'r1', 'v2', modifiedMs: 20);
      await g.owner.sync(g.ownerAdapter);

      await g.devices[1].sync(g.adapters[1]);

      expect(g.adapters[1].text('notes', 'r1'), 'v2');
    });
  });
}
