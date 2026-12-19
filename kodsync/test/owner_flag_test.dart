import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/scenarios.dart';

void main() {
  test(
    'a pool on a server names its owner, and a transfer moves the flag',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);

      expect(a.sync.pool!.isOwner, isTrue);
      expect(b.sync.pool!.isOwner, isFalse);
      final seen = await b.sync.status();
      expect(seen.isOwner, isFalse);
      expect(
        {for (final m in seen.members) m.id: m.isOwner},
        {a.sync.device.id: true, b.sync.device.id: false},
      );

      await a.sync.transferOwnership(b.sync.device.id);
      await b.sync.sync(b.adapter);

      expect(b.sync.pool!.isOwner, isTrue);
      expect(a.sync.pool!.isOwner, isFalse);
      expect((await b.sync.status()).isOwner, isTrue);
    },
  );

  test('a folder pool names its owner from the chain', () async {
    final g = await folderGroup(2);
    expect(g.owner.pool!.isOwner, isTrue);
    expect(g.devices[1].pool!.isOwner, isFalse);
    final seen = await g.devices[1].status();
    expect(seen.isOwner, isFalse);
    expect(seen.members.singleWhere((m) => m.isOwner).id, g.owner.device.id);

    await g.owner.transferOwnership(g.devices[1].device.id);
    await g.syncAll();

    expect(g.devices[1].pool!.isOwner, isTrue);
    expect(g.owner.pool!.isOwner, isFalse);
  });
}
