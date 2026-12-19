import 'package:test/test.dart';

import 'support/folder_group.dart';

const _day = 24 * 3600 * 1000;

void main() {
  test('a kit is flagged once it is over a year old, and a new kit starts '
      'its age again', () async {
    final clock = TestClock();
    final g = await folderGroup(1, clock: clock.call);
    expect((await g.owner.status()).recoveryKitOld, isFalse);

    clock.ms += 364 * _day;
    await g.owner.sync(g.ownerAdapter);
    expect((await g.owner.status()).recoveryKitOld, isFalse);

    clock.ms += 2 * _day;
    await g.owner.sync(g.ownerAdapter);
    expect((await g.owner.status()).recoveryKitOld, isTrue);

    await g.owner.newRecoveryKit();
    await g.owner.confirmRecoveryKit();
    await g.owner.sync(g.ownerAdapter);
    expect((await g.owner.status()).recoveryKitOld, isFalse);
  });

  test('the age survives a restart', () async {
    final clock = TestClock();
    final g = await folderGroup(1, clock: clock.call);
    clock.ms += 400 * _day;
    final again = folderDevice(
      'owner',
      1,
      secrets: g.secrets[0],
      folder: g.folder,
      clock: clock.call,
    );
    await again.open();
    expect((await again.status()).recoveryKitOld, isTrue);
  });
}
