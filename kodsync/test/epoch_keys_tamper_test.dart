import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

/// The pool record on a device's storage names the keys it holds. A kit is
/// sealed from them, so each must match what the verified chain binds.
void main() {
  Kodsync reopen(FolderGroup g) =>
      folderDevice('owner', 1, secrets: g.secrets[0], folder: g.folder);

  test(
    'a held epoch the chain never rotated to is not wrapped into a kit',
    () async {
      final g = await folderGroup(1);
      final record = await storedPoolJson(g.secrets[0]);
      final key = b64u(List.filled(64, 7));
      (record['epochs']! as Map<String, Object?>)['2'] = key;
      (record['auths']! as Map<String, Object?>)['2'] = b64u(
        List.filled(32, 8),
      );
      await writeStoredPoolJson(g.secrets[0], record);
      final again = reopen(g);
      await again.open();
      await again.newRecoveryKit();
      await expectLater(
        again.confirmRecoveryKit(),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('no rotate entry for epoch 2'),
          ),
        ),
      );
    },
  );

  test('a held epoch key that is not the one the chain commits to is not '
      'wrapped into a kit', () async {
    final g = await folderGroup(3);
    await g.owner.removeDevice(g.devices[2].device.id);
    final record = await storedPoolJson(g.secrets[0]);
    (record['epochs']! as Map<String, Object?>)['2'] = b64u(List.filled(64, 9));
    await writeStoredPoolJson(g.secrets[0], record);
    final again = reopen(g);
    await again.open();
    await again.newRecoveryKit();
    await expectLater(
      again.confirmRecoveryKit(),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          contains('epoch 2 does not match its rotate entry'),
        ),
      ),
    );
  });
}
