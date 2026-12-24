import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';

/// An app whose wipe fails once, as a disk that is full or a store that is
/// locked would.
class _WipeFails extends MemoryAdapter {
  @override
  Future<void> wipe() async {
    throw StateError('the app store is locked');
  }
}

void main() {
  group('a welcome accepted once', () {
    test('a retry after a landed join leaves the pool it joined', () async {
      final g = await folderGroup(1);
      final joiner = folderDevice('joiner', 9, folder: g.folder);
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      final (welcome, _) = await admitOffer(g.owner, approval, joiner, offer);
      final digits = welcome!.digits;

      await expectLater(
        joiner.acceptWelcome(welcome, digits: digits, adapter: _WipeFails()),
        throwsStateError,
      );
      expect(joiner.pool?.poolId, g.owner.pool?.poolId);

      await expectLater(
        joiner.acceptWelcome(welcome, digits: digits, adapter: MemoryAdapter()),
        throwsA(isA<StateError>()),
      );
      expect(joiner.pool?.poolId, g.owner.pool?.poolId);

      final retry = MemoryAdapter();
      await joiner.sync(retry);
      expect(retry.wipes, 1, reason: 'the first sync finishes the wipe');
      expect(joiner.pool?.poolId, g.owner.pool?.poolId);
    });

    test('a second welcome for a pool already joined is refused', () async {
      final g = await folderGroup(1);
      final joiner = folderDevice('joiner', 9, folder: g.folder);
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      final (first, _) = await admitOffer(g.owner, approval, joiner, offer);
      final second = await joiner.waitForWelcome(offer);

      await joiner.acceptWelcome(
        first!,
        digits: first.digits,
        adapter: MemoryAdapter(),
      );
      await expectLater(
        joiner.acceptWelcome(
          second!,
          digits: second.digits,
          adapter: MemoryAdapter(),
        ),
        throwsA(isA<AlreadyInPoolException>()),
      );
      expect(joiner.pool?.poolId, g.owner.pool?.poolId);
    });
  });
}
