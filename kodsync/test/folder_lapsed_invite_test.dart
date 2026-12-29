import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/feed.dart'
    show FeedEntry, FeedKind, buildSegment, encodeSeenVector;
import 'package:kodsync/src/feed_writer.dart' show segmentPath;
import 'package:kodsync/src/folder_pairing.dart' show kInviteWindow;
import 'package:kodsync/src/chain.dart' show ChainHead;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/member_key.dart';

import 'package:kodsync/testing.dart';

import 'support/admit.dart';

/// Offers a device to the folder pool and has the owner approve it. The
/// returned device has not accepted: its digits and welcome are left unread.
Future<
  ({
    Kodsync device,
    MemoryAdapter adapter,
    JoinOffer offer,
    OfferApproval approval,
  })
>
_invite(
  FolderGroup g,
  ClockFolderStore store,
  TestClock clock, {
  SecretStore? secrets,
}) async {
  final device = folderDevice(
    'invitee',
    50,
    secrets: secrets,
    folder: store,
    clock: clock.call,
  );
  await device.open();
  final adapter = MemoryAdapter();
  final offer = await device.openOffer(adapter: adapter);
  final approval = await g.owner.approveOffer(
    await g.owner.readOffer(offer.qrText),
  );
  return (device: device, adapter: adapter, offer: offer, approval: approval);
}

/// A provider that dates every feed segment back past the invite window.
class _BackdatingStore extends ClockFolderStore {
  _BackdatingStore(super.clock);

  @override
  Future<int?> modifiedMs(String path) async {
    final ms = await super.modifiedMs(path);
    return ms == null || !path.startsWith('feeds/')
        ? ms
        : ms - 2 * kInviteWindow.inMilliseconds;
  }
}

void main() {
  group('an invite whose feed the folder no longer holds', () {
    test('is not lapsed while the archive proves its segments', () async {
      final clock = TestClock();
      final store = ClockFolderStore(clock);
      final g = await folderGroup(2, folder: store, clock: clock.call);
      final invite = await _invite(g, store, clock);
      final (welcome, digits) = await admitOffer(
        g.owner,
        invite.approval,
        invite.device,
        invite.offer,
      );
      await invite.device.acceptWelcome(
        welcome!,
        digits: digits,
        adapter: invite.adapter,
      );
      final invitee = invite.device.device.id;
      await g.owner.sync(g.ownerAdapter);
      // The folder drops the invitee's feed; the owner's archive still holds it.
      store.files.removeWhere((path, _) => path.startsWith('feeds/$invitee/'));

      clock.ms += kInviteWindow.inMilliseconds + 1000;
      await g.owner.sync(g.ownerAdapter);

      expect((await g.owner.status()).currentEpoch, 1);
      expect(
        (await g.owner.status()).members.map((m) => m.id),
        contains(invitee),
      );
    });
  });

  group('an invite whose folder copy the read refuses', () {
    test('is not lapsed while the archive proves its segments', () async {
      final clock = TestClock();
      final store = ClockFolderStore(clock);
      final g = await folderGroup(2, folder: store, clock: clock.call);
      final secrets = MemorySecretStore();
      final invite = await _invite(g, store, clock, secrets: secrets);
      final (welcome, digits) = await admitOffer(
        g.owner,
        invite.approval,
        invite.device,
        invite.offer,
      );
      await invite.device.acceptWelcome(
        welcome!,
        digits: digits,
        adapter: invite.adapter,
      );
      final invitee = invite.device.device.id;
      await g.owner.sync(g.ownerAdapter);
      // The invitee's first segment is archived by the owner. The folder then
      // gains a later segment of its own with a seq missing before it, so the
      // read refuses the invitee's feed while the archive still holds seq 0.
      final signer = await storedSignKey(secrets, folderTestApp);
      store.files[segmentPath(invitee, 2)] = await buildSegment(
        app: folderTestApp,
        poolId: (await g.owner.status()).poolId,
        deviceId: invitee,
        seq: 2,
        prev: Uint8List(64),
        entries: [
          FeedEntry(
            FeedKind.seen,
            encodeSeenVector(ChainHead(0, Uint8List(64)), const {}),
          ),
        ],
        signer: signer,
        random: Random(7),
      );

      clock.ms += kInviteWindow.inMilliseconds + 1000;
      final report = await g.owner.sync(g.ownerAdapter);

      expect(
        report.refusals.any((r) => r.deviceId == invitee),
        isTrue,
        reason: 'the read must refuse the invitee feed',
      );
      expect((await g.owner.status()).currentEpoch, 1);
      expect(
        (await g.owner.status()).members.map((m) => m.id),
        contains(invitee),
      );
    });
  });

  test('a provider that dates the add back does not lapse a fresh invite: '
      'the window runs on the member\'s own clock', () async {
    final clock = TestClock();
    final store = _BackdatingStore(clock);
    final g = await folderGroup(2, folder: store, clock: clock.call);
    final invite = await _invite(g, store, clock);
    await admitOffer(g.owner, invite.approval, invite.device, invite.offer);
    clock.ms += 1000;
    await g.owner.sync(g.ownerAdapter);
    expect((await g.owner.status()).currentEpoch, 1);
    expect((await g.owner.status()).silentMembers, hasLength(1));
  });

  group('an invite that never completes in a folder pool', () {
    late TestClock clock;
    late ClockFolderStore store;

    setUp(() {
      clock = TestClock();
      store = ClockFolderStore(clock);
    });

    test(
      'is removed once the window passes, and the removal rotates the epoch',
      () async {
        final g = await folderGroup(2, folder: store, clock: clock.call);
        // Admitted, but the invitee never accepts its welcome.
        final invite = await _invite(g, store, clock);
        await admitOffer(g.owner, invite.approval, invite.device, invite.offer);
        final invitee = (await g.owner.status()).silentMembers;
        expect(invitee, hasLength(1));

        clock.ms += kInviteWindow.inMilliseconds - 1000;
        await g.owner.sync(g.ownerAdapter);
        expect((await g.owner.status()).currentEpoch, 1);

        clock.ms += 2000;
        await g.owner.sync(g.ownerAdapter);
        expect((await g.owner.status()).currentEpoch, 2);
        expect((await g.owner.status()).silentMembers, isEmpty);

        await g.syncAll();
        await g.syncAll();
        for (final s in g.secrets) {
          expect(await heldEpochs(s, folderTestApp), {2});
        }
      },
    );

    test(
      'is kept when its join was proven one second before the window',
      () async {
        final g = await folderGroup(2, folder: store, clock: clock.call);
        final invite = await _invite(g, store, clock);
        clock.ms += kInviteWindow.inMilliseconds - 1000;
        final (incoming, _) = await admitOffer(
          g.owner,
          invite.approval,
          invite.device,
          invite.offer,
        );
        await invite.device.acceptWelcome(
          incoming!,
          digits: incoming.digits,
          adapter: invite.adapter,
        );
        clock.ms += 2000;
        await g.owner.sync(g.ownerAdapter);
        expect((await g.owner.status()).currentEpoch, 1);
        expect((await g.owner.status()).silentMembers, isEmpty);
      },
    );

    test(
      'is kept when the joiner accepted and went offline past the window',
      () async {
        final g = await folderGroup(2, folder: store, clock: clock.call);
        final invite = await _invite(g, store, clock);
        final (incoming, _) = await admitOffer(
          g.owner,
          invite.approval,
          invite.device,
          invite.offer,
        );
        await invite.device.acceptWelcome(
          incoming!,
          digits: incoming.digits,
          adapter: invite.adapter,
        );

        clock.ms += kInviteWindow.inMilliseconds + 60000;
        await g.owner.sync(g.ownerAdapter);

        expect((await g.owner.status()).currentEpoch, 1);
        expect((await g.owner.status()).silentMembers, isEmpty);
      },
    );
  });
}
