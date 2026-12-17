import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';

void main() {
  group('a hosted join', () {
    late FakeServer server;
    late Env env;
    late TestDevice a;
    late TestDevice b;

    setUp(() async {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
    });

    test('sends no key until the digits are confirmed', () async {
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final digits = await revealOffer(a.sync, approval, b.sync, offer);
      final pool = server.pools[a.sync.pool!.poolId]!;

      // Both screens show the digits, and nothing sealed to the new device
      // has left the member: no welcome, no invited device, no add entry.
      expect(digits, offer.digits);
      expect(server.offers[offer.offerId]!.welcome, isNull);
      expect(pool.devices.containsKey(b.sync.device.id), isFalse);

      await a.sync.admitDevice(approval);
      expect(server.offers[offer.offerId]!.welcome, isNotNull);
      expect(pool.devices[b.sync.device.id]?.status, 'invited');
    });

    test('admitting before the digits were computed is refused', () async {
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      await expectLater(a.sync.admitDevice(approval), throwsStateError);
      expect(server.offers[offer.offerId]!.welcome, isNull);
    });

    test('a relay that answers first takes the offer, so the member never '
        'answers and shows no digits for it', () async {
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final relay = await TestDevice.create(env, 'R');
      await relay.sync.createPool();
      await relay.sync.approveOffer(await relay.sync.readOffer(offer.qrText));
      await expectLater(
        a.sync.readOffer(offer.qrText),
        throwsA(isA<OfferTakenException>()),
      );
    });

    test('addDevice sends no key when the person refuses the digits', () async {
      final offer = await b.sync.openOffer(adapter: b.adapter);
      var revealed = false;
      final joiner = b.sync.waitForWelcome(
        offer,
        cancelled: () => revealed,
        onDigits: (_) => revealed = true,
      );
      final added = await a.sync.addDevice(
        offer.qrText,
        confirmDigits: (_) => false,
      );
      await joiner;
      expect(added, isFalse);
      expect(server.offers[offer.offerId]!.welcome, isNull);
    });
  });

  test(
    'a folder join writes no welcome until the digits are confirmed',
    () async {
      final g = await folderGroup(1);
      final joiner = folderDevice('joiner', 9);
      await joiner.open();
      final offer = await joiner.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: g.folder, archive: MemoryFeedArchive()),
      );
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      await revealOffer(g.owner, approval, joiner, offer);
      expect(
        g.folder.files.keys.where(
          (k) => k.endsWith('${offer.offerId}.welcome'),
        ),
        isEmpty,
      );
      await g.owner.admitDevice(approval);
      expect(
        g.folder.files.keys.where(
          (k) => k.endsWith('${offer.offerId}.welcome'),
        ),
        isNotEmpty,
      );
    },
  );
}
