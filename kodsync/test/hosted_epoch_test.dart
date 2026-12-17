import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/admit.dart';

void main() {
  group('a device whose rotation wrap is withheld', () {
    late FakeServer server;
    late Env env;
    setUp(() {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
    });

    test(
      'holds its writes instead of sealing under the removed-from epoch',
      () async {
        final a = await TestDevice.create(env, 'A');
        await a.sync.createPool();
        final poolId = a.sync.pool!.poolId;
        final b = await TestDevice.create(env, 'B');
        await b.joinThrough(a);
        await b.sync.sync(b.adapter);
        final c = await TestDevice.create(env, 'C');
        await c.joinThrough(a);
        await c.sync.sync(c.adapter);

        await a.sync.removeDevice(c.sync.device.id);
        final pool = server.pools[poolId]!;
        pool.wraps.removeWhere(
          (w) => w.recipient == b.sync.device.id && w.epoch == 2,
        );

        final before = pool.records.keys.toSet();
        b.adapter.put('notes', 'n2', 'secret after removal', modifiedMs: 5);
        final report = await b.sync.sync(b.adapter);

        expect(report.writesHeld, isTrue);
        expect(pool.records.keys.where((k) => !before.contains(k)), isEmpty);
      },
    );
  });

  test(
    'a record whose wrap is withheld is pulled again once the wrap arrives',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      await c.sync.sync(c.adapter);
      await a.sync.removeDevice(c.sync.device.id);

      final pool = server.pools[poolId]!;
      final withheld = pool.wraps
          .where((w) => w.recipient == b.sync.device.id && w.epoch == 2)
          .toList();
      pool.wraps.removeWhere(
        (w) => w.recipient == b.sync.device.id && w.epoch == 2,
      );
      a.adapter.put('notes', 'n3', 'written under epoch 2', modifiedMs: 6);
      await a.sync.sync(a.adapter);
      await b.sync.sync(b.adapter);
      expect(b.adapter.text('notes', 'n3'), isNull);

      pool.wraps.addAll(withheld);
      await b.sync.sync(b.adapter);
      expect(b.adapter.text('notes', 'n3'), 'written under epoch 2');
    },
  );

  test(
    'a member whose wrap lags the chain refuses to admit a device',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      await c.sync.sync(c.adapter);
      final pool = server.pools[poolId]!;
      await a.sync.removeDevice(c.sync.device.id);
      pool.wraps.removeWhere(
        (w) => w.recipient == b.sync.device.id && w.epoch == 2,
      );

      final d = await TestDevice.create(env, 'D');
      final offer = await d.sync.openOffer(adapter: d.adapter);
      final preview = await b.sync.readOffer(offer.qrText);
      final approval = await b.sync.approveOffer(preview);
      await revealOffer(b.sync, approval, d.sync, offer);
      await expectLater(
        b.sync.admitDevice(approval),
        throwsA(isA<KodsyncException>()),
      );
      expect(pool.wraps.where((w) => w.recipient == d.sync.device.id), isEmpty);
    },
  );

  test(
    'a welcome that names an epoch older than its chain entry is refused',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      await c.sync.sync(c.adapter);
      await a.sync.removeDevice(c.sync.device.id);
      final d = await TestDevice.create(env, 'D');
      final offer = await d.sync.openOffer(adapter: d.adapter);
      final preview = await a.sync.readOffer(offer.qrText);
      final approval = await a.sync.approveOffer(preview);
      await revealOffer(a.sync, approval, d.sync, offer);
      await a.sync.admitDevice(approval);
      final real = await openWelcome(
        keys: offer.keys,
        app: 'notes',
        deviceId: d.sync.device.id,
        ephemeral: offer.ephemeral,
        blob: unb64u(server.offers[offer.offerId]!.welcome!),
      );
      expect(real.currentEpoch, 2);
      final forged = Welcome(
        app: real.app,
        server: real.server,
        poolId: real.poolId,
        protocol: real.protocol,
        keyword: real.keyword,
        currentEpoch: 1,
        epochs: real.epochs,
        deviceId: real.deviceId,
        invitedById: real.invitedById,
        invitedByName: real.invitedByName,
        invitedAtMs: real.invitedAtMs,
        chainSeq: real.chainSeq,
        chainHash: real.chainHash,
      );
      server.offers[offer.offerId]!.welcome = b64u(
        await sealWelcome(
          keys: offer.keys,
          welcome: forged,
          newDeviceEphPub: offer.ephemeral.publicKey,
          random: Random(3),
        ),
      );
      final welcome = await d.sync.waitForWelcome(offer);
      await expectLater(
        d.sync.acceptWelcome(
          welcome!,
          digits: welcome.digits,
          adapter: d.adapter,
        ),
        throwsA(isA<IntegrityException>()),
      );
    },
  );

  test(
    'leaving does not delete a pool the chain still has other devices in',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);
      // The server now lists only B, though the chain still has A active.
      final pool = server.pools[poolId]!;
      pool.devices.removeWhere((id, _) => id != b.sync.device.id);

      await b.sync.leavePool(adapter: b.adapter, deletePoolIfLast: true);

      expect(server.pools.containsKey(poolId), isTrue);
    },
  );
}
