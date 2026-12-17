import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/peer_session.dart' show kPeerTimeout;
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/src/folder_pairing.dart' show answerPath, kInviteWindow;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart' show ClockFolderStore, TestClock;
import 'support/scenarios.dart';
import 'support/admit.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/client.dart' show KodsyncPeerTesting;

/// Polling loops yield to the event loop so the two devices interleave.
Future<void> _yield(Duration _) => Future<void>.delayed(Duration.zero);

DirectoryStore _store() {
  final dir = Directory.systemTemp.createTempSync('kodsync-join-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return DirectoryStore(dir.path);
}

FolderMode _folder(FolderStore store) =>
    FolderMode(store: store, archive: MemoryFeedArchive());

/// Starts a join by [b] and an add by [a] over loopback. The person on [a]
/// confirms the digits unless [refuse] is set; a refusal sends nothing, and
/// [b] then stops waiting.
({Future<PoolMembership?> joiner, Future<bool> member}) _pair(
  TestDevice a,
  TestDevice b,
  DirectoryStore storeB, {
  bool refuse = false,
  Duration confirmAfter = Duration.zero,
}) {
  final qr = Completer<String>();
  var memberDone = false;
  final joiner = b.sync.joinPool(
    adapter: b.adapter,
    showQr: (text) => qr.complete(text),
    confirmDigits: (_) => true,
    folder: _folder(storeB),
    peerHost: '127.0.0.1',
    cancelled: () => memberDone,
  );
  final member = qr.future.then(
    (text) => a.sync.addDevice(
      text,
      confirmDigits: (_) async {
        await Future<void>.delayed(confirmAfter);
        return !refuse;
      },
    ),
  );
  unawaited(member.whenComplete(() => memberDone = refuse));
  return (joiner: joiner, member: member);
}

void main() {
  late FakeServer fake;
  late Env env;
  late TestDevice a;
  late DirectoryStore storeA;

  setUp(() async {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
    a = await TestDevice.create(env, 'A', sleep: (_) async {});
    storeA = _store();
    await a.sync.createPool(mode: PoolMode.peer, folder: _folder(storeA));
  });

  group('a peer pool join', () {
    test('admits the new device with nothing on the server', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final pair = _pair(a, b, _store());
      final membership = await pair.joiner;
      expect(await pair.member, isTrue);

      expect(membership, isNotNull);
      expect(membership!.poolId, b.sync.pool!.poolId);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
      expect(fake.pools, isEmpty);
      expect(fake.offers, isEmpty);

      for (final device in [a, b]) {
        final active = (await device.sync.status()).members.where(
          (m) => m.status == 'active',
        );
        expect(active, hasLength(2));
      }
    });

    test(
      'a person slower than one network read still completes the join',
      () async {
        final b = await TestDevice.create(env, 'B', sleep: (_) async {});
        final pair = _pair(
          a,
          b,
          _store(),
          confirmAfter: kPeerTimeout + const Duration(seconds: 2),
        );
        expect(await pair.member, isTrue);
        expect(await pair.joiner, isNotNull);
        expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
      },
      timeout: const Timeout(Duration(minutes: 2)),
    );

    test(
      'a cancelled offer closes the member session it was serving',
      () async {
        final b = await TestDevice.create(env, 'B', sleep: (_) async {});
        final storeB = _store();
        final offer = await b.sync.openOffer(
          adapter: b.adapter,
          folder: _folder(storeB),
          peerHost: '127.0.0.1',
        );
        final preview = await a.sync.readOffer(offer.qrText);
        await b.sync.cancelOffer(offer);
        // The member's answer reaches a closed session, so the new device's
        // store never receives it after the cancel.
        await a.sync.approveOffer(preview).then((_) {}, onError: (_) {});
        await Future<void>.delayed(const Duration(milliseconds: 500));
        expect(await storeB.read(answerPath(offer.offerId)), isNull);
      },
    );

    test('resetDevice stops a live peer offer and a member session', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final offer = await b.sync.openOffer(
        adapter: b.adapter,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final preview = await a.sync.readOffer(offer.qrText);
      await a.sync.resetDevice();
      await b.sync.resetDevice();
      await a.sync.open();
      expect(a.sync.pool, isNull);
      await expectLater(
        a.sync.approveOffer(preview),
        throwsA(isA<NotInPoolException>()),
      );
      // The new device listens no more, so the old QR reaches nobody.
      final c = await TestDevice.create(env, 'C', sleep: (_) async {});
      await c.sync.createPool(mode: PoolMode.peer, folder: _folder(_store()));
      await expectLater(
        c.sync.readOffer(offer.qrText),
        throwsA(isA<KodsyncException>()),
      );
    });

    test(
      'a cancel after the snapshot arrived removes the files it wrote',
      () async {
        final b = await TestDevice.create(env, 'B', sleep: (_) async {});
        final storeB = _store();
        final offer = await b.sync.openOffer(
          adapter: b.adapter,
          folder: _folder(storeB),
          peerHost: '127.0.0.1',
        );
        final approval = await a.sync.approveOffer(
          await a.sync.readOffer(offer.qrText),
        );
        final (welcome, _) = await admitOffer(a.sync, approval, b.sync, offer);
        expect(welcome, isNotNull);
        expect(await storeB.list('feeds'), isNotEmpty);
        await b.sync.cancelOffer(offer);
        for (final dev in await storeB.list('feeds')) {
          expect(await storeB.list('feeds/$dev'), isEmpty);
        }
      },
    );

    test('a peer offer no member reaches stops listening at its end', () async {
      // A clock that moves far ahead on every read puts the offer's end in
      // the past as soon as the device starts listening.
      var now = DateTime.now();
      DateTime jumping() => now = now.add(const Duration(minutes: 20));
      final b = await TestDevice.create(
        env,
        'B',
        sleep: (_) async {},
        clock: jumping,
      );
      final offer = await b.sync.openOffer(
        adapter: b.adapter,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      await Future<void>.delayed(const Duration(seconds: 3));
      await expectLater(
        a.sync.readOffer(offer.qrText),
        throwsA(isA<Exception>()),
      );
    });

    test('refused digits send nothing and leave the device out', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final storeB = _store();
      final pair = _pair(a, b, storeB, refuse: true);
      expect(await pair.member, isFalse);
      expect(await pair.joiner, isNull);

      expect(b.sync.pool, isNull);
      for (final dev in await storeB.list('feeds')) {
        expect(await storeB.list('feeds/$dev'), isEmpty);
      }
    });

    test(
      'a lapsed invite is removed by the owner and the epoch rotates',
      () async {
        final clock = TestClock();
        final ownerStore = ClockFolderStore(clock);
        final owner = await TestDevice.create(
          env,
          'O',
          clock: clock.call,
          sleep: _yield,
        );
        await owner.sync.createPool(
          mode: PoolMode.peer,
          folder: FolderMode(store: ownerStore, archive: MemoryFeedArchive()),
        );
        final b = await TestDevice.create(env, 'B', sleep: _yield);

        // Admitted after the digits, but the new device never accepts.
        final offer = await b.sync.openOffer(
          adapter: b.adapter,
          folder: _folder(_store()),
          peerHost: '127.0.0.1',
        );
        final approval = await owner.sync.approveOffer(
          await owner.sync.readOffer(offer.qrText),
        );
        await revealOffer(owner.sync, approval, b.sync, offer);
        await owner.sync.admitDevice(approval);
        expect((await owner.sync.status()).silentMembers, hasLength(1));

        clock.ms += kInviteWindow.inMilliseconds + 1000;
        await owner.sync.sync(owner.adapter);

        expect((await owner.sync.status()).currentEpoch, 2);
        expect((await owner.sync.status()).silentMembers, isEmpty);
      },
    );

    test(
      'a QR without a reachable endpoint pairs over the rendezvous',
      () async {
        final b = await TestDevice.create(env, 'B', sleep: (_) async {});
        final qr = Completer<String>();
        final shown = Completer<String>();
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: (text) => qr.complete(text),
          confirmDigits: (_) => true,
          folder: _folder(_store()),
          peerHost: '127.0.0.1',
        );
        // Port 1 is closed, so the QR's only endpoint cannot be dialed.
        final text = (await qr.future).replaceFirst(
          RegExp(r'&e=[^&]*'),
          '&e=127.0.0.1:1',
        );
        expect(
          await a.sync.addDevice(
            text,
            confirmDigits: (d) {
              shown.complete(d);
              return true;
            },
          ),
          isTrue,
        );
        expect(await joiner, isNotNull);
        expect((await a.sync.status()).members, hasLength(2));
      },
    );

    test('the server holds only the sealed offer blob', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final text = await qr.future;
      final keys = await OfferKeys.fromSecret(
        'notes',
        parseQrText(text, expectedApp: 'notes').secret,
      );
      expect(
        await a.sync.addDevice(
          text,
          confirmDigits: (d) {
            shown.complete(d);
            return true;
          },
        ),
        isTrue,
      );
      expect(await joiner, isNotNull);

      expect(fake.pools, isEmpty);
      expect(fake.offers, isEmpty);
      expect(fake.presenceSizes.keys, [b64u(keys.peerTopic)]);
      final sizes = fake.presenceSizes.values.single;
      expect(sizes, hasLength(1));
      expect(sizes.single, lessThanOrEqualTo(1024));
    });

    test('an offer blob sealed under another offer is ignored', () async {
      final ours = await OfferKeys.fromSecret(
        'notes',
        Uint8List.fromList(List.filled(32, 3)),
      );
      final theirs = await OfferKeys.fromSecret(
        'notes',
        Uint8List.fromList(List.filled(32, 4)),
      );
      final random = Random(1);
      final mine = await sealOfferBlob(
        keys: ours,
        endpoint: '10.0.0.1:1',
        random: random,
      );
      final foreign = await sealOfferBlob(
        keys: theirs,
        endpoint: '10.0.0.2:2',
        random: random,
      );
      expect(await openOfferEndpoints(keys: ours, blobs: [foreign, mine]), [
        '10.0.0.1:1',
      ]);
    });

    test('a party without the offer secret is refused', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final real = await qr.future;
      final otherSecret = b64u(Uint8List.fromList(List.filled(32, 7)));
      final forged = real.replaceFirst(RegExp(r'&s=[^&]*'), '&s=$otherSecret');
      await expectLater(
        a.sync.addDevice(forged, confirmDigits: (_) => true),
        throwsA(isA<KodsyncException>()),
      );
      expect(b.sync.pool, isNull);

      final member = a.sync.addDevice(
        real,
        confirmDigits: (d) {
          shown.complete(d);
          return true;
        },
      );
      expect(await member, isTrue);
      expect(await joiner, isNotNull);
    });

    test('a QR naming another certificate fingerprint is refused', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final real = await qr.future;
      // The member pins the QR's fingerprint, so a swapped one never matches.
      final otherKey = b64u(Uint8List.fromList(List.filled(48, 7)));
      final forged = real.replaceFirst(RegExp(r'&f=[^&]*'), '&f=$otherKey');
      await expectLater(
        a.sync.addDevice(forged, confirmDigits: (_) => true),
        throwsA(isA<KodsyncException>()),
      );
      expect(b.sync.pool, isNull);

      final member = a.sync.addDevice(
        real,
        confirmDigits: (d) {
          shown.complete(d);
          return true;
        },
      );
      expect(await member, isTrue);
      expect(await joiner, isNotNull);
    });

    test('a member sends a joiner no other member\'s wraps, after a '
        'rotation', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final bJoined = _pair(a, b, _store());
      expect(await bJoined.joiner, isNotNull);
      expect(await bJoined.member, isTrue);
      final c = await TestDevice.create(env, 'C', sleep: (_) async {});
      final cJoined = _pair(a, c, _store());
      expect(await cJoined.joiner, isNotNull);
      expect(await cJoined.member, isTrue);
      // Removing C rotates the epoch: the wraps of epoch 2 go to A and B.
      await a.sync.removeDevice(c.sync.device.id);
      expect((await a.sync.status()).currentEpoch, 2);

      final serve = await a.sync.servePeers(
        adapter: a.adapter,
        host: '127.0.0.1',
      );
      try {
        final dialed = await dialPeer(
          '127.0.0.1',
          int.parse(serve.endpoint.split(':').last),
        );
        final session = await b.sync.openPeerSession(
          dialed,
          initiator: true,
          expectPeer: a.sync.device.id,
        );
        final paths = <String>[];
        await session.receive();
        await session.send(Uint8List.fromList([0x00]));
        while (true) {
          final frame = await session.receive();
          if (frame.length == 1) break;
          final body = Uint8List.sublistView(frame, 1);
          final nameLen = ByteData.sublistView(body, 0, 2).getUint16(0);
          paths.add(utf8.decode(body.sublist(2, 2 + nameLen)));
        }
        await session.close();

        expect(
          paths.where((p) => p.endsWith('/${b.sync.device.id}.wrap')),
          isNotEmpty,
        );
        expect(
          paths.where((p) => p.endsWith('/${a.sync.device.id}.wrap')),
          isEmpty,
        );
      } finally {
        await serve.close();
      }
    });
  });
}
