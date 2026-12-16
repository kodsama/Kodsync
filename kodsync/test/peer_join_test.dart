import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/src/folder_pairing.dart' show kInviteWindow;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart' show ClockFolderStore, TestClock;
import 'support/scenarios.dart';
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

/// Starts a join by [b] and an add by [a] over loopback. [typed] replaces the
/// digits the new device reads back, to model a wrong answer.
({Future<PoolMembership?> joiner, Future<bool> member}) _pair(
  TestDevice a,
  TestDevice b,
  DirectoryStore storeB, {
  String? typed,
}) {
  final qr = Completer<String>();
  final shown = Completer<String>();
  final joiner = b.sync.joinPool(
    adapter: b.adapter,
    showQr: (text) => qr.complete(text),
    askDigits: () async => typed ?? shown.future,
    folder: _folder(storeB),
    peerHost: '127.0.0.1',
  );
  final member = qr.future.then(
    (text) => a.sync.addDevice(text, showDigits: (d) => shown.complete(d)),
  );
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

    test('a wrong digit leaves the new device out of the pool', () async {
      final b = await TestDevice.create(env, 'B', sleep: (_) async {});
      final storeB = _store();
      final pair = _pair(a, b, storeB, typed: '000 000');
      await expectLater(pair.joiner, throwsA(isA<DigitsMismatchException>()));
      await pair.member.then((_) {}, onError: (_) {});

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

        final pair = _pair(owner, b, _store(), typed: '000 000');
        await expectLater(pair.joiner, throwsA(isA<DigitsMismatchException>()));
        await pair.member.then((_) {}, onError: (_) {});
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
          askDigits: () => shown.future,
          folder: _folder(_store()),
          peerHost: '127.0.0.1',
        );
        // Port 1 is closed, so the QR's only endpoint cannot be dialed.
        final text = (await qr.future).replaceFirst(
          RegExp(r'&e=[^&]*'),
          '&e=127.0.0.1:1',
        );
        expect(
          await a.sync.addDevice(text, showDigits: (d) => shown.complete(d)),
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
        askDigits: () => shown.future,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final text = await qr.future;
      final keys = await OfferKeys.fromSecret(
        'notes',
        parseQrText(text, expectedApp: 'notes').secret,
      );
      expect(
        await a.sync.addDevice(text, showDigits: (d) => shown.complete(d)),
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
        askDigits: () => shown.future,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final real = await qr.future;
      final otherSecret = b64u(Uint8List.fromList(List.filled(32, 7)));
      final forged = real.replaceFirst(RegExp(r'&s=[^&]*'), '&s=$otherSecret');
      await expectLater(
        a.sync.addDevice(forged, showDigits: (_) {}),
        throwsA(isA<KodsyncException>()),
      );
      expect(b.sync.pool, isNull);

      final member = a.sync.addDevice(
        real,
        showDigits: (d) => shown.complete(d),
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
        askDigits: () => shown.future,
        folder: _folder(_store()),
        peerHost: '127.0.0.1',
      );
      final real = await qr.future;
      // The member pins the QR's fingerprint, so a swapped one never matches.
      final otherKey = b64u(Uint8List.fromList(List.filled(48, 7)));
      final forged = real.replaceFirst(RegExp(r'&f=[^&]*'), '&f=$otherKey');
      await expectLater(
        a.sync.addDevice(forged, showDigits: (_) {}),
        throwsA(isA<KodsyncException>()),
      );
      expect(b.sync.pool, isNull);

      final member = a.sync.addDevice(
        real,
        showDigits: (d) => shown.complete(d),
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
