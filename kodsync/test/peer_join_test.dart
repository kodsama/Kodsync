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
import 'package:kodsync/src/crypto.dart' show KemKey, drawKemSeed;
import 'package:kodsync/src/members.dart' show DeviceDescriptor;
import 'package:kodsync/src/folder_pairing.dart'
    show answerPath, helloPath, kInviteWindow, revealPath, welcomePath;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/member_key.dart';

import 'support/folder_group.dart' show ClockFolderStore, TestClock;
import 'support/scenarios.dart';
import 'support/admit.dart';
import 'support/memory_feed_archive.dart';
import 'support/pool_layout.dart';

import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;

/// Polling loops yield to the event loop so the two devices interleave.
Future<void> _yield(Duration _) => Future<void>.delayed(Duration.zero);

DirectoryStore _store() {
  final dir = Directory.systemTemp.createTempSync('kodsync-join-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return DirectoryStore(dir.path);
}

FolderMode _folder(FolderStore store) =>
    FolderMode(store: store, archive: MemoryFeedArchive());

/// A device that keeps peer pools in [store] and listens on loopback.
Future<TestDevice> _peer(
  Env env,
  String name, {
  FolderStore? store,
  Future<void> Function(Duration) sleep = _yield,
  DateTime Function()? clock,
}) => TestDevice.create(
  env,
  name,
  sleep: sleep,
  clock: clock,
  deviceFolder: _folder(store ?? _store()),
  peerHosts: const ['127.0.0.1'],
);

/// Starts a join by [b] and an add by [a] over loopback. The person on [a]
/// confirms the digits unless [refuse] is set; a refusal sends nothing, and
/// [b] then stops waiting.
({Future<PoolMembership?> joiner, Future<bool> member}) _pair(
  TestDevice a,
  TestDevice b, {
  bool refuse = false,
  Duration confirmAfter = Duration.zero,
}) {
  final qr = Completer<String>();
  var memberDone = false;
  final joiner = b.sync.joinPool(
    adapter: b.adapter,
    showQr: (text) => qr.complete(text),
    confirmDigits: (_) => true,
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
    storeA = _store();
    a = await _peer(env, 'A', store: storeA);
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
  });

  group('a peer pool join', () {
    test('admits the new device with nothing on the server', () async {
      final b = await _peer(env, 'B');
      final pair = _pair(a, b);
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
      'a member without loopback refuses a joiner that offers only loopback',
      () async {
        final member = await TestDevice.create(
          env,
          'M',
          deviceFolder: _folder(_store()),
          loopbackPeers: false,
        );
        await member.sync.createPool(routes: const [PoolRoute.peers()]);
        final b = await _peer(env, 'B');
        final qr = Completer<String>();
        var gaveUp = false;
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: qr.complete,
          confirmDigits: (_) => true,
          cancelled: () => gaveUp,
        );
        final added = qr.future.then(
          (text) =>
              member.sync.addDevice(text, confirmDigits: (_) async => true),
        );
        await expectLater(added, throwsA(isA<DeviceUnreachableException>()));
        gaveUp = true;
        expect(await joiner, isNull);
      },
    );

    test(
      'an offer that ends as its handshake is admitted serves no session',
      () async {
        final admitted = Completer<void>();
        final gate = Completer<void>();
        var gaveUp = false;
        final b = await TestDevice.create(
          env,
          'B',
          sleep: _yield,
          deviceFolder: _folder(_store()),
          peerHosts: const ['127.0.0.1'],
          offerAdmitted: () async {
            admitted.complete();
            await gate.future;
          },
        );
        final qr = Completer<String>();
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: qr.complete,
          confirmDigits: (_) => true,
          cancelled: () => gaveUp,
        );
        final added = qr.future.then(
          (text) => a.sync.addDevice(text, confirmDigits: (_) async => true),
        );
        await admitted.future;
        gaveUp = true;
        final ended = b.sync.resetDevice();
        gate.complete();
        await ended;
        await expectLater(added, throwsA(isA<KodsyncException>()));
        expect(await joiner, isNull);
      },
    );

    test(
      'a person slower than one network read still completes the join',
      () async {
        final b = await _peer(env, 'B');
        final pair = _pair(
          a,
          b,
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
        final storeB = _store();
        final b = await _peer(env, 'B', store: storeB);
        final offer = await b.sync.openOffer(adapter: b.adapter);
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
      final b = await _peer(env, 'B');
      final offer = await b.sync.openOffer(adapter: b.adapter);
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
      final c = await _peer(env, 'C');
      await c.sync.createPool(routes: const [PoolRoute.peers()]);
      await expectLater(
        c.sync.readOffer(offer.qrText),
        throwsA(isA<KodsyncException>()),
      );
    });

    test('the snapshot reaches the device folder only once the welcome is '
        'accepted, so a cancel leaves none of it', () async {
      final storeB = _store();
      final b = await _peer(env, 'B', store: storeB);
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final (welcome, _) = await admitOffer(a.sync, approval, b.sync, offer);
      expect(welcome, isNotNull);
      final feeds = poolPath(a.sync.pool!.poolId, 'feeds');
      expect(await storeB.list(feeds), isEmpty);
      await b.sync.cancelOffer(offer);
      expect(await storeB.list(feeds), isEmpty);
    });

    test('a welcome the new device dropped is recovered by a new offer from '
        'that device', () async {
      final b = await _peer(env, 'B');
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      await revealOffer(a.sync, approval, b.sync, offer);
      // The session drops before the welcome arrives: the device is admitted
      // in the chain but holds no keys, and its own join gives up.
      await b.sync.cancelOffer(offer);
      Object? dropped;
      try {
        await a.sync.admitDevice(approval);
      } on Object catch (e) {
        dropped = e;
      }
      expect(dropped, isNotNull, reason: 'the welcome could not be sent');
      // A retry cannot reach the device either, and says so rather than
      // returning as if the welcome had gone out.
      await expectLater(
        a.sync.admitDevice(approval),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            contains('no longer connected'),
          ),
        ),
      );

      await pairDevices(a, b);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
      final active = (await a.sync.status()).members.where(
        (m) => m.status == 'active',
      );
      expect(active, hasLength(2));
    });

    test('a welcome whose inviter key the chain does not list writes nothing '
        'into the device folder', () async {
      final storeB = _store();
      final b = await _peer(env, 'B', store: storeB);
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final (welcome, _) = await admitOffer(a.sync, approval, b.sync, offer);
      final incoming = welcome!;
      await expectLater(
        b.sync.acceptWelcome(
          IncomingWelcome(
            welcome: incoming.welcome,
            replacesPoolKeyword: incoming.replacesPoolKeyword,
            compatibility: incoming.compatibility,
            digits: incoming.digits,
            invitedBySignPub: Uint8List(incoming.invitedBySignPub.length),
            open: incoming.open,
            routes: incoming.routes,
            standIns: incoming.standIns,
          ),
          digits: incoming.digits,
          adapter: b.adapter,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(await storeB.list('pools'), isEmpty);
      expect(b.sync.pool, isNull);
    });

    test('a hello that copies a member\'s keys gets a re-welcome only that '
        'member\'s box key opens', () async {
      final b = await _peer(env, 'B');
      final pair = _pair(a, b);
      expect(await pair.joiner, isNotNull);
      expect(await pair.member, isTrue);
      final member = b.sync.device;

      // An impostor posts a hello naming the member and carrying its public
      // keys, which the chain holds in the open. It has only its own one-time
      // key and the offer secret.
      final random = Random(17);
      final secret = randomBytes(random, kOfferSecretBytes);
      final keys = await OfferKeys.fromSecret('notes', secret);
      final eph = KemKey.fromSeed(drawKemSeed(random));
      final nonce = randomBytes(random, kOfferNonceBytes);
      final hello = Hello(
        app: 'notes',
        device: DeviceDescriptor(
          id: member.id,
          signPub: member.signPub,
          boxPub: member.boxPub,
          name: 'Copy',
          platform: 'test',
          client: 'notes/0',
          library: '0',
          protocolMin: kProtocolVersion,
          protocolMax: kProtocolVersion,
        ),
        ephPub: eph.publicKey,
        poolId: null,
        poolKeyword: null,
        hasData: false,
        createdAtMs: DateTime.now().millisecondsSinceEpoch,
        commit: await offerCommit(nonce),
      );
      final poolId = a.sync.pool!.poolId;
      await storeA.writeOnce(
        poolPath(poolId, helloPath(keys.offerId)),
        await sealHello(keys: keys, hello: hello, random: random),
      );
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(
          buildQrText(app: 'notes', secret: secret, defaultServer: env.server),
        ),
      );
      await storeA.writeOnce(
        poolPath(poolId, revealPath(keys.offerId)),
        await sealReveal(
          keys: keys,
          app: 'notes',
          nonce: nonce,
          random: random,
        ),
      );
      await a.sync.confirmationDigits(approval);
      await a.sync.admitDevice(approval);

      final blob = await storeA.read(
        poolPath(poolId, welcomePath(keys.offerId)),
      );
      expect(blob, isNotNull, reason: 'the re-welcome was written');
      await expectLater(
        openWelcome(
          signPub: offerMemberKey.publicKey,
          keys: keys,
          app: 'notes',
          deviceId: member.id,
          ephemeral: eph,
          blob: blob!,
        ),
        throwsA(isA<IntegrityException>()),
      );
      // No new member: the re-welcome adds no chain entry.
      expect((await a.sync.status()).members, hasLength(2));
    });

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
        deviceFolder: _folder(_store()),
        peerHosts: const ['127.0.0.1'],
      );
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final endpoint = parseQrText(
        offer.qrText,
        expectedApp: 'notes',
      ).endpoints.single;
      final port = int.parse(endpoint.split(':').last);
      await Future<void>.delayed(const Duration(seconds: 3));
      await expectLater(
        Socket.connect('127.0.0.1', port),
        throwsA(isA<SocketException>()),
      );
    });

    test('refused digits send nothing and leave the device out', () async {
      final storeB = _store();
      final b = await _peer(env, 'B', store: storeB);
      final pair = _pair(a, b, refuse: true);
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
        final owner = await _peer(
          env,
          'O',
          store: ownerStore,
          clock: clock.call,
          sleep: _yield,
        );
        await owner.sync.createPool(routes: const [PoolRoute.peers()]);
        final b = await _peer(env, 'B', sleep: _yield);

        // Admitted after the digits, but the new device never accepts.
        final offer = await b.sync.openOffer(adapter: b.adapter);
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
        final b = await _peer(env, 'B');
        final qr = Completer<String>();
        final shown = Completer<String>();
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: (text) => qr.complete(text),
          confirmDigits: (_) => true,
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
      final b = await _peer(env, 'B');
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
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
      // The offer's blob, and the new member's own presence from its first
      // sync: sealed blobs under topics the server cannot link to the pool.
      final sizes = fake.presenceSizes[b64u(keys.peerTopic)]!;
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
        endpoints: ['10.0.0.1:1'],
        random: random,
      );
      final foreign = await sealOfferBlob(
        keys: theirs,
        endpoints: ['10.0.0.2:2'],
        random: random,
      );
      expect(await openOfferEndpoints(keys: ours, blobs: [foreign, mine]), [
        '10.0.0.1:1',
      ]);
    });

    test('a party without the offer secret is refused', () async {
      final b = await _peer(env, 'B');
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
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
      final b = await _peer(env, 'B');
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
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
      final b = await _peer(env, 'B');
      final bJoined = _pair(a, b);
      expect(await bJoined.joiner, isNotNull);
      expect(await bJoined.member, isTrue);
      final c = await _peer(env, 'C');
      final cJoined = _pair(a, c);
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
          allowLoopback: true,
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
