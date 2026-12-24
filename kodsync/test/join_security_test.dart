import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/folder_pairing.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/scenarios.dart';
import 'support/member_key.dart';

/// Writes a folder offer whose hello claims [deviceId] with keys that are not
/// that device's, as an impostor copying a member's id would, and returns the
/// QR text a member would scan.
Future<String> _folderImpostor(FolderGroup g, String deviceId) async {
  final random = Random(7);
  final secret = randomBytes(random, kOfferSecretBytes);
  final keys = await OfferKeys.fromSecret('notes', secret);
  await publishFolderHello(
    folder: g.folder,
    keys: keys,
    hello: Hello(
      app: 'notes',
      device: DeviceDescriptor(
        id: deviceId,
        signPub: SignKey.fromSeed(drawSignSeed(random)).publicKey,
        boxPub: KemKey.fromSeed(drawKemSeed(random)).publicKey,
        name: 'Impostor',
        platform: 'test',
        client: 'notes/0',
        library: '0',
        protocolMin: kProtocolVersion,
        protocolMax: kProtocolVersion,
      ),
      ephPub: KemKey.fromSeed(drawKemSeed(random)).publicKey,
      poolId: null,
      poolKeyword: null,
      hasData: false,
      createdAtMs: DateTime.now().millisecondsSinceEpoch,
      commit: await offerCommit(randomBytes(random, kOfferNonceBytes)),
    ),
    random: random,
  );
  return buildQrText(app: 'notes', secret: secret);
}

void main() {
  group('a folder member answering an offer', () {
    test('refuses a hello that copies a member id with other keys', () async {
      final g = await folderGroup(2);
      final qr = await _folderImpostor(g, g.devices[1].device.id);
      final preview = await g.owner.readOffer(qr);
      await expectLater(
        g.owner.approveOffer(preview),
        throwsA(isA<ImpostorOfferException>()),
      );
      expect(
        g.folder.files.containsKey(answerPath(preview.keys.offerId)),
        isFalse,
        reason: 'no answer is written for an impostor',
      );
    });

    test('refuses a removed device that offers again', () async {
      final g = await folderGroup(2);
      final removed = g.devices[1];
      await g.owner.removeDevice(removed.device.id);
      // The removed device drops the pool and asks to join again with the
      // same keys.
      await removed.forgetPool(adapter: g.adapters[1]);
      final offer = await removed.openOffer(adapter: MemoryAdapter());
      await expectLater(
        g.owner.approveOffer(await g.owner.readOffer(offer.qrText)),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            contains('removed'),
          ),
        ),
      );
    });

    test('welcomes again a device that joined through another member before '
        'the admission', () async {
      final g = await folderGroup(2);
      final joiner = folderDevice('joiner', 9, folder: g.folder);
      await joiner.open();
      final first = await joiner.openOffer(adapter: MemoryAdapter());
      final slow = await g.owner.approveOffer(
        await g.owner.readOffer(first.qrText),
      );
      await revealOffer(g.owner, slow, joiner, first);

      final second = await joiner.openOffer(adapter: MemoryAdapter());
      final member = g.devices[1];
      final fast = await member.approveOffer(
        await member.readOffer(second.qrText),
      );
      final (welcome, digits) = await admitOffer(member, fast, joiner, second);
      await joiner.acceptWelcome(
        welcome!,
        digits: digits,
        adapter: MemoryAdapter(),
      );

      // The device is already admitted, so the stale approval welcomes it again
      // at the chain head: no second admission is appended.
      final membersBefore = (await g.owner.status()).members.length;
      await g.owner.admitDevice(slow);
      expect((await g.owner.status()).members, hasLength(membersBefore));
      expect(
        g.folder.files.keys.where(
          (k) => k.endsWith('${first.offerId}.welcome'),
        ),
        isNotEmpty,
      );
    });
  });

  test(
    'a welcome naming a protocol this build cannot run is refused',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      await revealOffer(a.sync, approval, b.sync, offer);
      await a.sync.admitDevice(approval);
      final real = await openWelcome(
        signPub: a.sync.device.signPub,
        keys: offer.keys,
        app: 'notes',
        deviceId: b.sync.device.id,
        ephemeral: offer.ephemeral,
        blob: server.offers[offer.offerId]!.files['welcome']!,
      );
      server.offers[offer.offerId]!.files['welcome'] = await sealWelcome(
        signer: await storedSignKey(a.secrets, 'notes'),
        keys: offer.keys,
        welcome: Welcome(
          app: real.app,
          server: real.server,
          poolId: real.poolId,
          protocol: kProtocolVersion + 1,
          keyword: real.keyword,
          currentEpoch: real.currentEpoch,
          epochs: real.epochs,
          deviceId: real.deviceId,
          invitedById: real.invitedById,
          invitedByName: real.invitedByName,
          invitedAtMs: real.invitedAtMs,
          chainSeq: real.chainSeq,
          chainHash: real.chainHash,
          routes: real.routes,
        ),
        newDeviceEphPub: offer.ephemeral.publicKey,
        random: Random(3),
      );
      final welcome = await b.sync.waitForWelcome(offer);
      await expectLater(
        b.sync.acceptWelcome(
          welcome!,
          digits: welcome.digits,
          adapter: b.adapter,
        ),
        throwsA(isA<IncompatibleProtocolException>()),
      );
      expect(b.sync.pool, isNull);
    },
  );

  group('a hosted offer tampered with on the server', () {
    late FakeServer server;
    late Env env;
    late TestDevice a;
    late TestDevice b;
    late JoinOffer offer;

    setUp(() async {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
      offer = await b.sync.openOffer(adapter: b.adapter);
    });

    test(
      'an answer not sealed under the offer secret reveals nothing',
      () async {
        // A server, or anyone without the QR, invents an answer.
        final forged = await sealAnswer(
          signPub: offerMemberKey.publicKey,
          keys: await OfferKeys.fromSecret('notes', Uint8List(32)),
          app: 'notes',
          poolId: a.sync.pool!.poolId,
          memberId: a.sync.device.id,
          random: Random(4),
        );
        server.offers[offer.offerId]!.files['answer'] = forged;
        await expectLater(
          b.sync.waitForWelcome(offer),
          throwsA(isA<IntegrityException>()),
        );
        expect(server.offers[offer.offerId]!.files['reveal'], isNull);
      },
    );

    test('a reveal that does not match the hello commitment shows no digits '
        'and sends no key', () async {
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      server.offers[offer.offerId]!.files['reveal'] = await sealReveal(
        keys: offer.keys,
        app: 'notes',
        nonce: Uint8List(kOfferNonceBytes),
        random: Random(5),
      );
      await expectLater(
        a.sync.confirmationDigits(approval),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(a.sync.admitDevice(approval), throwsStateError);
      expect(server.offers[offer.offerId]!.files['welcome'], isNull);
    });

    test('an answer swapped after the reveal changes the digits', () async {
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final shownByJoiner = await revealOffer(a.sync, approval, b.sync, offer);
      expect(shownByJoiner, offer.digits);
      // A relay that holds the secret answers in the member's place: the
      // digits the joiner computed from it differ from the member's.
      final relayAnswer = await sealAnswer(
        signPub: offerMemberKey.publicKey,
        keys: offer.keys,
        app: 'notes',
        poolId: a.sync.pool!.poolId,
        memberId: a.sync.device.id,
        random: Random(6),
      );
      expect(
        await offerDigits(
          keys: offer.keys,
          hello: offer.helloBlob,
          answer: relayAnswer,
          nonce: offer.nonce,
        ),
        isNot(shownByJoiner),
      );
    });
  });

  group('a folder welcome read before its admission entry', () {
    /// Admits a joiner whose own [sleep] runs between its folder reads, then
    /// takes the owner's admission segment out of the folder, as a provider
    /// that shows the welcome before the segment would.
    Future<
      ({
        Kodsync joiner,
        IncomingWelcome welcome,
        String path,
        Uint8List bytes,
        FolderGroup g,
      })
    >
    admittedWithoutSegment(Future<void> Function(Duration) sleep) async {
      final g = await folderGroup(1);
      // Each wait between reads moves a fake clock on, so the wait for an
      // admission ends at its deadline without a real one.
      var now = DateTime.now();
      final joiner = folderDevice(
        'joiner',
        9,
        folder: g.folder,
        clock: () => now,
        sleep: (d) {
          now = now.add(d);
          return sleep(d);
        },
      );
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      final ownerFeed = 'feeds/${g.owner.device.id}/';
      final before = g.folder.files.keys.where((k) => k.startsWith(ownerFeed));
      final known = before.toSet();
      final (welcome, _) = await admitOffer(g.owner, approval, joiner, offer);
      final path = g.folder.files.keys.singleWhere(
        (k) => k.startsWith(ownerFeed) && !known.contains(k),
      );
      final bytes = g.folder.files.remove(path)!;
      return (
        joiner: joiner,
        welcome: welcome!,
        path: path,
        bytes: bytes,
        g: g,
      );
    }

    test('is refused when the admission never appears', () async {
      final r = await admittedWithoutSegment((_) async {});
      await expectLater(
        r.joiner.acceptWelcome(
          r.welcome,
          digits: r.welcome.digits,
          adapter: MemoryAdapter(),
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(r.joiner.pool, isNull);
    });

    test('is accepted once the admission appears after many reads', () async {
      late ({
        Kodsync joiner,
        IncomingWelcome welcome,
        String path,
        Uint8List bytes,
        FolderGroup g,
      })
      r;
      var waits = 0;
      r = await admittedWithoutSegment((_) async {
        // The provider catches up after the joiner waited past the five reads
        // the joiner used to make before it refused.
        if (++waits == 7) r.g.folder.files[r.path] = r.bytes;
      });
      await r.joiner.acceptWelcome(
        r.welcome,
        digits: r.welcome.digits,
        adapter: MemoryAdapter(),
      );
      expect(r.joiner.pool?.poolId, r.g.owner.pool!.poolId);
    });
  });

  group('the new device', () {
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

    test(
      'refuses a welcome from a member other than the one that answered',
      () async {
        final offer = await b.sync.openOffer(adapter: b.adapter);
        final approval = await a.sync.approveOffer(
          await a.sync.readOffer(offer.qrText),
        );
        await revealOffer(a.sync, approval, b.sync, offer);
        await a.sync.admitDevice(approval);
        // Another holder of the QR swaps in a welcome naming another inviter.
        final real = await openWelcome(
          signPub: a.sync.device.signPub,
          keys: offer.keys,
          app: 'notes',
          deviceId: b.sync.device.id,
          ephemeral: offer.ephemeral,
          blob: server.offers[offer.offerId]!.files['welcome']!,
        );
        server.offers[offer.offerId]!.files['welcome'] = await sealWelcome(
          signer: await storedSignKey(a.secrets, 'notes'),
          keys: offer.keys,
          welcome: Welcome(
            app: real.app,
            server: real.server,
            poolId: real.poolId,
            protocol: real.protocol,
            keyword: real.keyword,
            currentEpoch: real.currentEpoch,
            epochs: real.epochs,
            deviceId: real.deviceId,
            invitedById: 'SOMEONEELSEAAAAAAAAAAA',
            invitedByName: real.invitedByName,
            invitedAtMs: real.invitedAtMs,
            chainSeq: real.chainSeq,
            chainHash: real.chainHash,
            routes: real.routes,
          ),
          newDeviceEphPub: offer.ephemeral.publicKey,
          random: Random(8),
        );
        await expectLater(
          b.sync.waitForWelcome(offer),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('joins nothing when the person refuses the digits on it, even after a '
        'member sent its keys', () async {
      Future<void>? member;
      final joined = await b.sync.joinPool(
        adapter: b.adapter,
        // Whoever answered, here a member that admits without waiting, sends
        // the keys; the person on the new device says the digits differ.
        showQr: (text) {
          member = () async {
            final approval = await a.sync.approveOffer(
              await a.sync.readOffer(text),
            );
            await a.sync.confirmationDigits(approval);
            await a.sync.admitDevice(approval);
          }();
        },
        // The person says the digits differ only once the member has sent
        // the keys, so the welcome is there to take.
        confirmDigits: (_) async {
          await member;
          return false;
        },
      );
      expect(joined, isNull);
      expect(b.sync.pool, isNull);
    });
  });

  test(
    'a folder admission is refused once the new device withdrew its offer',
    () async {
      final g = await folderGroup(1);
      final joiner = folderDevice('joiner', 9, folder: g.folder);
      await joiner.open();
      final offer = await joiner.openOffer(adapter: MemoryAdapter());
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      await revealOffer(g.owner, approval, joiner, offer);
      await joiner.cancelOffer(offer);
      final segments = g.folder.files.keys.where((k) => k.startsWith('feeds/'));
      final before = segments.toSet();
      await expectLater(
        g.owner.admitDevice(approval),
        throwsA(isA<OfferExpiredException>()),
      );
      expect(
        g.folder.files.keys.where((k) => k.startsWith('feeds/')).toSet(),
        before,
        reason: 'no admission is written for an offer that ended',
      );
    },
  );

  group('a welcome bound to the member that answered', () {
    late FakeServer server;
    late TestDevice a;
    late TestDevice b;
    late JoinOffer offer;
    late Map<String, Uint8List> files;

    setUp(() async {
      server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
      offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      await revealOffer(a.sync, approval, b.sync, offer);
      await a.sync.admitDevice(approval);
      files = server.offers[offer.offerId]!.files;
    });

    Future<Welcome> welcomeOf(Uint8List blob) => openWelcome(
      keys: offer.keys,
      app: 'notes',
      deviceId: b.sync.device.id,
      ephemeral: offer.ephemeral,
      signPub: a.sync.device.signPub,
      blob: blob,
    );

    test('a welcome another key signed is refused, the member\'s own is '
        'accepted', () async {
      final real = files['welcome']!;
      final welcome = await welcomeOf(real);
      // A holder of the QR writes a welcome for the same pool, signed by a key
      // of its own.
      final forger = SignKey.fromSeed(randomBytes(Random(9), kSignSeedBytes));
      files['welcome'] = await sealWelcome(
        keys: offer.keys,
        welcome: welcome,
        newDeviceEphPub: offer.ephemeral.publicKey,
        signer: forger,
        random: Random(3),
      );
      await expectLater(
        b.sync.waitForWelcome(offer),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('not signed by the member that answered'),
          ),
        ),
      );
      expect(b.sync.pool, isNull);

      files['welcome'] = real;
      final accepted = await b.sync.waitForWelcome(offer);
      await b.sync.acceptWelcome(
        accepted!,
        digits: accepted.digits,
        adapter: b.adapter,
      );
      expect(b.sync.pool, isNotNull);
    });

    test('a welcome whose signing key the chain does not list for the inviter '
        'is refused', () async {
      final incoming = await b.sync.waitForWelcome(offer);
      final otherKey = SignKey.fromSeed(randomBytes(Random(9), kSignSeedBytes))
          .publicKey;
      await expectLater(
        b.sync.acceptWelcome(
          IncomingWelcome(
            welcome: incoming!.welcome,
            replacesPoolKeyword: incoming.replacesPoolKeyword,
            compatibility: incoming.compatibility,
            digits: incoming.digits,
            invitedBySignPub: otherKey,
            open: incoming.open,
            routes: incoming.routes,
            standIns: incoming.standIns,
          ),
          digits: incoming.digits,
          adapter: b.adapter,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(b.sync.pool, isNull);
    });
  });
}
