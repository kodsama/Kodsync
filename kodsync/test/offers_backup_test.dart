import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'support/member_key.dart';

Uint8List bytes(int n, [int start = 0]) =>
    Uint8List.fromList([for (var i = 0; i < n; i++) (start + i * 3) & 0xff]);

void main() {
  const app = 'notes';
  final random = Random(11);

  group('offers', () {
    late OfferKeys keys;
    late OfferKeys wrongKeys;
    late Hello hello;
    late KemKey newDevice;

    setUp(() async {
      keys = await OfferKeys.fromSecret(app, bytes(32, 1));
      wrongKeys = await OfferKeys.fromSecret(app, bytes(32, 2));
      newDevice = KemKey.fromSeed(bytes(64, 40));
      hello = Hello(
        app: app,
        device: DeviceDescriptor(
          id: 'newdevice000000000000A',
          signPub: bytes(kSignPubBytes, 1),
          boxPub: bytes(kKemPubBytes, 2),
          name: 'Pixel',
          platform: 'android',
          client: 'notes/1.0.0',
          library: '1.0.0',
          protocolMin: 1,
          protocolMax: 1,
        ),
        ephPub: newDevice.publicKey,
        poolId: 'ABCDEFGH23456789',
        poolKeyword: 'cake walk',
        hasData: true,
        createdAtMs: 1,
        commit: Uint8List(kHashBytes),
      );
    });

    test('offer ids come from the app and the secret', () async {
      expect(keys.offerId, hasLength(22));
      final other = await OfferKeys.fromSecret('photos', bytes(32, 1));
      expect(other.offerId, isNot(keys.offerId));
    });

    test(
      'confirmation digits match the pinned vector and follow both blobs',
      () async {
        // Reference: Python HKDF-SHA512 over the same inputs, with the nonce
        // bytes 200..231 (not a fixed nonce, so the digits follow it).
        final k = await OfferKeys.fromSecret(
          app,
          Uint8List.fromList(List.generate(32, (i) => i)),
        );
        final answer = Uint8List.fromList([
          for (var i = 100; i < 300; i++) i & 0xff,
        ]);
        expect(
          await offerDigits(
            keys: k,
            hello: Uint8List.fromList(List.generate(200, (i) => i)),
            answer: answer,
            nonce: Uint8List.fromList(
              List.generate(32, (i) => (200 + i) & 0xff),
            ),
          ),
          '798 532',
        );
        expect(
          await offerDigits(
            keys: k,
            hello: Uint8List.fromList(List.generate(201, (i) => i)),
            answer: answer,
            nonce: Uint8List.fromList(
              List.generate(32, (i) => (200 + i) & 0xff),
            ),
          ),
          isNot('798 532'),
        );
        expect(
          await offerDigits(
            keys: k,
            hello: Uint8List.fromList(List.generate(200, (i) => i)),
            answer: Uint8List.fromList(List.generate(200, (i) => i)),
            nonce: Uint8List.fromList(
              List.generate(32, (i) => (200 + i) & 0xff),
            ),
          ),
          isNot('798 532'),
        );
      },
    );

    test('a reveal opens only against the commitment in the hello', () async {
      final nonce = Uint8List.fromList(List.generate(32, (i) => 7 + i));
      final commit = await offerCommit(nonce);
      final blob = await sealReveal(
        keys: keys,
        app: app,
        nonce: nonce,
        random: random,
      );
      expect(
        await openReveal(keys: keys, app: app, blob: blob, commit: commit),
        nonce,
      );
      final other = await offerCommit(bytes(32, 9));
      await expectLater(
        openReveal(keys: keys, app: app, blob: blob, commit: other),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        openReveal(keys: wrongKeys, app: app, blob: blob, commit: commit),
        throwsA(isA<IntegrityException>()),
        reason: 'a reveal sealed under another secret',
      );
    });

    test('hello round trips', () async {
      final blob = await sealHello(keys: keys, hello: hello, random: random);
      final h = await openHello(keys: keys, app: app, blob: blob);
      expect(h.device.name, 'Pixel');
      expect(h.poolKeyword, 'cake walk');
      expect(h.hasData, isTrue);
      expect(h.ephPub, newDevice.publicKey);
      expect(h.device.protocolMax, 1);
    });

    test('a hello whose keys are not the raw key sizes is refused', () async {
      Hello sized({Uint8List? sign, Uint8List? eph}) => Hello(
        app: app,
        device: DeviceDescriptor(
          id: hello.device.id,
          signPub: sign ?? hello.device.signPub,
          boxPub: hello.device.boxPub,
          name: 'Old',
          platform: 'android',
          client: 'notes/0.9.0',
          library: '0.9.0',
          protocolMin: 1,
          protocolMax: 1,
        ),
        ephPub: eph ?? hello.ephPub,
        poolId: null,
        poolKeyword: null,
        hasData: false,
        createdAtMs: 1,
        commit: Uint8List(kHashBytes),
      );
      for (final h in [sized(sign: bytes(32)), sized(eph: bytes(32))]) {
        final blob = await sealHello(keys: keys, hello: h, random: random);
        await expectLater(
          openHello(keys: keys, app: app, blob: blob),
          throwsFormatException,
        );
      }
    });

    test('hello with no pool round trips as null', () async {
      final none = Hello(
        app: app,
        device: hello.device,
        ephPub: hello.ephPub,
        poolId: null,
        poolKeyword: null,
        hasData: false,
        createdAtMs: 2,
        commit: Uint8List(kHashBytes),
      );
      final blob = await sealHello(keys: keys, hello: none, random: random);
      expect(
        (await openHello(keys: keys, app: app, blob: blob)).poolId,
        isNull,
      );
    });

    test(
      'hello does not open with a wrong secret, app or changed byte',
      () async {
        final blob = await sealHello(keys: keys, hello: hello, random: random);
        await expectLater(
          openHello(keys: wrongKeys, app: app, blob: blob),
          throwsA(isA<IntegrityException>()),
        );
        await expectLater(
          openHello(keys: keys, app: 'photos', blob: blob),
          throwsA(isA<IntegrityException>()),
        );
        final t = Uint8List.fromList(blob)..[40] ^= 1;
        await expectLater(
          openHello(keys: keys, app: app, blob: t),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    Welcome welcome({
      String device = 'newdevice000000000000A',
      Uint8List? chainHash,
    }) => Welcome(
      app: app,
      server: 'https://sync.example.com',
      poolId: 'ABCDEFGH23456789',
      protocol: 1,
      keyword: 'amber butterfly',
      currentEpoch: 2,
      epochs: {
        1: EpochKey(
          naming: Uint8List(64),
          epoch: 1,
          key: bytes(64, 5),
          auth: Uint8List(64),
        ),
        2: EpochKey(
          naming: Uint8List(64),
          epoch: 2,
          key: bytes(64, 9),
          auth: bytes(64, 11),
        ),
      },
      deviceId: device,
      invitedById: 'inviter',
      invitedByName: "Alex's phone",
      invitedAtMs: 99,
      chainSeq: 4,
      chainHash: chainHash ?? bytes(64, 13),
      routes: const [PoolRoute.peers()],
    );

    Future<Welcome> openWith({
      required Uint8List blob,
      OfferKeys? k,
      String device = 'newdevice000000000000A',
      String forApp = app,
    }) => openWelcome(
      signPub: offerMemberKey.publicKey,
      keys: k ?? keys,
      app: forApp,
      deviceId: device,
      ephemeral: newDevice,
      blob: blob,
    );

    test('welcome round trips', () async {
      final blob = await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: welcome(),
        newDeviceEphPub: newDevice.publicKey,
        random: random,
      );
      final w = await openWith(blob: blob);
      expect(w.keyword, 'amber butterfly');
      expect(w.epochs.keys, [1, 2]);
      expect(w.epochs[2]!.key, bytes(64, 9));
      expect(w.epochs[2]!.auth, bytes(64, 11));
      expect(w.chainSeq, 4);
      expect(w.chainHash, bytes(64, 13));
      expect(w.invitedByName, "Alex's phone");
    });

    test('a welcome whose chain hash is not a chain hash is refused', () async {
      final blob = await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: welcome(chainHash: bytes(10, 13)),
        newDeviceEphPub: newDevice.publicKey,
        random: random,
      );
      await expectLater(
        openWith(blob: blob),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('welcome fails with a wrong code or a changed byte', () async {
      final blob = await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: welcome(),
        newDeviceEphPub: newDevice.publicKey,
        random: random,
      );
      await expectLater(
        openWith(blob: blob, k: wrongKeys),
        throwsA(isA<IntegrityException>()),
      );
      for (final i in [0, 31, 40, blob.length - 1]) {
        final t = Uint8List.fromList(blob)..[i] ^= 1;
        await expectLater(
          openWith(blob: t),
          throwsA(isA<IntegrityException>()),
          reason: 'byte $i',
        );
      }
    });

    test('a welcome for another device id is rejected', () async {
      final blob = await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: welcome(device: 'someoneelse0000000000'),
        newDeviceEphPub: newDevice.publicKey,
        random: random,
      );
      await expectLater(
        openWith(blob: blob),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'a welcome re-sealed without the offer secret does not open',
      () async {
        final attacker = KemKey.fromSeed(bytes(64, 88));
        final forged = await sealWelcome(
          signer: offerMemberKey,
          keys: wrongKeys,
          welcome: welcome(),
          newDeviceEphPub: attacker.publicKey,
          random: random,
        );
        await expectLater(
          openWith(blob: forged),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('a welcome moved to another app or offer does not open', () async {
      final blob = await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: welcome(),
        newDeviceEphPub: newDevice.publicKey,
        random: random,
      );
      await expectLater(
        openWith(blob: blob, forApp: 'photos'),
        throwsA(isA<IntegrityException>()),
      );
      final otherOffer = await OfferKeys.fromSecret(app, bytes(32, 3));
      await expectLater(
        openWith(blob: blob, k: otherOffer),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a welcome sealed to another key does not open', () async {
      final other = KemKey.fromSeed(bytes(64, 77));
      final blob = await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: welcome(),
        newDeviceEphPub: other.publicKey,
        random: random,
      );
      await expectLater(
        openWith(blob: blob),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('backup', () {
    const header = BackupHeader(
      protocol: 1,
      library: '1.0.0',
      app: app,
      client: 'notes/2.3.1',
      schema: 7,
      createdAtMs: 1700000000000,
      device: 'dev',
      poolId: 'ABCDEFGH23456789',
      poolKeyword: 'cake walk',
    );

    test('words round trip through a sealed backup', () async {
      final key = await BackupKey.generate(random: random);
      expect(key.words!.split(' '), hasLength(24));
      final body = Uint8List.fromList(List.filled(5000, 65));
      final sealed = await SyncBackup.seal(
        body: body,
        key: key,
        header: header,
        random: random,
      );
      expect(sealed.length, lessThan(1000));
      final again = await BackupKey.fromWords(key.words!.toUpperCase());
      expect(await SyncBackup.open(sealed, again), body);
    });

    test('disposing a key made from words wipes its key bytes', () async {
      final key = await BackupKey.generate(random: random);
      final material = key.material;
      expect(material.any((b) => b != 0), isTrue);
      key.dispose();
      expect(material.every((b) => b == 0), isTrue);
    });

    test('a disposed key cannot seal or open a backup', () async {
      final key = BackupKey.fromBytes(bytes(64, 3));
      final sealed = await SyncBackup.seal(
        body: bytes(10),
        key: key,
        header: header,
        random: random,
      );
      key.dispose();
      expect(() => key.material, throwsStateError);
      await expectLater(
        SyncBackup.open(sealed, key),
        throwsA(isA<StateError>()),
      );
    });

    test('a byte key does not open a sealed backup made from words', () async {
      final key = await BackupKey.generate(random: random);
      final sealed = await SyncBackup.seal(
        body: bytes(10),
        key: key,
        header: header,
        random: random,
      );
      await expectLater(
        SyncBackup.open(sealed, BackupKey.fromBytes(bytes(64))),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('an uncompressible body and a 64 byte key work', () async {
      final key = BackupKey.fromBytes(bytes(64, 1));
      final body = Uint8List.fromList(
        List.generate(100, (i) => (i * 167 + 13) % 251),
      );
      final sealed = await SyncBackup.seal(
        body: body,
        key: key,
        header: header,
      );
      expect(await SyncBackup.open(sealed, key), body);
      expect(key.words, isNull);
    });

    test('the header reads without a key', () async {
      final key = await BackupKey.generate(random: random);
      final sealed = await SyncBackup.seal(
        body: bytes(10),
        key: key,
        header: header,
      );
      final h = SyncBackup.readHeader(sealed);
      expect(h.format, 2);
      expect(h.protocol, 1);
      expect(h.library, '1.0.0');
      expect(h.app, app);
      expect(h.client, 'notes/2.3.1');
      expect(h.schema, 7);
      expect(h.createdAtMs, 1700000000000);
      expect(h.poolId, 'ABCDEFGH23456789');
      expect(h.poolKeyword, 'cake walk');
      expect(h.device, 'dev');
    });

    test('wrong words fail', () async {
      final key = await BackupKey.generate(random: random);
      final other = await BackupKey.generate(random: random);
      final sealed = await SyncBackup.seal(
        body: bytes(10),
        key: key,
        header: header,
      );
      await expectLater(
        SyncBackup.open(sealed, other),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('changing any byte of the header or body fails', () async {
      final key = await BackupKey.generate(random: random);
      final sealed = await SyncBackup.seal(
        body: bytes(10),
        key: key,
        header: header,
      );
      for (var i = 0; i < sealed.length; i++) {
        final t = Uint8List.fromList(sealed)..[i] ^= 1;
        await expectLater(
          Future<void>.sync(() async => SyncBackup.open(t, key)),
          throwsA(anyOf(isA<IntegrityException>(), isA<FormatException>())),
          reason: 'byte $i',
        );
      }
    });

    test('a body past the inflated cap is refused at seal, not at open', () async {
      final key = await BackupKey.generate(random: random);
      // Zeros deflate to almost nothing, so only the body size can refuse this.
      await expectLater(
        SyncBackup.seal(
          body: Uint8List(256 * 1024 * 1024 + 1),
          key: key,
          header: header,
        ),
        throwsArgumentError,
      );
    });

    test('bad words and non-backups are rejected', () async {
      await expectLater(
        BackupKey.fromWords('abandon about'),
        throwsFormatException,
      );
      expect(() => SyncBackup.readHeader(bytes(40)), throwsFormatException);
      expect(() => BackupKey.fromBytes(bytes(32)), throwsArgumentError);
    });
  });
}
