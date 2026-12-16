import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_pairing.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

const _app = 'notes';
const _pool = 'K7M2XD4RTPV9QW3H';

class _Folder implements FolderStore {
  final Map<String, Uint8List> files = {};

  @override
  Future<List<String>> list(String dir) async => const [];

  @override
  Future<Uint8List?> read(String path) async => files[path];

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (files.containsKey(path)) return false;
    files[path] = bytes;
    return true;
  }

  @override
  Future<void> delete(String path) async => files.remove(path);

  @override
  Future<int?> modifiedMs(String path) async => null;
}

Uint8List _seed(int b, int n) => Uint8List.fromList(List.filled(n, b));

Welcome _welcome(String deviceId, {String pool = _pool}) => Welcome(
  app: _app,
  server: '',
  poolId: pool,
  protocol: 1,
  keyword: 'MAPLE',
  currentEpoch: 1,
  epochs: {
    1: EpochKey(
      epoch: 1,
      key: _seed(9, 64),
      auth: Uint8List(kAuthBytes),
      naming: Uint8List(kNamingBytes),
    ),
  },
  chainSeq: 1,
  chainHash: _seed(7, 64),
  deviceId: deviceId,
  invitedById: 'MEMBER',
  invitedByName: 'Owner',
  invitedAtMs: 0,
  folder: {'kind': 'webdav', 'url': 'https://dav.example/notes'},
);

void main() {
  late Uint8List secret;
  late OfferKeys keys;
  late KemKey ephemeral;
  late Uint8List nonce;
  late Hello hello;
  late _Folder folder;

  setUp(() async {
    secret = _seed(4, kOfferSecretBytes);
    keys = await OfferKeys.fromSecret(_app, secret);
    ephemeral = KemKey.fromSeed(_seed(6, 64));
    nonce = _seed(8, kOfferNonceBytes);
    hello = Hello(
      app: _app,
      device: DeviceDescriptor(
        id: 'NEWDEVAAAAAAAAAAAAAAAA',
        signPub: SignKey.fromSeed(_seed(2, 32)).publicKey,
        boxPub: KemKey.fromSeed(_seed(3, 64)).publicKey,
        name: 'Phone',
        platform: 'ios',
        client: 'test',
        library: '0',
        protocolMin: 1,
        protocolMax: 1,
      ),
      ephPub: ephemeral.publicKey,
      poolId: null,
      poolKeyword: null,
      hasData: false,
      createdAtMs: DateTime.now().millisecondsSinceEpoch,
      commit: await offerCommit(nonce),
    );
    folder = _Folder();
  });

  test('pairing through a folder gives the same digits on both screens, and '
      'the folder credentials travel in the sealed welcome', () async {
    final helloBlob = await publishFolderHello(
      folder: folder,
      keys: keys,
      hello: hello,
      random: Random(1),
    );
    final read = await readFolderHello(
      folder: folder,
      keys: keys,
      app: _app,
      now: DateTime.now(),
    );
    final welcomeBlob = await answerFolderHello(
      folder: folder,
      keys: keys,
      welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
      hello: read.hello,
      random: Random(2),
    );
    final join = await joinFolderOffer(
      folder: folder,
      keys: keys,
      app: _app,
      deviceId: 'NEWDEVAAAAAAAAAAAAAAAA',
      ephemeral: ephemeral,
      nonce: nonce,
      helloBlob: helloBlob,
      random: Random(3),
    );
    expect(join.welcome.folder?['url'], 'https://dav.example/notes');
    expect(folder.files.containsKey(helloPath(keys.offerId)), isTrue);
    expect(folder.files.containsKey(welcomePath(keys.offerId)), isTrue);
    expect(folder.files.containsKey(revealPath(keys.offerId)), isTrue);
    expect(await folder.read(welcomePath(keys.offerId)), welcomeBlob);

    final memberDigits = await memberFolderDigits(
      folder: folder,
      keys: keys,
      app: _app,
      hello: read.hello,
      helloBlob: read.blob,
      ownWelcomeBlob: welcomeBlob,
    );
    expect(memberDigits, join.digits);
    confirmFolderJoin(shownDigits: join.digits, confirmedDigits: memberDigits);
  });

  test('a confirmation that differs from the shown digits is refused', () {
    expect(
      () =>
          confirmFolderJoin(shownDigits: '123 456', confirmedDigits: '123 457'),
      throwsA(isA<DigitsMismatchException>()),
    );
  });

  test('a second hello under one offer id is refused', () async {
    await publishFolderHello(
      folder: folder,
      keys: keys,
      hello: hello,
      random: Random(1),
    );
    await expectLater(
      publishFolderHello(
        folder: folder,
        keys: keys,
        hello: hello,
        random: Random(1),
      ),
      throwsA(isA<OfferTakenException>()),
    );
  });

  test(
    'a pairing race won by someone else refuses the member\'s welcome, and '
    'the digits for the substituted welcome differ from the member\'s own',
    () async {
      final helloBlob = await publishFolderHello(
        folder: folder,
        keys: keys,
        hello: hello,
        random: Random(1),
      );
      final read = await readFolderHello(
        folder: folder,
        keys: keys,
        app: _app,
        now: DateTime.now(),
      );
      // An attacker who holds the QR answers first, with a pool of their own.
      final attackerWelcome = await sealWelcome(
        keys: keys,
        welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA', pool: 'ATTACKERPOOL0000'),
        newDeviceEphPub: hello.ephPub,
        random: Random(5),
      );
      folder.files[welcomePath(keys.offerId)] = attackerWelcome;

      await expectLater(
        answerFolderHello(
          folder: folder,
          keys: keys,
          welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
          hello: read.hello,
          random: Random(2),
        ),
        throwsA(isA<OfferTakenException>()),
      );
      final join = await joinFolderOffer(
        folder: folder,
        keys: keys,
        app: _app,
        deviceId: 'NEWDEVAAAAAAAAAAAAAAAA',
        ephemeral: ephemeral,
        nonce: nonce,
        helloBlob: helloBlob,
        random: Random(3),
      );
      expect(join.welcome.poolId, 'ATTACKERPOOL0000');

      final memberOwn = await sealWelcome(
        keys: keys,
        welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
        newDeviceEphPub: hello.ephPub,
        random: Random(2),
      );
      final memberDigits = await offerDigits(
        keys: keys,
        hello: helloBlob,
        welcome: memberOwn,
        nonce: nonce,
      );
      expect(join.digits, isNot(memberDigits));
      expect(
        () => confirmFolderJoin(
          shownDigits: join.digits,
          confirmedDigits: memberDigits,
        ),
        throwsA(isA<DigitsMismatchException>()),
      );
    },
  );

  test(
    'a reveal that does not match the hello commitment is refused',
    () async {
      final helloBlob = await publishFolderHello(
        folder: folder,
        keys: keys,
        hello: hello,
        random: Random(1),
      );
      final read = await readFolderHello(
        folder: folder,
        keys: keys,
        app: _app,
        now: DateTime.now(),
      );
      final welcomeBlob = await answerFolderHello(
        folder: folder,
        keys: keys,
        welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
        hello: read.hello,
        random: Random(2),
      );
      folder.files[revealPath(keys.offerId)] = await sealReveal(
        keys: keys,
        app: _app,
        nonce: _seed(7, kOfferNonceBytes),
        random: Random(4),
      );
      await expectLater(
        memberFolderDigits(
          folder: folder,
          keys: keys,
          app: _app,
          hello: read.hello,
          helloBlob: helloBlob,
          ownWelcomeBlob: welcomeBlob,
        ),
        throwsA(isA<IntegrityException>()),
      );
    },
  );

  test('a welcome addressed to another device is refused', () async {
    final helloBlob = await publishFolderHello(
      folder: folder,
      keys: keys,
      hello: hello,
      random: Random(1),
    );
    final read = await readFolderHello(
      folder: folder,
      keys: keys,
      app: _app,
      now: DateTime.now(),
    );
    await answerFolderHello(
      folder: folder,
      keys: keys,
      welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
      hello: read.hello,
      random: Random(2),
    );
    await expectLater(
      joinFolderOffer(
        folder: folder,
        keys: keys,
        app: _app,
        deviceId: 'OTHERDEV',
        ephemeral: ephemeral,
        nonce: nonce,
        helloBlob: helloBlob,
        random: Random(3),
      ),
      throwsA(isA<IntegrityException>()),
    );
  });

  test('a hello stamped ahead of this clock is refused', () async {
    final future = Hello(
      app: _app,
      device: hello.device,
      ephPub: hello.ephPub,
      poolId: null,
      poolKeyword: null,
      hasData: false,
      createdAtMs: DateTime.now()
          .add(kHelloSkew + const Duration(minutes: 1))
          .millisecondsSinceEpoch,
      commit: hello.commit,
    );
    await publishFolderHello(
      folder: folder,
      keys: keys,
      hello: future,
      random: Random(1),
    );
    await expectLater(
      readFolderHello(
        folder: folder,
        keys: keys,
        app: _app,
        now: DateTime.now(),
      ),
      throwsA(isA<InvalidCodeException>()),
    );
  });

  test('a hello older than the offer window is refused', () async {
    final stale = Hello(
      app: _app,
      device: hello.device,
      ephPub: hello.ephPub,
      poolId: null,
      poolKeyword: null,
      hasData: false,
      createdAtMs: DateTime.now()
          .subtract(kInviteWindow + const Duration(minutes: 1))
          .millisecondsSinceEpoch,
      commit: hello.commit,
    );
    await publishFolderHello(
      folder: folder,
      keys: keys,
      hello: stale,
      random: Random(1),
    );
    await expectLater(
      readFolderHello(
        folder: folder,
        keys: keys,
        app: _app,
        now: DateTime.now(),
      ),
      throwsA(isA<OfferExpiredException>()),
    );
  });
}
