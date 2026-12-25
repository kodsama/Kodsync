import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_pairing.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/models.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'support/member_key.dart';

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
  routes: [
    PoolRoute.folder({'kind': 'webdav', 'url': 'https://dav.example/notes'}),
  ],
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

  /// The new device's side once a member answered: opens the answer, writes
  /// its reveal, and returns the digits it shows.
  Future<String> joinerDigits(Uint8List helloBlob) async {
    final answer = (await readFolderAnswer(folder: folder, keys: keys))!;
    await openAnswer(keys: keys, app: _app, blob: answer);
    folder.files[revealPath(keys.offerId)] = await sealReveal(
      keys: keys,
      app: _app,
      nonce: nonce,
      random: Random(3),
    );
    return offerDigits(
      keys: keys,
      hello: helloBlob,
      answer: answer,
      nonce: nonce,
    );
  }

  test('pairing through a folder gives the same digits on both screens '
      'before the welcome, and the folder credentials travel in it', () async {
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
    final answer = await sealAnswer(
      signPub: offerMemberKey.publicKey,
      keys: keys,
      app: _app,
      poolId: 'POOLAAAAAAAAAAAA',
      memberId: 'MEMBERAAAAAAAAAAAAAAAA',
      random: Random(2),
    );
    await publishFolderAnswer(folder: folder, keys: keys, answer: answer);
    final shown = await joinerDigits(helloBlob);
    final memberDigits = await memberFolderDigits(
      folder: folder,
      keys: keys,
      app: _app,
      hello: read.hello,
      helloBlob: read.blob,
      answerBlob: answer,
    );
    expect(memberDigits, shown);
    // No key has been written yet: the welcome follows the confirmation.
    expect(folder.files.containsKey(welcomePath(keys.offerId)), isFalse);

    await writeFolderWelcome(
      folder: folder,
      keys: keys,
      welcome: await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
        newDeviceEphPub: read.hello.ephPub,
        random: Random(4),
      ),
    );
    final welcome = await openWelcome(
      signPub: offerMemberKey.publicKey,
      keys: keys,
      app: _app,
      deviceId: 'NEWDEVAAAAAAAAAAAAAAAA',
      ephemeral: ephemeral,
      blob: (await readFolderWelcome(folder: folder, keys: keys))!,
    );
    expect(
      (welcome.routes.single as FolderPoolRoute).descriptor['url'],
      'https://dav.example/notes',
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
    'someone who relays the code and answers first takes the answer, and the '
    'digits the new device then shows differ from any the member could show',
    () async {
      final helloBlob = await publishFolderHello(
        folder: folder,
        keys: keys,
        hello: hello,
        random: Random(1),
      );
      // An attacker who holds the QR answers first.
      folder.files[answerPath(keys.offerId)] = await sealAnswer(
        signPub: offerMemberKey.publicKey,
        keys: keys,
        app: _app,
        poolId: 'POOLAAAAAAAAAAAA',
        memberId: 'MEMBERAAAAAAAAAAAAAAAA',
        random: Random(5),
      );
      await expectLater(
        publishFolderAnswer(
          folder: folder,
          keys: keys,
          answer: await sealAnswer(
            signPub: offerMemberKey.publicKey,
            keys: keys,
            app: _app,
            poolId: 'POOLAAAAAAAAAAAA',
            memberId: 'MEMBERAAAAAAAAAAAAAAAA',
            random: Random(2),
          ),
        ),
        throwsA(isA<OfferTakenException>()),
      );
      final shown = await joinerDigits(helloBlob);
      final memberOwn = await sealAnswer(
        signPub: offerMemberKey.publicKey,
        keys: keys,
        app: _app,
        poolId: 'POOLAAAAAAAAAAAA',
        memberId: 'MEMBERAAAAAAAAAAAAAAAA',
        random: Random(2),
      );
      expect(
        await offerDigits(
          keys: keys,
          hello: helloBlob,
          answer: memberOwn,
          nonce: nonce,
        ),
        isNot(shown),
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
      final answer = await sealAnswer(
        signPub: offerMemberKey.publicKey,
        keys: keys,
        app: _app,
        poolId: 'POOLAAAAAAAAAAAA',
        memberId: 'MEMBERAAAAAAAAAAAAAAAA',
        random: Random(2),
      );
      await publishFolderAnswer(folder: folder, keys: keys, answer: answer);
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
          answerBlob: answer,
        ),
        throwsA(isA<IntegrityException>()),
      );
    },
  );

  test('a welcome addressed to another device is refused', () async {
    await publishFolderHello(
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
    await writeFolderWelcome(
      folder: folder,
      keys: keys,
      welcome: await sealWelcome(
        signer: offerMemberKey,
        keys: keys,
        welcome: _welcome('NEWDEVAAAAAAAAAAAAAAAA'),
        newDeviceEphPub: read.hello.ephPub,
        random: Random(2),
      ),
    );
    await expectLater(
      openWelcome(
        signPub: offerMemberKey.publicKey,
        keys: keys,
        app: _app,
        deviceId: 'OTHERDEV',
        ephemeral: ephemeral,
        blob: (await readFolderWelcome(folder: folder, keys: keys))!,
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
