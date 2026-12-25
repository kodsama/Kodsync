// Offer blobs that open under the right code but hold a body that is not a
// hello or a welcome.
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/folder_pairing.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'support/member_key.dart';

const _app = 'notes';
const _device = 'newdevice000000000000A';

Uint8List _bytes(int n, int start) =>
    Uint8List.fromList([for (var i = 0; i < n; i++) (start + i * 3) & 0xff]);

class _Hello extends Hello {
  _Hello(this.edit)
    : super(
        app: _app,
        device: DeviceDescriptor(
          id: _device,
          signPub: _bytes(kSignPubBytes, 1),
          boxPub: _bytes(kKemPubBytes, 2),
          name: 'Pixel',
          platform: 'android',
          client: 'notes/1.0.0',
          library: '1.0.0',
          protocolMin: 1,
          protocolMax: 1,
        ),
        ephPub: _bytes(kKemPubBytes, 3),
        poolId: null,
        poolKeyword: null,
        hasData: false,
        createdAtMs: 1,
        commit: Uint8List(kHashBytes),
      );

  final void Function(Map<String, Object?>) edit;

  @override
  Map<String, Object?> toJson() {
    final j = super.toJson();
    j['device'] = device.toJson();
    edit(j);
    return j;
  }
}

class _Welcome extends Welcome {
  _Welcome(this.edit)
    : super(
        app: _app,
        server: '',
        poolId: 'ABCDEFGH23456789',
        protocol: 1,
        keyword: 'amber butterfly',
        currentEpoch: 1,
        epochs: {
          1: EpochKey(
            epoch: 1,
            key: Uint8List(64),
            auth: Uint8List(64),
            naming: Uint8List(64),
          ),
        },
        chainSeq: 1,
        chainHash: Uint8List(64),
        deviceId: _device,
        invitedById: 'inviter',
        invitedByName: 'Alex',
        invitedAtMs: 1,
        routes: [
          PoolRoute.folder(const {'folder': 'shared'}),
        ],
      );

  final void Function(Map<String, Object?>) edit;

  @override
  Map<String, Object?> toJson() {
    final j = super.toJson();
    edit(j);
    return j;
  }
}

class _Folder implements FolderStore {
  final Map<String, Uint8List> files = {};

  @override
  Future<List<String>> list(String dir) async => const [];

  @override
  Future<Uint8List?> read(String path) async => files[path];

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    files[path] = bytes;
    return true;
  }

  @override
  Future<void> delete(String path) async => files.remove(path);

  @override
  Future<int?> modifiedMs(String path) async => null;
}

void main() {
  final random = Random(5);
  late OfferKeys keys;
  late KemKey newDevice;
  late _Folder folder;

  setUp(() async {
    folder = _Folder();
    keys = await OfferKeys.fromSecret(_app, _bytes(32, 1));
    newDevice = KemKey.fromSeed(_bytes(64, 40));
  });

  Future<Welcome> openDoctored(void Function(Map<String, Object?>) edit) async {
    final blob = await sealWelcome(
      signer: offerMemberKey,
      keys: keys,
      welcome: _Welcome(edit),
      newDeviceEphPub: newDevice.publicKey,
      random: random,
    );
    return openWelcome(
      signPub: offerMemberKey.publicKey,
      keys: keys,
      app: _app,
      deviceId: _device,
      ephemeral: newDevice,
      blob: blob,
    );
  }

  group('openWelcome', () {
    final malformed = throwsA(
      isA<IntegrityException>().having(
        (e) => e.message,
        'message',
        'malformed welcome',
      ),
    );

    test('refuses a body missing a section', () async {
      await expectLater(openDoctored((j) => j.remove('pool')), malformed);
    });

    test('refuses a body of another version', () async {
      await expectLater(openDoctored((j) => j['v'] = 1), malformed);
    });

    test('opens an untouched body', () async {
      final w = await openDoctored((_) {});
      expect(w.keyword, 'amber butterfly');
      expect(w.routes, [
        PoolRoute.folder(const {'folder': 'shared'}),
      ]);
    });

    test('refuses a body that lists no routes', () async {
      await expectLater(openDoctored((j) => j['routes'] = []), malformed);
    });

    test('refuses a body that names its folder or peer flag instead of '
        'its routes', () async {
      await expectLater(
        openDoctored((j) {
          j
            ..remove('routes')
            ..['folder'] = {'folder': 'shared'};
        }),
        malformed,
      );
      await expectLater(
        openDoctored((j) {
          j
            ..remove('routes')
            ..['peer'] = true;
        }),
        malformed,
      );
    });

    for (final field in ['key', 'auth', 'naming']) {
      test('refuses an epoch whose $field is the wrong size', () async {
        await expectLater(
          openDoctored((j) {
            final epoch = (j['epochs']! as List<Object?>).first as Map;
            epoch[field] = b64u(Uint8List(32));
          }),
          malformed,
        );
      });
    }

    test('refuses two epochs with the same number', () async {
      await expectLater(
        openDoctored((j) {
          final epochs = j['epochs']! as List<Object?>;
          j['epochs'] = [...epochs, ...epochs];
        }),
        malformed,
      );
    });
  });

  group('readFolderHello', () {
    Future<void> offer(Hello hello, [OfferKeys? sealWith]) async {
      folder.files[helloPath(keys.offerId)] = await sealHello(
        keys: sealWith ?? keys,
        hello: hello,
        random: random,
      );
    }

    Future<({Hello hello, Uint8List blob})> read() => readFolderHello(
      folder: folder,
      keys: keys,
      app: _app,
      now: DateTime.fromMillisecondsSinceEpoch(2),
    );

    test('a hello with a missing field reads as an invalid code', () async {
      await offer(_Hello((j) => (j['device']! as Map).remove('name')));
      await expectLater(read(), throwsA(isA<InvalidCodeException>()));
    });

    test('a hello sealed under another code reads as invalid', () async {
      final other = await OfferKeys.fromSecret(_app, _bytes(32, 9));
      await offer(_Hello((_) {}), other);
      await expectLater(read(), throwsA(isA<InvalidCodeException>()));
    });

    test('an intact hello is read', () async {
      await offer(_Hello((_) {}));
      final got = await read();
      expect(got.hello.device.id, _device);
      expect(got.hello.device.name, 'Pixel');
    });

    test(
      'an empty claim, a hello still being written, is no hello yet',
      () async {
        folder.files[helloPath(keys.offerId)] = Uint8List(0);
        await expectLater(read(), throwsA(isA<OfferExpiredException>()));
      },
    );
  });
}
