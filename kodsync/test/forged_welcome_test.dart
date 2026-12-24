import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/crypto.dart' show kAuthBytes, kKeyBytes;
import 'package:kodsync/src/folder_pairing.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/wrap.dart' show EpochKey;
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/member_key.dart';

import 'support/folder_group.dart';

const _poolId = 'POOLPOOLPOOLPOOL';

Uint8List _bytes(int n, int v) => Uint8List.fromList(List.filled(n, v));

EpochKey _epoch(int number, {required int naming}) => EpochKey(
  epoch: number,
  key: _bytes(kKeyBytes, number),
  auth: _bytes(kAuthBytes, 2),
  naming: _bytes(kKeyBytes, naming),
);

/// What a member of an older library, or a forger holding the offer's QR and
/// folder, can put in a welcome. [make] builds it for the joining device.
Future<IncomingWelcome?> _welcomed(
  Welcome Function(String deviceId) make,
) async {
  final shared = MemoryFolderStore();
  final joiner = folderDevice('joiner', 5, folder: shared);
  await joiner.open();
  final adapter = MemoryAdapter();
  final offer = await joiner.openOffer(adapter: adapter);
  final random = Random(7);
  final hello = await openHello(
    keys: offer.keys,
    app: folderTestApp,
    blob: offer.helloBlob,
  );
  await publishFolderAnswer(
    folder: shared,
    keys: offer.keys,
    answer: await sealAnswer(
      signPub: offerMemberKey.publicKey,
      keys: offer.keys,
      app: folderTestApp,
      poolId: _poolId,
      memberId: 'intruder',
      random: random,
    ),
  );
  var revealed = false;
  await joiner.waitForWelcome(
    offer,
    cancelled: () => revealed,
    onDigits: (_) => revealed = true,
  );
  await writeFolderWelcome(
    folder: shared,
    keys: offer.keys,
    welcome: await sealWelcome(
      signer: offerMemberKey,
      keys: offer.keys,
      welcome: make(joiner.device.id),
      newDeviceEphPub: hello.ephPub,
      random: random,
    ),
  );
  return joiner.waitForWelcome(offer);
}

Welcome _welcome(
  String deviceId, {
  required Map<int, EpochKey> epochs,
  required String keyword,
  Map<String, Object?>? folder,
}) => Welcome(
  app: folderTestApp,
  server: 'https://sync.test',
  poolId: _poolId,
  protocol: kProtocolVersion,
  keyword: keyword,
  currentEpoch: epochs.keys.reduce(max),
  epochs: epochs,
  chainSeq: 1,
  chainHash: _bytes(64, 4),
  deviceId: deviceId,
  invitedById: 'intruder',
  invitedByName: 'Intruder',
  invitedAtMs: 0,
  folder: folder,
);

Future<String> _keywordOf(Map<int, EpochKey> epochs) => PoolKeys(
  app: folderTestApp,
  poolId: _poolId,
  naming: epochs.values.first.naming,
  epochs: {for (final e in epochs.entries) e.key: e.value.key},
  auths: {for (final e in epochs.entries) e.key: e.value.auth},
).keyword();

void main() {
  test('a welcome whose epoch keys name records differently is refused, '
      'since no record would open', () async {
    final epochs = {1: _epoch(1, naming: 3), 2: _epoch(2, naming: 4)};
    await expectLater(
      _welcomed(
        (id) => _welcome(
          id,
          epochs: epochs,
          keyword: 'any word',
          folder: folderDescriptor(MemoryFolderStore()),
        ),
      ),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          contains('different naming keys'),
        ),
      ),
    );
  });

  test('a welcome a 1.1 member sent names its one folder, and the new '
      'device keeps the pool there', () async {
    final epochs = {1: _epoch(1, naming: 3)};
    final descriptor = folderDescriptor(MemoryFolderStore());
    final keyword = await _keywordOf(epochs);
    final ok = await _welcomed(
      (id) =>
          _welcome(id, epochs: epochs, keyword: keyword, folder: descriptor),
    );
    expect(ok!.routes, [PoolRoute.folder(descriptor)]);
  });
}
