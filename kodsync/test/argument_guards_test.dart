import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/blobs.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';
import 'package:kodsync/src/codes.dart';

void main() {
  final throwsArgument = throwsA(isA<ArgumentError>());

  PoolKeys keys() => PoolKeys(
    app: 'notes',
    poolId: 'POOL',
    naming: Uint8List(64),
    epochs: {1: Uint8List(64)},
  );

  test('PoolKeys names the epoch it has no key for', () {
    expect(
      () => keys().key(2),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          'no key for epoch 2',
        ),
      ),
    );
  });

  test('PoolKeys names the epoch it has no auth for', () {
    expect(
      () => keys().authOf(1),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          'no auth for epoch 1',
        ),
      ),
    );
  });

  test('a rotate payload needs a SHA-512 digest', () {
    expect(
      () => ChainPayload.rotate(epoch: 2, authHash: Uint8List(32)),
      throwsArgument,
    );
  });

  test('epoch auth after the first epoch needs the previous key', () async {
    await expectLater(
      () => epochAuth(
        app: 'notes',
        poolId: 'POOL',
        epoch: 2,
        key: Uint8List(64),
        chainHead: Uint8List(64),
      ),
      throwsArgument,
    );
  });

  test(
    'sealing a record refuses a writer head that is not a chain head',
    () async {
      await expectLater(
        () => sealRecordData(
          keys: keys(),
          collection: 'notes',
          localId: 'a',
          body: Uint8List(1),
          modifiedMs: 1,
          schema: 1,
          writerDeviceId: 'device',
          writerHead: ChainHead(1, Uint8List(10)),
          random: Random(1),
        ),
        throwsArgument,
      );
    },
  );

  test('a QR text needs a 32 byte secret', () {
    expect(
      () => buildQrText(app: 'notes', secret: Uint8List(31)),
      throwsArgument,
    );
  });

  test('a blob of negative length has no chunk count', () {
    expect(() => blobChunkCount(-1, Sensitivity.normal), throwsArgument);
  });

  test('fresh backup words differ per key and run to 24 words', () async {
    final a = await BackupKey.generate();
    final b = await BackupKey.generate();
    expect(a.words!.split(' '), hasLength(24));
    expect(a.words, isNot(b.words));
  });

  test('an exception prints its type and message', () {
    expect(
      const IntegrityException('bad tag').toString(),
      'IntegrityException: bad tag',
    );
  });
}
