import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:test/test.dart';

void main() {
  test('an orphaned epoch keeps its key until the key is dropped', () async {
    final key2 = Uint8List.fromList(List.filled(32, 9));
    final auth2 = Uint8List.fromList(List.filled(64, 4));
    final keys = PoolKeys(
      app: 'notes',
      poolId: 'POOLAAAAAAAAAAAAAAAAAA',
      naming: Uint8List.fromList(List.filled(64, 3)),
      epochs: {1: Uint8List(32), 2: key2},
      auths: {2: auth2},
    );

    keys.orphanEpoch(2);

    expect(keys.epochs.keys, {1});
    expect(keys.auths, isEmpty);
    expect(keys.orphanCount(2), 1);
    final opened = await keys.orphanRecordKey(2, 0);
    final reference = PoolKeys(
      app: 'notes',
      poolId: 'POOLAAAAAAAAAAAAAAAAAA',
      naming: keys.naming,
      epochs: {2: key2},
    );
    expect(opened, await reference.recordKey(2));

    keys.dropOrphan(2, 0);

    expect(keys.orphans, isEmpty);
    await expectLater(
      keys.orphanRecordKey(2, 0),
      throwsA(isA<IntegrityException>()),
    );
  });

  test('an epoch keeps every orphan it switches away from, and drops them one '
      'by one', () async {
    final first = Uint8List.fromList(List.filled(32, 9));
    final second = Uint8List.fromList(List.filled(32, 8));
    final keys = PoolKeys(
      app: 'notes',
      poolId: 'POOLAAAAAAAAAAAAAAAAAA',
      naming: Uint8List.fromList(List.filled(64, 3)),
      epochs: {2: first},
      auths: {2: Uint8List(64)},
    );
    keys.orphanEpoch(2);
    keys.epochs[2] = second;
    keys.auths[2] = Uint8List(64);
    keys.orphanEpoch(2);

    expect(keys.orphanCount(2), 2);
    final firstRecord = await keys.orphanRecordKey(2, 0);
    final secondRecord = await keys.orphanRecordKey(2, 1);
    final reference = PoolKeys(
      app: 'notes',
      poolId: 'POOLAAAAAAAAAAAAAAAAAA',
      naming: keys.naming,
      epochs: {2: first},
    );
    expect(firstRecord, await reference.recordKey(2));

    keys.dropOrphan(2, 0);

    expect(keys.orphanCount(2), 1);
    expect(await keys.orphanRecordKey(2, 0), secondRecord);
  });

  test('dispose wipes the orphaned keys too', () async {
    final key2 = Uint8List.fromList(List.filled(32, 9));
    final keys = PoolKeys(
      app: 'notes',
      poolId: 'POOLAAAAAAAAAAAAAAAAAA',
      naming: Uint8List.fromList(List.filled(64, 3)),
      epochs: {1: Uint8List(32), 2: key2},
    );
    keys.orphanEpoch(2);
    final held = keys.orphans[2]!.single;

    keys.dispose();

    expect(held.every((b) => b == 0), isTrue);
    expect(keys.orphans, isEmpty);
  });

  test(
    'dropping the epochs below one wipes their orphans and keeps the rest',
    () {
      final key2 = Uint8List.fromList(List.filled(32, 9));
      final key3 = Uint8List.fromList(List.filled(32, 7));
      final keys = PoolKeys(
        app: 'notes',
        poolId: 'POOLAAAAAAAAAAAAAAAAAA',
        naming: Uint8List.fromList(List.filled(64, 3)),
        epochs: {1: Uint8List(32), 2: key2, 3: key3},
      );
      keys.orphanEpoch(2);
      keys.orphanEpoch(3);
      final below = keys.orphans[2]!.single;
      final kept = keys.orphans[3]!.single;

      keys.dropBelow(3);

      expect(below.every((b) => b == 0), isTrue);
      expect(keys.orphans.keys, [3]);
      expect(kept.every((b) => b == 7), isTrue);
    },
  );

  test('dispose wipes every key the pool keys hold', () async {
    final naming = Uint8List.fromList(List.filled(64, 3));
    final epochKey = Uint8List.fromList(List.filled(32, 5));
    final auth = Uint8List.fromList(List.filled(64, 7));
    final keys = PoolKeys(
      app: 'notes',
      poolId: 'POOLAAAAAAAAAAAAAAAAAA',
      naming: naming,
      epochs: {1: epochKey},
      auths: {1: auth},
    );
    final record = await keys.recordKey(1);
    final held = keys.epochs[1]!;
    final heldAuth = keys.auths[1]!;
    final heldNaming = keys.naming;

    keys.dispose();

    expect(held.every((b) => b == 0), isTrue);
    expect(heldAuth.every((b) => b == 0), isTrue);
    expect(heldNaming.every((b) => b == 0), isTrue);
    expect(record.every((b) => b == 0), isTrue);
    expect(keys.epochs, isEmpty);
    expect(keys.auths, isEmpty);
  });
}
