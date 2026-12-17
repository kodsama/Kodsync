import 'dart:typed_data';

import 'package:kodsync/src/pool_keys.dart';
import 'package:test/test.dart';

void main() {
  test('dropping epoch keys below the floor zeroes their buffers', () {
    final keys = PoolKeys(
      app: 'app',
      poolId: 'pool',
      naming: Uint8List(64),
      epochs: {
        1: Uint8List.fromList(List.filled(64, 1)),
        2: Uint8List.fromList(List.filled(64, 2)),
      },
    );
    final dropped = keys.epochs[1]!;
    final kept = keys.epochs[2]!;

    keys.dropBelow(2);

    expect(dropped, everyElement(0), reason: 'the dropped key is wiped');
    expect(keys.epochs.keys, [2]);
    expect(kept, everyElement(2), reason: 'the live key is left alone');
  });
}
