import 'dart:typed_data';

import 'package:kodsync/src/pool_keys.dart';
import 'package:test/test.dart';

void main() {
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
