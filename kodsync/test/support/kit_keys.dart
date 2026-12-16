import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed_epochs.dart';

/// The kit keys from the words' [root] and the stored key seeds.
Future<KitKeys> kitKeys({
  required Uint8List root,
  required String app,
  required String poolId,
  required Uint8List signSeed,
  required Uint8List kemSeed,
}) async => KitKeys(
  root: root,
  sign: SignKey.fromSeed(signSeed),
  box: KemKey.fromSeed(kemSeed),
  wrapKey: await derive(root, 'recovery-wrap', [app, poolId]),
);
