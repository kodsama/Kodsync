import 'dart:typed_data';

import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/kit.dart';
import 'package:kodsync/testing.dart';

/// The keys of the kit [words] name, opened from its [package] as a server or
/// a folder holds it. [secret] is the kit's own secret: the seed the kit auth
/// and wrap keys derive from.
typedef KitMaterial = ({
  Uint8List entropy,
  Uint8List kitId,
  SignKey sign,
  KemKey box,
  Uint8List wrapKey,
  Uint8List secret,
});

Future<KitMaterial> kitMaterial(List<String> words, Uint8List package) async {
  final entropy = await decodeBip39(words.join(' '));
  final opened = await openKitPackage(entropy: entropy, package: package);
  return (
    entropy: entropy,
    kitId: await kitIdOf(entropy),
    sign: opened.sign,
    box: opened.kem,
    wrapKey: await kitWrapKey(opened.sign.seed),
    secret: opened.sign.seed,
  );
}

/// The package a hosted pool holds under the id of [words].
Future<Uint8List> packageOfWords(
  FakeServer server,
  String poolId,
  List<String> words,
) async {
  final id = await kitIdOf(await decodeBip39(words.join(' ')));
  return server.pools[poolId]!.kits[b64u(id)]!;
}
