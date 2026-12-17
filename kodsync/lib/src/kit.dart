import 'dart:math';
import 'dart:typed_data';

import 'cms.dart';
import 'codec.dart';
import 'codes.dart';
import 'crypto.dart';

/// The kit's address and key, both from the 32 bytes of the words. They are
/// independent HKDF outputs, so the id the server or a folder names a package
/// by does not reveal the key that opens it.
Future<Uint8List> kitKekOf(Uint8List entropy) =>
    derive(entropy, 'kit-kek', const [], 32);

Future<Uint8List> kitIdOf(Uint8List entropy) =>
    derive(entropy, 'kit-id', const [], 32);

/// The folder file a kit package sits in, named from its id.

/// The key that every recovery wrap of a kit mixes in. The kit holder derives
/// it from the package seed, so the members never see the seed.
Future<Uint8List> kitWrapKey(Uint8List signSeed) =>
    derive(signSeed, 'kit-wrap', const [], 64);

/// The key package of a kit: its sign seed and its KEM seed, both random
/// from the RBG. Sealed under [kitKekOf] with [kitIdOf] as the key identifier, so
/// the package opens only with the words that name it.
Future<Uint8List> sealKitPackage({
  required Uint8List entropy,
  required Uint8List signSeed,
  required Uint8List kemSeed,
  required Random random,
}) async => cmsSealKek(
  cmsEncodeKeyPackage(signSeed, kemSeed),
  await kitKekOf(entropy),
  await kitIdOf(entropy),
  random,
  contentType: kOidKeyPackage,
);

/// The kit keys in [package], opened with the words' [entropy]. Any wrong
/// word, or a package of another kit, throws [IntegrityException].
Future<({SignKey sign, KemKey kem})> openKitPackage({
  required Uint8List entropy,
  required Uint8List package,
}) async {
  final der = await cmsOpenKek(
    package,
    await kitKekOf(entropy),
    await kitIdOf(entropy),
    contentType: kOidKeyPackage,
  );
  final seeds = cmsDecodeKeyPackage(der);
  return (
    sign: SignKey.fromSeed(seeds.signSeed),
    kem: KemKey.fromSeed(seeds.kemSeed),
  );
}

/// A fresh kit: 32 random bytes from the RBG, and their 24 words.
Future<({Uint8List entropy, List<String> words})> drawKitWords(
  Random random,
) async {
  final entropy = randomBytes(random, kRecoveryEntropyBytes);
  return (entropy: entropy, words: await encodeBip39(entropy));
}
