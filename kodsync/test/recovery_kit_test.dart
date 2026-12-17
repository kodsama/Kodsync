import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/kit.dart';
import 'package:test/test.dart';

void main() {
  group('recovery kit package', () {
    test('opens with its own words and gives back the same keys', () async {
      final random = Random(1);
      final kit = await drawKitWords(random);
      final signSeed = drawSignSeed(random);
      final kemSeed = drawKemSeed(random);
      final package = await sealKitPackage(
        entropy: kit.entropy,
        signSeed: signSeed,
        kemSeed: kemSeed,
        random: random,
      );

      final opened = await openKitPackage(
        entropy: await decodeBip39(kit.words.join(' ')),
        package: package,
      );

      expect(opened.sign.publicKey, SignKey.fromSeed(signSeed).publicKey);
      expect(opened.kem.publicKey, KemKey.fromSeed(kemSeed).publicKey);
    });

    test('a wrong word fails to open', () async {
      final random = Random(2);
      final kit = await drawKitWords(random);
      final package = await sealKitPackage(
        entropy: kit.entropy,
        signSeed: drawSignSeed(random),
        kemSeed: drawKemSeed(random),
        random: random,
      );
      final other = await drawKitWords(Random(3));

      await expectLater(
        openKitPackage(entropy: other.entropy, package: package),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'a package of one pool fails to open under another pool words',
      () async {
        final random = Random(4);
        final poolA = await drawKitWords(random);
        final poolB = await drawKitWords(random);
        final packageA = await sealKitPackage(
          entropy: poolA.entropy,
          signSeed: drawSignSeed(random),
          kemSeed: drawKemSeed(random),
          random: random,
        );

        await expectLater(
          openKitPackage(entropy: poolB.entropy, package: packageA),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('a package is looked up by an id that is not the key', () async {
      final entropy = randomBytes(Random(5), kRecoveryEntropyBytes);
      final id = await kitIdOf(entropy);
      final kek = await kitKekOf(entropy);

      expect(id, hasLength(32));
      expect(kek, hasLength(32));
      expect(id, isNot(equals(kek)));
      expect(await kitIdOf(entropy), id);
      expect(await kitKekOf(entropy), kek);
    });

    test('a tampered package fails to open', () async {
      final random = Random(6);
      final kit = await drawKitWords(random);
      final package = await sealKitPackage(
        entropy: kit.entropy,
        signSeed: drawSignSeed(random),
        kemSeed: drawKemSeed(random),
        random: random,
      );
      final bent = Uint8List.fromList(package)..[package.length - 1] ^= 1;

      await expectLater(
        openKitPackage(entropy: kit.entropy, package: bent),
        throwsA(isA<IntegrityException>()),
      );
    });
  });
}
