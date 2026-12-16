import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:test/test.dart';

/// Hands out exactly the bytes it was given, one per draw, so a test sees what
/// a key seed was drawn as.
class _Scripted implements Random {
  _Scripted(this._bytes);

  final List<int> _bytes;
  var _at = 0;

  @override
  int nextInt(int max) => _bytes[_at++] % max;

  @override
  bool nextBool() => nextInt(2) == 1;

  @override
  double nextDouble() => 0;
}

Uint8List _script(int length, int salt) => Uint8List.fromList([
  for (var i = 0; i < length; i++) (i * 7 + salt) & 0xff,
]);

void main() {
  // Every key type draws its seed from the RBG. A seed that is a KDF output
  // of some other secret would not equal the bytes the RBG handed out.
  group('key seeds come from the RBG, never from a KDF', () {
    test('device signing key: the seed is the RBG draw', () {
      final bytes = _script(kSignSeedBytes, 1);
      final seed = drawSignSeed(_Scripted(bytes));
      expect(seed, bytes);
      expect(
        SignKey.fromSeed(seed).publicKey,
        SignKey.fromSeed(bytes).publicKey,
      );
    });

    test('device KEM key: the seed is the RBG draw', () {
      final bytes = _script(kKemSeedBytes, 2);
      final seed = drawKemSeed(_Scripted(bytes));
      expect(seed, bytes);
      expect(KemKey.fromSeed(seed).publicKey, KemKey.fromSeed(bytes).publicKey);
    });

    test('ephemeral KEM key (a welcome target): the seed is the RBG draw', () {
      final bytes = _script(kKemSeedBytes, 3);
      final ephemeral = KemKey.fromSeed(drawKemSeed(_Scripted(bytes)));
      expect(ephemeral.seed, bytes);
    });

    test('kit keys: both seeds are RBG draws, one after the other', () {
      final signBytes = _script(kSignSeedBytes, 4);
      final kemBytes = _script(kKemSeedBytes, 5);
      final random = _Scripted([...signBytes, ...kemBytes]);
      expect(drawSignSeed(random), signBytes);
      expect(drawKemSeed(random), kemBytes);
    });

    test('a different RBG draw gives a different key', () {
      final a = SignKey.fromSeed(drawSignSeed(_Scripted(_script(32, 6))));
      final b = SignKey.fromSeed(drawSignSeed(_Scripted(_script(32, 7))));
      expect(a.publicKey, isNot(b.publicKey));
    });
  });
}
