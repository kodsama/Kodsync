import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

import 'support/pq_kat.dart';

// Official vectors, not round trips: a wrong but self-consistent ML-KEM would
// pass every test between two copies of one implementation.
void main() {
  final v = jsonDecode(
    File('test/vectors/pq.json').readAsStringSync(),
  ) as Map<String, Object?>;
  List<Map<String, Object?>> cases(String k) =>
      (v[k]! as List).cast<Map<String, Object?>>();

  group('ML-KEM-1024 alone', () {
    test('sizes: the raw key and the ciphertext carry no prefix', () async {
      final box = KemKey.fromSeed(Uint8List(64));
      expect(box.publicKey, hasLength(1568));
      final kem = await encapsulate(box.publicKey);
      expect(kem.ct, hasLength(1568));
      expect(kem.secret, hasLength(32));
      expect(box.decapsulate(kem.ct), kem.secret);
    });

    test(
      'each encapsulation draws its own randomness from the library',
      () async {
        final box = KemKey.fromSeed(Uint8List(64)..[0] = 7);
        final a = await encapsulate(box.publicKey);
        final again = await encapsulate(box.publicKey);
        expect(again.ct, isNot(a.ct));
        expect(again.secret, isNot(a.secret));
        expect(box.decapsulate(again.ct), again.secret);
      },
    );

    test('a changed ciphertext gives another secret', () async {
      final box = KemKey.fromSeed(Uint8List(64));
      final kem = await encapsulate(box.publicKey);
      final bent = Uint8List.fromList(kem.ct)..[5] ^= 1;
      expect(box.decapsulate(bent), isNot(kem.secret));
    });

    test('a key of another size or with coefficients above q is refused', () async {
      final box = KemKey.fromSeed(Uint8List(64));
      for (final key in [
        box.publicKey.sublist(1),
        // 0xff bytes decode to coefficients above q; FIPS 203 rejects the key.
        Uint8List(1568)..fillRange(0, 1568, 0xff),
      ]) {
        await expectLater(
          () => encapsulate(key),
          throwsA(isA<IntegrityException>()),
        );
      }
    });
  });

  group('ML-KEM-1024 (NIST ACVP)', () {
    for (final (i, c) in cases('mlKem1024KeyGen').indexed) {
      test('key generation $i', () {
        expect(
          KemKey.fromSeed(Uint8List.fromList([...hex(c['d']), ...hex(c['z'])]))
              .publicKey,
          hex(c['ek']),
        );
      });
    }
    for (final (i, c) in cases('mlKem1024Encaps').indexed) {
      test('encapsulation $i', () async {
        final kem = katEncapsulate(hex(c['ek']), hex(c['m']));
        expect(kem.ct, hex(c['c']));
        expect(kem.secret, hex(c['k']));
      });
    }
    for (final (i, c) in cases('mlKem1024Decaps').indexed) {
      test('decapsulation $i (${c['reason']})', () {
        expect(katDecapsulateExpanded(hex(c['dk']), hex(c['c'])), hex(c['k']));
      });
    }
  });

  group('ML-DSA-87 (NIST ACVP)', () {
    for (final (i, c) in cases('mlDsa87KeyGen').indexed) {
      test('key generation $i', () {
        expect(SignKey.fromSeed(hex(c['seed'])).publicKey, hex(c['pk']));
      });
    }
    for (final (i, c) in cases('mlDsa87SignHedged').indexed) {
      test('hedged signature $i', () {
        final sig = katSignExpanded(
          hex(c['sk']),
          hex(c['pk']),
          hex(c['message']),
          rnd: hex(c['rnd']),
          context: hex(c['context']),
        );
        expect(sig, hex(c['signature']));
      });
    }
  });

  group('ML-DSA-87 alone', () {
    final message = utf8.encode('kodsync/2/session\nabc\nPOOL\ndev');

    test('sizes: raw public key and signature, no prefix', () async {
      final key = SignKey.fromSeed(Uint8List(32));
      final sig = await key.sign(message);
      expect(key.publicKey, hasLength(2592));
      expect(sig, hasLength(4627));
      expect(await verifySignature(key.publicKey, message, sig), isTrue);
    });

    test('each signature draws a fresh hedge from the library', () async {
      final key = SignKey.fromSeed(Uint8List(32));
      expect(await key.sign(message), isNot(await key.sign(message)));
    });

    test('the hedge is 32 bytes and the context at most 255', () {
      final seed = Uint8List(32);
      expect(
        () => katMlDsaSign(seed, message, rnd: Uint8List(31)),
        throwsArgumentError,
      );
      expect(
        () => katMlDsaSign(
          seed,
          message,
          rnd: Uint8List(32),
          context: Uint8List(256),
        ),
        throwsArgumentError,
      );
      expect(
        katMlDsaSign(
          seed,
          message,
          rnd: Uint8List(32),
          context: Uint8List(255),
        ),
        hasLength(4627),
      );
    });

    test('a bent byte or a wrong key fails', () async {
      final key = SignKey.fromSeed(Uint8List(32));
      final sig = await key.sign(message);
      for (final at in [0, 3, 4000]) {
        final bent = Uint8List.fromList(sig)..[at] ^= 1;
        expect(
          await verifySignature(key.publicKey, message, bent),
          isFalse,
          reason: 'byte $at',
        );
      }
      final other = SignKey.fromSeed(Uint8List(32)..[0] = 1);
      expect(await verifySignature(other.publicKey, message, sig), isFalse);
      expect(
        await verifySignature(key.publicKey, message, sig.sublist(0, 4626)),
        isFalse,
      );
    });
  });
}
