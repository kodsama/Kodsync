import 'dart:typed_data';

import 'package:kodsync/src/der.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// A TLV nested [depth] SEQUENCEs deep, around a NULL-like INTEGER.
Uint8List nested(int depth) {
  var v = derInt(1);
  for (var i = 0; i < depth; i++) {
    v = derSequence([v]);
  }
  return v;
}

void main() {
  group('encoding matches the X.690 examples', () {
    test('INTEGER is minimal and sign-safe', () {
      expect(hex(derInt(0)), '020100');
      expect(hex(derInt(127)), '02017f');
      expect(hex(derInt(128)), '02020080');
      expect(hex(derInt(256)), '02020100');
    });

    test('OBJECT IDENTIFIER of CMS signedData', () {
      expect(hex(derOid('1.2.840.113549.1.7.2')), '06092a864886f70d010702');
    });

    test('OBJECT IDENTIFIER of ML-DSA-87 uses the NIST arc', () {
      expect(hex(derOid('2.16.840.1.101.3.4.3.19')), '0609608648016503040313');
    });

    test('OBJECT IDENTIFIER refuses a first arc above 2', () {
      expect(() => derOid('3.1'), throwsArgumentError);
    });

    test('OBJECT IDENTIFIER refuses a second arc above 39 under 0 or 1', () {
      expect(() => derOid('1.40'), throwsArgumentError);
    });

    test('long-form lengths are minimal', () {
      expect(hex(derOctets(List.filled(128, 0)).sublist(0, 3)), '048180');
      expect(hex(derOctets(List.filled(300, 0)).sublist(0, 4)), '0482012c');
    });

    test('SET OF is sorted by encoding', () {
      expect(hex(derSet([derInt(2), derInt(1)])), '3106020101020102');
    });

    test('context tags: explicit constructed, implicit as given', () {
      expect(hex(derExplicit(0, derInt(1))), 'a003020101');
      expect(hex(derImplicit(0, [1, 2])), '80020102');
      expect(hex(derImplicit(1, [1, 2], constructed: true)), 'a1020102');
    });

    test('BIT STRING carries a zero unused-bit count', () {
      expect(hex(derTlv(kTagBitString, [0, 0xab])), '030200ab');
    });
  });

  group('round trips', () {
    test('every primitive reads back what was written', () {
      expect(derDecode(derInt(0)).asInt(), 0);
      expect(derDecode(derInt(1 << 40)).asInt(), 1 << 40);
      expect(
        derDecode(derOid('2.16.840.1.101.3.4.4.3')).asOid(),
        '2.16.840.1.101.3.4.4.3',
      );
      expect(
        derDecode(derOid('1.2.840.113549.1.9.16.3.30')).asOid(),
        '1.2.840.113549.1.9.16.3.30',
      );
      expect(derDecode(derOid('0.39')).asOid(), '0.39');
      expect(derDecode(derOctets([1, 2, 3])).asOctets(), [1, 2, 3]);
    });

    test('a long value uses the three-byte length form and reads back', () {
      final body = List.generate(70000, (i) => i & 0xff);
      final v = derDecode(derOctets(body));
      expect(v.asOctets(), body);
      expect(hex(derOctets(body).sublist(0, 5)), '0483011170');
    });

    test('nested structures expose their children in order', () {
      final v = derDecode(
        derSequence([
          derInt(3),
          derOctets([7]),
        ]),
      );
      expect(v.children, hasLength(2));
      expect(v.at(0).asInt(), 3);
      expect(v.at(1).asOctets(), [7]);
      expect(v.at(1).raw, derOctets([7]));
    });
  });

  group('rejects malformed input with IntegrityException', () {
    void rejects(String name, List<int> input, {int? maxLength}) {
      test(name, () {
        expect(
          () => derDecode(input, maxLength: maxLength ?? kDerMaxInput),
          throwsA(isA<IntegrityException>()),
        );
      });
    }

    rejects('indefinite length', hexBytes('3080000000'));
    rejects('long form for a short length', hexBytes('0481010100'));
    rejects(
      'leading zero in long-form length',
      hexBytes('04820080${'00' * 128}'),
    );
    rejects('length past the input', hexBytes('0405010203'));
    rejects('truncated length', hexBytes('048201'));
    rejects('trailing bytes after one value', hexBytes('0201010000'));
    rejects('empty input', const []);
    rejects('non-minimal integer', hexBytes('02020001'));
    rejects('non-minimal negative integer', hexBytes('0202ff80'));
    test('a negative integer parses but asInt refuses it', () {
      expect(
        () => derDecode(hexBytes('0201ff')).asInt(),
        throwsA(isA<IntegrityException>()),
      );
    });
    test('asInt reads up to 2^53 and refuses a larger integer', () {
      expect(derDecode(derInt(1 << 53)).asInt(), 1 << 53);
      expect(
        () => derDecode(derInt((1 << 53) + 1)).asInt(),
        throwsA(isA<IntegrityException>()),
      );
      expect(
        () => derDecode(derInt(1 << 56)).asInt(),
        throwsA(isA<IntegrityException>()),
      );
    });
    rejects('empty integer', hexBytes('0200'));
    rejects('SET out of DER order', hexBytes('3106020102020101'));
    rejects('SET with a repeated element', hexBytes('3106020101020101'));
    rejects('BIT STRING with unused bits', hexBytes('03020100'));
    rejects('OID ending mid-arc', hexBytes('060180'));
    rejects('OID with a padded arc', hexBytes('06032a8001'));
    rejects('high tag number form', hexBytes('1f0100'));
    rejects('end-of-contents tag', hexBytes('0000'));
    rejects('length field over four bytes', hexBytes('0485${'00' * 5}'));
    rejects('nesting past the limit', nested(kDerMaxDepth).toList());
    rejects('input past maxLength', derOctets([1, 2, 3, 4]), maxLength: 4);

    test('a constructed OCTET STRING is not a primitive one', () {
      expect(
        () => derDecode(hexBytes('2402040100')).asOctets(),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('accessors refuse the wrong tag', () {
      expect(
        () => derDecode(derInt(1)).asOid(),
        throwsA(isA<IntegrityException>()),
      );
      expect(
        () => derDecode(derOctets([1])).asInt(),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('nesting at the limit is accepted', () {
      expect(derDecode(nested(kDerMaxDepth - 1)).tag, kTagSequence);
    });
  });
}
