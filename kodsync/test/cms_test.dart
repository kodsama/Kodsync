import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/der.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

Uint8List hexBytes(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

Uint8List flipByte(List<int> bytes, int index) {
  final out = Uint8List.fromList(bytes);
  out[index] ^= 0x01;
  return out;
}

/// Whether [v] is constructed: bit 6 of its tag, the form bit.
bool _isConstructed(DerValue v) => v.tag & 0x20 != 0;

/// Rebuilds [v] with the node [target] replaced by [value]. Every other node
/// keeps its input bytes, so one edit is the only difference.
Uint8List reencode(DerValue v, DerValue target, Uint8List value) {
  if (identical(v, target)) return value;
  if (!_isConstructed(v)) return v.raw;
  return derTlv(
    v.tag,
    cat([for (final c in v.children) reencode(c, target, value)]),
  );
}

/// Replaces the node that [pick] finds in [bytes] with [value].
Uint8List replaceNode(
  List<int> bytes,
  DerValue Function(DerValue root) pick,
  Uint8List value,
) {
  final root = derDecode(bytes);
  return reencode(root, pick(root), value);
}

DerValue findAttr(DerValue attrs, String oid) =>
    attrs.children.firstWhere((a) => a.at(0).asOid() == oid);

const String _oidContentType = '1.2.840.113549.1.9.3';
const String _oidDigest = '1.2.840.113549.1.9.4';

/// Attribute SET of the P1 signer, from the signed bytes.
DerValue p1SignerAttrs(DerValue root) => root.at(1).at(0).at(3).at(0).at(3);

DerValue p1SignerInfo(DerValue root) => root.at(1).at(0).at(3).at(0);

Matcher integrity([String? text]) => text == null
    ? isA<IntegrityException>()
    : isA<IntegrityException>().having(
        (e) => e.message,
        'message',
        contains(text),
      );

Random rnd(int seed) => Random(seed);

void main() {
  final fixtures = jsonDecode(
    File('test/vectors/cms/keys.json').readAsStringSync(),
  ) as Map<String, dynamic>;
  Uint8List fx(String name) => hexBytes(fixtures[name] as String);

  late SignKey signKey;
  late SignKey otherSignKey;
  late KemKey kemKey;
  late KemKey otherKemKey;
  late Uint8List signPub;
  late Uint8List boxPub;
  final content = Uint8List.fromList(utf8.encode('signed body, 1 of 2'));

  setUpAll(() {
    signKey = SignKey.fromSeed(fx('signSeed'));
    otherSignKey = SignKey.fromSeed(List.filled(32, 0x42));
    kemKey = KemKey.fromSeed(fx('kemSeed'));
    otherKemKey = KemKey.fromSeed(List.filled(64, 0x17));
    signPub = signKey.publicKey;
    boxPub = kemKey.publicKey;
  });

  group('seeds and keys', () {
    test('a KEM seed gives a fixed raw public key', () {
      final seed = List.generate(64, (i) => i);
      final a = KemKey.fromSeed(seed);
      final b = KemKey.fromSeed(seed);
      expect(a.publicKey, b.publicKey);
      expect(a.publicKey, hasLength(kKemPubBytes));
      expect(a.seed, seed);
    });

    test('a KEM seed of the wrong length is refused', () {
      expect(() => KemKey.fromSeed(const [1, 2, 3]), throwsArgumentError);
    });

    test('a KEM decapsulation of a wrong-length ciphertext is refused', () {
      expect(
        () => kemKey.decapsulate(Uint8List(10)),
        throwsA(integrity('malformed KEM')),
      );
    });

    test('seed draws come from the passed Random at the right sizes', () {
      expect(drawSignSeed(rnd(1)), hasLength(32));
      expect(drawKemSeed(rnd(1)), hasLength(64));
      expect(drawSignSeed(rnd(1)), drawSignSeed(rnd(1)));
      expect(drawSignSeed(rnd(1)), isNot(drawSignSeed(rnd(2))));
    });

    test('a key identifier is 32 bytes of SHA-512 over the raw key', () async {
      final ski = await cmsKeyId(signPub);
      expect(ski, hasLength(32));
      expect(ski, await cmsKeyId(signPub));
      expect(ski, isNot(await cmsKeyId(otherSignKey.publicKey)));
    });
  });

  group('AES-256 key wrap, RFC 3394', () {
    test('section 4.6: 256 bits of key data under a 256-bit KEK', () async {
      final kek = hexBytes(
        '000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F',
      );
      final data = hexBytes(
        '00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F',
      );
      final wrapped = await aesKeyWrap(kek, data);
      expect(
        hex(wrapped),
        '28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21',
      );
      expect(await aesKeyUnwrap(kek, wrapped), data);
    });

    test('an unwrap under another KEK fails the initial value check', () async {
      final wrapped = await aesKeyWrap(List.filled(32, 1), List.filled(32, 2));
      await expectLater(
        aesKeyUnwrap(List.filled(32, 3), wrapped),
        throwsA(integrity('key wrap')),
      );
    });

    test('a flipped wrapped byte fails the check', () async {
      final wrapped = await aesKeyWrap(List.filled(32, 1), List.filled(32, 2));
      await expectLater(
        aesKeyUnwrap(List.filled(32, 1), flipByte(wrapped, 9)),
        throwsA(integrity('key wrap')),
      );
    });

    test(
      'input that is not a whole number of 64-bit blocks is refused',
      () async {
        await expectLater(
          aesKeyWrap(List.filled(32, 1), List.filled(20, 2)),
          throwsArgumentError,
        );
      },
    );
  });

  group('wireVerifies answers false for any malformed input', () {
    test('a signature by the key verifies', () async {
      final wire = await wireSign(signKey, content, rnd(20));
      expect(await wireVerifies(signPub, content, wire), isTrue);
    });

    test('a key one byte short is false, not a throw', () async {
      final wire = await wireSign(signKey, content, rnd(21));
      final short = Uint8List.sublistView(signPub, 0, signPub.length - 1);
      expect(await wireVerifies(short, content, wire), isFalse);
    });

    test('an empty key is false, not a throw', () async {
      final wire = await wireSign(signKey, content, rnd(22));
      expect(await wireVerifies(Uint8List(0), content, wire), isFalse);
    });

    test('a truncated wire is false, not a throw', () async {
      final wire = await wireSign(signKey, content, rnd(23));
      final cut = Uint8List.sublistView(wire, 0, wire.length - 10);
      expect(await wireVerifies(signPub, content, cut), isFalse);
    });
  });

  group('P1 SignedData with ML-DSA-87', () {
    test('signs and verifies, returning the content', () async {
      final signed = await cmsSign(content, signKey, rnd(3));
      expect(await cmsVerify(signed, signPub), content);
    });

    test('a verifying key that is not ML-DSA-87 sized is refused', () async {
      final signed = await cmsSign(content, signKey, rnd(3));
      await expectLater(
        cmsVerify(signed, List.filled(kSignPubBytes - 1, 1)),
        throwsArgumentError,
      );
    });

    test(
      'an empty body and a body past the 3-byte length form both verify',
      () async {
        final empty = await cmsSign(const [], signKey, rnd(4));
        expect(await cmsVerify(empty, signPub), isEmpty);
        final big = Uint8List(70000)..fillRange(0, 70000, 0x5a);
        final signed = await cmsSign(big, signKey, rnd(5));
        expect(await cmsVerify(signed, signPub), big);
      },
    );

    test(
      'structure: ML-DSA-87 SignerInfo v3 with SKI and no certificates',
      () async {
        final root = derDecode(await cmsSign(content, signKey, rnd(6)));
        final sd = root.at(1).at(0);
        expect(sd.at(0).asInt(), 3);
        expect(sd.children, hasLength(4));
        final si = p1SignerInfo(root);
        expect(si.at(0).asInt(), 3);
        expect(si.at(1).tag, derContextTag(0, constructed: false));
        expect(si.at(1).content, await cmsKeyId(signPub));
        expect(si.at(4).at(0).asOid(), '2.16.840.1.101.3.4.3.19');
        expect(si.at(4).children, hasLength(1));
      },
    );

    group('tampering', () {
      late Uint8List signed;

      setUpAll(() async {
        signed = await cmsSign(content, signKey, rnd(10));
      });

      test('the signed body changed', () async {
        final bad = replaceNode(
          signed,
          (r) => r.at(1).at(0).at(2).at(1).at(0),
          derOctets(flipByte(content, 0)),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test(
        'the signed body changed and the digest followed, signature kept',
        () async {
          final body = flipByte(content, 0);
          final digest = await sha512(body);
          var bad = replaceNode(
            signed,
            (r) => r.at(1).at(0).at(2).at(1).at(0),
            derOctets(body),
          );
          bad = replaceNode(
            bad,
            (r) => findAttr(p1SignerAttrs(r), _oidDigest).at(1).at(0),
            derOctets(digest),
          );
          await expectLater(
            cmsVerify(bad, signPub),
            throwsA(integrity('does not verify')),
          );
        },
      );

      test('the message digest attribute', () async {
        final bad = replaceNode(
          signed,
          (r) => findAttr(p1SignerAttrs(r), _oidDigest).at(1).at(0),
          derOctets(flipByte(await sha512(content), 3)),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the signature', () async {
        final sig = derDecode(signed).at(1).at(0).at(3).at(0).at(5).asOctets();
        final bad = replaceNode(
          signed,
          (r) => p1SignerInfo(r).at(5),
          derOctets(flipByte(sig, 100)),
        );
        await expectLater(
          () => cmsVerify(bad, signPub),
          throwsA(integrity('does not verify')),
        );
      });

      test('the signature truncated by one byte', () async {
        final sig = derDecode(signed).at(1).at(0).at(3).at(0).at(5).asOctets();
        final bad = replaceNode(
          signed,
          (r) => p1SignerInfo(r).at(5),
          derOctets(sig.sublist(0, sig.length - 1)),
        );
        await expectLater(
          cmsVerify(bad, signPub),
          throwsA(integrity('signature size')),
        );
      });

      test('the subject key identifier', () async {
        final ski = await cmsKeyId(signPub);
        final bad = replaceNode(
          signed,
          (r) => p1SignerInfo(r).at(1),
          derImplicit(0, flipByte(ski, 0)),
        );
        await expectLater(
          cmsVerify(bad, signPub),
          throwsA(integrity('not this key')),
        );
      });

      test('the contentType attribute names another type', () async {
        final bad = replaceNode(
          signed,
          (r) => findAttr(p1SignerAttrs(r), _oidContentType).at(1).at(0),
          derOid('1.2.840.113549.1.7.2'),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the digest algorithm is SHA-384, not SHA-512', () async {
        final sha384 = derSet([
          derSequence([derOid('2.16.840.1.101.3.4.2.2')]),
        ]);
        var bad = replaceNode(signed, (r) => r.at(1).at(0).at(1), sha384);
        bad = replaceNode(
          bad,
          (r) => p1SignerInfo(r).at(2),
          derSequence([derOid('2.16.840.1.101.3.4.2.2')]),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the signature algorithm is ML-DSA-44', () async {
        final bad = replaceNode(
          signed,
          (r) => p1SignerInfo(r).at(4),
          derSequence([derOid('2.16.840.1.101.3.4.3.17')]),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the SignedData version is 1', () async {
        final bad = replaceNode(signed, (r) => r.at(1).at(0).at(0), derInt(1));
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the encapsulated content type is not id-data', () async {
        final bad = replaceNode(
          signed,
          (r) => r.at(1).at(0).at(2).at(0),
          derOid('1.2.840.113549.1.7.2'),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the outer ContentInfo names another structure', () async {
        final bad = replaceNode(
          signed,
          (r) => r.at(0),
          derOid('1.2.840.113549.1.7.1'),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('a certificate set is present', () async {
        final sd = derDecode(signed).at(1).at(0);
        final bad = replaceNode(
          signed,
          (r) => r.at(1).at(0),
          derSequence([
            sd.at(0).raw,
            sd.at(1).raw,
            sd.at(2).raw,
            derImplicit(0, derSequence([]), constructed: true),
            sd.at(3).raw,
          ]),
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('an extra signer', () async {
        final other = derDecode(await cmsSign(content, otherSignKey, rnd(11)));
        final bothSigners = derSet([
          p1SignerInfo(derDecode(signed)).raw,
          p1SignerInfo(other).raw,
        ]);
        final bad = replaceNode(
          signed,
          (r) => r.at(1).at(0).at(3),
          bothSigners,
        );
        await expectLater(cmsVerify(bad, signPub), throwsA(integrity()));
      });

      test('the message digest attribute is missing, re-signed', () async {
        final attrs = derSetBody([
          derSequence([
            derOid(_oidContentType),
            derSet([derOid('1.2.840.113549.1.7.1')]),
          ]),
        ]);
        final sig = await signKey.sign(derTlv(kTagSet, attrs));
        final root = derDecode(signed);
        final si = p1SignerInfo(root);
        final bad = replaceNode(
          signed,
          (r) => p1SignerInfo(r),
          derSequence([
            si.at(0).raw,
            si.at(1).raw,
            si.at(2).raw,
            derImplicit(0, attrs, constructed: true),
            si.at(4).raw,
            derOctets(Uint8List.sublistView(sig, 1)),
          ]),
        );
        await expectLater(
          cmsVerify(bad, signPub),
          throwsA(integrity('incomplete')),
        );
      });

      test('a signature by another key under our SKI', () async {
        final otherSig = await otherSignKey.sign(
          derTlv(kTagSet, p1SignerAttrs(derDecode(signed)).content),
        );
        final bad = replaceNode(
          signed,
          (r) => p1SignerInfo(r).at(5),
          derOctets(otherSig),
        );
        await expectLater(
          () => cmsVerify(bad, signPub),
          throwsA(integrity('does not verify')),
        );
      });

      test('verifying under another key', () async {
        await expectLater(
          cmsVerify(signed, otherSignKey.publicKey),
          throwsA(integrity('not this key')),
        );
      });

      test('a truncated structure', () async {
        await expectLater(
          cmsVerify(signed.sublist(0, signed.length - 1), signPub),
          throwsA(integrity()),
        );
      });

      test('trailing bytes', () async {
        await expectLater(
          cmsVerify([...signed, 0], signPub),
          throwsA(integrity('trailing')),
        );
      });
    });
  });

  group('P2 AuthEnvelopedData to an ML-KEM-1024 key', () {
    test('round trip, including an empty and a large body', () async {
      final sealed = await cmsSealTo(content, boxPub, rnd(20));
      expect(await cmsOpenWith(sealed, kemKey), content);
      final empty = await cmsSealTo(const [], boxPub, rnd(21));
      expect(await cmsOpenWith(empty, kemKey), isEmpty);
      final big = Uint8List(40000)..fillRange(0, 40000, 7);
      expect(
        await cmsOpenWith(await cmsSealTo(big, boxPub, rnd(22)), kemKey),
        big,
      );
    });

    test('each seal is fresh: same body, different bytes', () async {
      final a = await cmsSealTo(content, boxPub, rnd(23));
      final b = await cmsSealTo(content, boxPub, rnd(24));
      expect(a, isNot(b));
    });

    test('the recipient is the ML-KEM-1024 key and the KEM ciphertext is 1568 bytes', () async {
      final root = derDecode(await cmsSealTo(content, boxPub, rnd(25)));
      final ae = root.at(1).at(0);
      expect(ae.at(0).asInt(), 0);
      final ori = ae.at(1).at(0);
      expect(ori.tag, derContextTag(4));
      expect(ori.at(0).asOid(), '1.2.840.113549.1.9.16.13.3');
      final kemri = ori.at(1);
      expect(kemri.at(2).at(0).asOid(), '2.16.840.1.101.3.4.4.3');
      expect(kemri.at(3).asOctets(), hasLength(1568));
      expect(kemri.at(4).at(0).asOid(), '1.2.840.113549.1.9.16.3.30');
    });

    test('a wrong recipient key cannot open it', () async {
      final sealed = await cmsSealTo(content, boxPub, rnd(26));
      await expectLater(
        cmsOpenWith(sealed, otherKemKey),
        throwsA(integrity('not sent to this key')),
      );
    });

    test('a box key that is not ML-KEM is refused on seal', () async {
      await expectLater(
        () => cmsSealTo(
          content,
          Uint8List(kKemPubBytes)..fillRange(0, kKemPubBytes, 0xff),
          rnd(27),
        ),
        throwsA(integrity()),
      );
    });

    group('tampering', () {
      late Uint8List sealed;

      setUpAll(() async {
        sealed = await cmsSealTo(content, boxPub, rnd(30));
      });

      DerValue kemri(DerValue r) => r.at(1).at(0).at(1).at(0).at(1);

      test('the recipient key identifier changed', () async {
        final bad = replaceNode(
          sealed,
          (r) => kemri(r).at(1),
          derImplicit(0, List.filled(32, 0)),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('not sent to this key')),
        );
      });

      test('the KEM ciphertext', () async {
        final ct = kemri(derDecode(sealed)).at(3).asOctets();
        final bad = replaceNode(
          sealed,
          (r) => kemri(r).at(3),
          derOctets(flipByte(ct, 500)),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('the wrapped content key', () async {
        final wk = kemri(derDecode(sealed)).at(7).asOctets();
        final bad = replaceNode(
          sealed,
          (r) => kemri(r).at(7),
          derOctets(flipByte(wk, 5)),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('key wrap')),
        );
      });

      test('kekLength is 31', () async {
        final bad = replaceNode(sealed, (r) => kemri(r).at(5), derInt(31));
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('kekLength')),
        );
      });

      test('the KDF is HKDF-SHA-256', () async {
        final bad = replaceNode(
          sealed,
          (r) => kemri(r).at(4),
          derSequence([derOid('1.2.840.113549.1.9.16.3.28')]),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('the wrap is AES-128', () async {
        final bad = replaceNode(
          sealed,
          (r) => kemri(r).at(6),
          derSequence([derOid('2.16.840.1.101.3.4.1.5')]),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('the KEM is ML-KEM-768', () async {
        final bad = replaceNode(
          sealed,
          (r) => kemri(r).at(2),
          derSequence([derOid('2.16.840.1.101.3.4.4.2')]),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('the KEMRecipientInfo carries a UKM', () async {
        final bad = replaceNode(
          sealed,
          (r) => kemri(r),
          derSequence([
            ...kemri(derDecode(sealed)).children.map((c) => c.raw),
            derExplicit(0, derOctets([1, 2, 3])),
          ]),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('the recipient is another RecipientInfo kind', () async {
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(1).at(0),
          derImplicit(2, [0x02, 0x01, 0x04], constructed: true),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('the OtherRecipientInfo OID', () async {
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(1).at(0).at(0),
          derOid('1.2.840.113549.1.9.16.13.4'),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('not KEMRecipientInfo')),
        );
      });

      test('the content ciphertext', () async {
        final ct = derDecode(sealed).at(1).at(0).at(2).at(2).content;
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(2).at(2),
          derImplicit(0, flipByte(ct, 2)),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('authenticate')),
        );
      });

      test('the GCM nonce', () async {
        final nonce = derDecode(sealed)
            .at(1)
            .at(0)
            .at(2)
            .at(1)
            .at(1)
            .at(0)
            .asOctets();
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(2).at(1).at(1).at(0),
          derOctets(flipByte(nonce, 0)),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('authenticate')),
        );
      });

      test('the GCM ICV length is 12', () async {
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(2).at(1).at(1),
          derSequence([
            derOctets(
              derDecode(sealed).at(1).at(0).at(2).at(1).at(1).at(0).asOctets(),
            ),
            derInt(12),
          ]),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('GCM parameters')),
        );
      });

      test('the MAC', () async {
        final mac = derDecode(sealed).at(1).at(0).at(3).asOctets();
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(3),
          derOctets(flipByte(mac, 15)),
        );
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('authenticate')),
        );
      });

      test('the AuthEnvelopedData version is 2', () async {
        final bad = replaceNode(sealed, (r) => r.at(1).at(0).at(0), derInt(2));
        await expectLater(
          cmsOpenWith(bad, kemKey),
          throwsA(integrity('version')),
        );
      });

      test('unauthenticated attributes are present', () async {
        final root = derDecode(sealed);
        final ae = root.at(1).at(0);
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0),
          derSequence([
            for (final c in ae.children) c.raw,
            derImplicit(
              2,
              derSet([derOid(_oidContentType)]),
              constructed: true,
            ),
          ]),
        );
        await expectLater(cmsOpenWith(bad, kemKey), throwsA(integrity()));
      });

      test('a truncated structure', () async {
        await expectLater(
          cmsOpenWith(sealed.sublist(0, sealed.length - 3), kemKey),
          throwsA(integrity()),
        );
      });

      test('trailing bytes', () async {
        await expectLater(
          cmsOpenWith([...sealed, 0, 0], kemKey),
          throwsA(integrity('trailing')),
        );
      });
    });
  });

  group('P3 AuthEnvelopedData under a KEK', () {
    final kek = fx('kek');
    final keyId = fx('keyId');

    test('round trip, with and without content', () async {
      final sealed = await cmsSealKek(content, kek, keyId, rnd(40));
      expect(await cmsOpenKek(sealed, kek, keyId), content);
      final empty = await cmsSealKek(const [], kek, keyId, rnd(41));
      expect(await cmsOpenKek(empty, kek, keyId), isEmpty);
    });

    test(
      'the structure is version 0 with KEKRecipientInfo version 4',
      () async {
        final root = derDecode(await cmsSealKek(content, kek, keyId, rnd(42)));
        expect(root.at(1).at(0).at(0).asInt(), 0);
        final kekri = root.at(1).at(0).at(1).at(0);
        expect(kekri.tag, derContextTag(2));
        expect(kekri.at(0).asInt(), 4);
        expect(kekri.at(1).at(0).asOctets(), keyId);
        expect(kekri.at(2).at(0).asOid(), '2.16.840.1.101.3.4.1.45');
      },
    );

    test('a wrong KEK fails the key wrap check', () async {
      final sealed = await cmsSealKek(content, kek, keyId, rnd(43));
      await expectLater(
        cmsOpenKek(sealed, List.filled(32, 0), keyId),
        throwsA(integrity('key wrap')),
      );
    });

    test('a ciphertext moved to another key identifier fails', () async {
      final sealed = await cmsSealKek(content, kek, keyId, rnd(44));
      await expectLater(
        cmsOpenKek(sealed, kek, List.filled(16, 0xee)),
        throwsA(integrity('key identifier')),
      );
    });

    test('a KEK of the wrong length is refused', () async {
      await expectLater(
        cmsSealKek(content, const [1, 2], keyId, rnd(45)),
        throwsArgumentError,
      );
    });

    group('tampering', () {
      late Uint8List sealed;

      setUpAll(() async {
        sealed = await cmsSealKek(content, kek, keyId, rnd(50));
      });

      test('the encrypted content', () async {
        final ct = derDecode(sealed).at(1).at(0).at(2).at(2).content;
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(2).at(2),
          derImplicit(0, flipByte(ct, 0)),
        );
        await expectLater(
          cmsOpenKek(bad, kek, keyId),
          throwsA(integrity('authenticate')),
        );
      });

      test('the MAC', () async {
        final mac = derDecode(sealed).at(1).at(0).at(3).asOctets();
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(3),
          derOctets(flipByte(mac, 0)),
        );
        await expectLater(
          cmsOpenKek(bad, kek, keyId),
          throwsA(integrity('authenticate')),
        );
      });

      test('the wrapped content key', () async {
        final wk = derDecode(sealed).at(1).at(0).at(1).at(0).at(3).asOctets();
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(1).at(0).at(3),
          derOctets(flipByte(wk, 20)),
        );
        await expectLater(
          cmsOpenKek(bad, kek, keyId),
          throwsA(integrity('key wrap')),
        );
      });

      test('the KEKRecipientInfo version is 3', () async {
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(1).at(0).at(0),
          derInt(3),
        );
        await expectLater(
          cmsOpenKek(bad, kek, keyId),
          throwsA(integrity('version')),
        );
      });

      test('the key wrap algorithm is AES-128', () async {
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(1).at(0).at(2),
          derSequence([derOid('2.16.840.1.101.3.4.1.5')]),
        );
        await expectLater(cmsOpenKek(bad, kek, keyId), throwsA(integrity()));
      });

      test('the encrypted content algorithm is not AES-256-GCM', () async {
        final bad = replaceNode(
          sealed,
          (r) => r.at(1).at(0).at(2).at(1).at(0),
          derOid('2.16.840.1.101.3.4.1.42'),
        );
        await expectLater(cmsOpenKek(bad, kek, keyId), throwsA(integrity()));
      });
    });

    group('key packages', () {
      final signSeed = List.generate(32, (i) => 0xa0 + i);
      final kemSeed = List.generate(64, (i) => 0x30 + (i % 50));

      test(
        'a sealed key package opens as a key package and not as data',
        () async {
          final pkg = cmsEncodeKeyPackage(signSeed, kemSeed);
          final sealed = await cmsSealKek(
            pkg,
            kek,
            keyId,
            rnd(60),
            contentType: kOidKeyPackage,
          );
          final opened = await cmsOpenKek(
            sealed,
            kek,
            keyId,
            contentType: kOidKeyPackage,
          );
          final keys = cmsDecodeKeyPackage(opened);
          expect(keys.signSeed, signSeed);
          expect(keys.kemSeed, kemSeed);
          await expectLater(
            cmsOpenKek(sealed, kek, keyId),
            throwsA(integrity('content type')),
          );
        },
      );

      test(
        'a key package without its authenticated content type is refused',
        () async {
          final sealed = await cmsSealKek(
            cmsEncodeKeyPackage(signSeed, kemSeed),
            kek,
            keyId,
            rnd(61),
            contentType: kOidKeyPackage,
          );
          final ae = derDecode(sealed).at(1).at(0);
          final bad = replaceNode(
            sealed,
            (r) => r.at(1).at(0),
            derSequence([
              ae.at(0).raw,
              ae.at(1).raw,
              ae.at(2).raw,
              ae.at(4).raw,
            ]),
          );
          await expectLater(
            cmsOpenKek(bad, kek, keyId, contentType: kOidKeyPackage),
            throwsA(integrity('authAttrs required')),
          );
        },
      );
    });
  });

  group('overheads stay within the published bounds', () {
    final sign = SignKey.fromSeed(Uint8List(32)..[0] = 5);
    final kem = KemKey.fromSeed(Uint8List(64)..[0] = 5);
    final symKey = Uint8List(64)..[0] = 5;
    final ctx = Uint8List.fromList(utf8.encode('record-context'));

    for (final n in [0, 196, 65536]) {
      test('a body of $n bytes', () async {
        final body = Uint8List(n);
        final p1 = await cmsSign(body, sign, rnd(40));
        final p2 = await cmsSealTo(body, kem.publicKey, rnd(41));
        final p3 = await sealSym(
          key: symKey,
          label: 'record',
          context: ctx,
          plain: body,
          random: rnd(42),
        );
        // Measured bound on what a P1 signature adds to its content.
        expect(p1.length - n, lessThanOrEqualTo(4884));
        expect(p2.length - n, lessThanOrEqualTo(kSealToOverhead));
        expect(p3.length - n, lessThanOrEqualTo(kSymOverhead));
      });
    }

    test(
      'a 4 MiB P3 body, the largest blob chunk, fits kSymOverhead',
      () async {
        final body = Uint8List(4 * 1024 * 1024);
        final p3 = await sealSym(
          key: symKey,
          label: 'blob-chunk',
          context: ctx,
          plain: body,
          random: rnd(43),
        );
        expect(p3.length - body.length, lessThanOrEqualTo(kSymOverhead));
      },
    );
  });

  group('P4 private keys as seeds', () {
    final signSeed = List.generate(32, (i) => i);
    final kemSeed = List.generate(64, (i) => 255 - i);

    test('a key package round trips its two seeds', () {
      final keys = cmsDecodeKeyPackage(cmsEncodeKeyPackage(signSeed, kemSeed));
      expect(keys.signSeed, signSeed);
      expect(keys.kemSeed, kemSeed);
    });

    test('the sign key holds the seed as [0] IMPLICIT, RFC 9881', () {
      final key = derDecode(cmsEncodeSignKey(signSeed));
      expect(key.at(0).asInt(), 0);
      expect(key.at(1).at(0).asOid(), '2.16.840.1.101.3.4.3.19');
      expect(key.at(1).children, hasLength(1));
      expect(hex(key.at(2).asOctets()), '8020${hex(signSeed)}');
    });

    test('the KEM key holds the 64-byte seed, RFC 9935', () {
      final key = derDecode(cmsEncodeKemKey(kemSeed));
      expect(key.at(1).at(0).asOid(), '2.16.840.1.101.3.4.4.3');
      expect(hex(key.at(2).asOctets()), '8040${hex(kemSeed)}');
    });

    test('seeds of the wrong length are refused on encode', () {
      expect(() => cmsEncodeSignKey(List.filled(31, 0)), throwsArgumentError);
      expect(() => cmsEncodeKemKey(List.filled(32, 0)), throwsArgumentError);
    });

    test('a both-form private key is refused', () {
      final key = derDecode(cmsEncodeSignKey(signSeed));
      final both = derSequence([
        derInt(0),
        key.at(1).raw,
        derOctets(derExplicit(2, derSequence([derOctets(signSeed)]))),
      ]);
      expect(
        () =>
            cmsDecodeKeyPackage(derSequence([both, cmsEncodeKemKey(kemSeed)])),
        throwsA(integrity('not a seed')),
      );
    });

    test('keys out of order are refused', () {
      expect(
        () => cmsDecodeKeyPackage(
          derSequence([cmsEncodeKemKey(kemSeed), cmsEncodeSignKey(signSeed)]),
        ),
        throwsA(integrity()),
      );
    });

    test('a third key is refused', () {
      expect(
        () => cmsDecodeKeyPackage(
          derSequence([
            cmsEncodeSignKey(signSeed),
            cmsEncodeKemKey(kemSeed),
            cmsEncodeKemKey(kemSeed),
          ]),
        ),
        throwsA(integrity()),
      );
    });

    test('version 1 is refused', () {
      final key = derDecode(cmsEncodeSignKey(signSeed));
      final v1 = derSequence([derInt(1), key.at(1).raw, key.at(2).raw]);
      expect(
        () => cmsDecodeKeyPackage(derSequence([v1, cmsEncodeKemKey(kemSeed)])),
        throwsA(integrity('version')),
      );
    });
  });

  group('interop with OpenSSL 3.5.9', () {
    test('the fixture seeds derive the fixture public keys', () {
      expect(SignKey.fromSeed(fx('signSeed')).publicKey, signPub0(fixtures));
      expect(KemKey.fromSeed(fx('kemSeed')).publicKey, fx('kemPub'));
    });

    test('OpenSSL CMS -sign output verifies here', () async {
      final bytes = File('test/vectors/cms/openssl_p1.der').readAsBytesSync();
      expect(
        await cmsVerify(bytes, signPub0(fixtures)),
        utf8.encode(fixtures['content'] as String),
      );
    });

    test('OpenSSL CMS -encrypt with a secret key opens here', () async {
      final bytes = File('test/vectors/cms/openssl_p3.der').readAsBytesSync();
      expect(
        await cmsOpenKek(bytes, fx('kek'), fx('keyId')),
        utf8.encode(fixtures['content'] as String),
      );
    });
  });
}

Uint8List signPub0(Map<String, dynamic> fixtures) =>
    hexBytes(fixtures['signPub'] as String);
