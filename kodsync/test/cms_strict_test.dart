import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/der.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

const _oidSignedData = '1.2.840.113549.1.7.2';
const _oidAuthEnveloped = '1.2.840.113549.1.9.16.1.23';
const _oidData = '1.2.840.113549.1.7.1';
const _oidContentType = '1.2.840.113549.1.9.3';
const _oidMessageDigest = '1.2.840.113549.1.9.4';
const _oidSigningTime = '1.2.840.113549.1.9.5';
const _oidSha512 = '2.16.840.1.101.3.4.2.3';
const _oidMlDsa87 = '2.16.840.1.101.3.4.3.19';
const _oidAes256Gcm = '2.16.840.1.101.3.4.1.46';
const _oidAes256Wrap = '2.16.840.1.101.3.4.1.45';

Uint8List _attr(String oid, List<int> value) => derSequence([
  derOid(oid),
  derSet([value]),
]);

/// A P1 over [content] whose signed attributes are [extraAttr] (or none)
/// plus contentType and messageDigest, signed by [key].
Future<Uint8List> _p1WithAttrs(
  SignKey key,
  List<int> content, {
  List<int>? extraAttr,
}) async {
  final digest = await sha512(content);
  final attrs = derSetBody([
    _attr(_oidContentType, derOid(_oidData)),
    _attr(_oidMessageDigest, derOctets(digest)),
    ?extraAttr,
  ]);
  final sig = await key.sign(derTlv(kTagSet, attrs));
  final si = derSequence([
    derInt(3),
    derImplicit(0, await cmsKeyId(key.publicKey)),
    derSequence([derOid(_oidSha512)]),
    derImplicit(0, attrs, constructed: true),
    derSequence([derOid(_oidMlDsa87)]),
    derOctets(sig),
  ]);
  return derSequence([
    derOid(_oidSignedData),
    derExplicit(
      0,
      derSequence([
        derInt(3),
        derSet([
          derSequence([derOid(_oidSha512)]),
        ]),
        derSequence([derOid(_oidData), derExplicit(0, derOctets(content))]),
        derSet([si]),
      ]),
    ),
  ]);
}

/// A P3 under [kek] whose content is [plain]. The authenticated attributes
/// are present only when [authAttrs] is set, and then they are the AAD.
Future<Uint8List> _p3(
  List<int> kek,
  List<int> keyId,
  List<int> plain, {
  required String contentType,
  required bool authAttrs,
}) async {
  final random = Random.secure();
  final cek = randomBytes(random, 32);
  final wrapped = await aesKeyWrap(kek, cek);
  final nonce = randomBytes(random, 12);
  final attrs = derSetBody([_attr(_oidContentType, derOid(contentType))]);
  final aad = authAttrs ? derTlv(kTagSet, attrs) : Uint8List(0);
  final box = await aes256GcmSeal(
    key: cek,
    nonce: nonce,
    aad: aad,
    plain: plain,
  );
  final ae = derSequence([
    derInt(0),
    derSet([
      derImplicit(
        2,
        cat([
          derInt(4),
          derSequence([derOctets(keyId)]),
          derSequence([derOid(_oidAes256Wrap)]),
          derOctets(wrapped),
        ]),
        constructed: true,
      ),
    ]),
    derSequence([
      derOid(contentType),
      derSequence([
        derOid(_oidAes256Gcm),
        derSequence([derOctets(nonce), derInt(16)]),
      ]),
      derImplicit(0, box.cipherText),
    ]),
    if (authAttrs) derImplicit(1, attrs, constructed: true),
    derOctets(box.tag),
  ]);
  return derSequence([derOid(_oidAuthEnveloped), derExplicit(0, ae)]);
}

void main() {
  group('P1 signed attributes are exactly the profile', () {
    test('contentType and messageDigest alone verify', () async {
      final key = SignKey.fromSeed(drawSignSeed(Random.secure()));
      final content = Uint8List.fromList([1, 2, 3]);
      final wire = await _p1WithAttrs(key, content);
      expect(await cmsVerify(wire, key.publicKey), content);
    });

    test('a signed signingTime attribute is refused', () async {
      final key = SignKey.fromSeed(drawSignSeed(Random.secure()));
      final wire = await _p1WithAttrs(
        key,
        [1, 2, 3],
        extraAttr: _attr(
          _oidSigningTime,
          derTlv(0x17, '260101000000Z'.codeUnits),
        ),
      );
      await expectLater(
        cmsVerify(wire, key.publicKey),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('AuthEnvelopedData of id-data has no authAttrs', () {
    test('an id-data envelope without authAttrs opens', () async {
      final kek = randomBytes(Random.secure(), 32);
      final keyId = randomBytes(Random.secure(), 32);
      final wire = await _p3(
        kek,
        keyId,
        [9, 8, 7],
        contentType: _oidData,
        authAttrs: false,
      );
      expect(await cmsOpenKek(wire, kek, keyId), [9, 8, 7]);
    });

    test('an id-data envelope with authAttrs is refused', () async {
      final kek = randomBytes(Random.secure(), 32);
      final keyId = randomBytes(Random.secure(), 32);
      final wire = await _p3(
        kek,
        keyId,
        [9, 8, 7],
        contentType: _oidData,
        authAttrs: true,
      );
      await expectLater(
        cmsOpenKek(wire, kek, keyId),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('wrap plaintext', () {
    const app = 'app';
    const pool = 'pool';
    const recipient = 'recovery';
    const epoch = 2;

    /// The plaintext of a wrap: epoch, key, naming and auth, then [trailing].
    Uint8List fields({int trailing = 0}) => cat([
      u32(epoch),
      randomBytes(Random.secure(), 64),
      randomBytes(Random.secure(), 64),
      randomBytes(Random.secure(), 64),
      randomBytes(Random.secure(), trailing),
    ]);

    /// [plain] sealed as a wrap under a fresh chain key, to a fresh KEM key.
    Future<(KemKey, Uint8List, Uint8List)> sealWrap(List<int> plain) async {
      final random = Random.secure();
      final chain = randomBytes(random, 64);
      final box = KemKey.fromSeed(drawKemSeed(random));
      final inner = await cmsSealTo(plain, box.publicKey, random);
      final blob = await sealSym(
        key: chain,
        label: 'wrap',
        context: cat([lpStr(app), lpStr(pool), lpStr(recipient), u32(epoch)]),
        plain: inner,
        random: random,
      );
      return (box, chain, blob);
    }

    test('a wrap of exactly the fields opens', () async {
      final (box, chain, blob) = await sealWrap(fields());
      final ek = await unwrapEpochKey(
        app: app,
        poolId: pool,
        recipient: recipient,
        box: box,
        chain: chain,
        epoch: epoch,
        blob: blob,
      );
      expect(ek.epoch, epoch);
    });

    test('a wrap with trailing bytes is refused', () async {
      final (box, chain, blob) = await sealWrap(fields(trailing: 5));
      await expectLater(
        unwrapEpochKey(
          app: app,
          poolId: pool,
          recipient: recipient,
          box: box,
          chain: chain,
          epoch: epoch,
          blob: blob,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'a wrap cut short after the AEAD passes is an integrity fault',
      () async {
        final whole = fields();
        final (box, chain, blob) = await sealWrap(
          whole.sublist(0, whole.length - 10),
        );
        await expectLater(
          unwrapEpochKey(
            app: app,
            poolId: pool,
            recipient: recipient,
            box: box,
            chain: chain,
            epoch: epoch,
            blob: blob,
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );
  });
}
