import 'dart:math';
import 'dart:typed_data';

import 'codec.dart';
import 'crypto.dart';
import 'der.dart';
import 'errors.dart';

/// CMS containers for the CNSA 2.0 profiles. P1 signs (SignedData, ML-DSA-87,
/// RFC 9882). P2 seals to an ML-KEM-1024 key (AuthEnvelopedData with
/// KEMRecipientInfo, RFC 5083, 9629, 9936). P3 seals under a symmetric KEK
/// (AuthEnvelopedData with KEKRecipientInfo). P4 holds private keys as seeds
/// (OneAsymmetricKey, RFC 5958, 9881, 9935).

/// Bytes a seal adds to its content, as bounds for sizing server limits. They
/// hold for bodies up to 8 MiB (P1), 64 KiB (P2) and 4 MiB (P3). Measured:
/// P1 4869 empty, 4881 from 64 KiB up; P2 1813 empty, 1822 at 64 KiB; P3 188
/// empty, 200 at 4 MiB.
const int kSealToOverhead = 1830;
const int kSymOverhead = 200;

/// Content type of a key package sealed with [cmsSealKek].
const String kOidKeyPackage = '2.16.840.1.101.2.1.2.78.5';

/// The content type of ordinary bodies.
const String kOidData = '1.2.840.113549.1.7.1';

const String _oidSignedData = '1.2.840.113549.1.7.2';
const String _oidAuthEnveloped = '1.2.840.113549.1.9.16.1.23';
const String _oidContentTypeAttr = '1.2.840.113549.1.9.3';
const String _oidMessageDigestAttr = '1.2.840.113549.1.9.4';
const String _oidSha512 = '2.16.840.1.101.3.4.2.3';
const String _oidMlDsa87 = '2.16.840.1.101.3.4.3.19';
const String _oidMlKem1024 = '2.16.840.1.101.3.4.4.3';
const String _oidOriKem = '1.2.840.113549.1.9.16.13.3';
const String _oidHkdfSha512 = '1.2.840.113549.1.9.16.3.30';
const String _oidAes256Wrap = '2.16.840.1.101.3.4.1.45';
const String _oidAes256Gcm = '2.16.840.1.101.3.4.1.46';

const int _kekBytes = 32;
const int _wrappedKeyBytes = _kekBytes + 8;

/// Key identifier of a public key or of a symmetric context: the first 32
/// bytes of SHA-512 over the raw bytes.
Future<Uint8List> cmsKeyId(List<int> bytes) async {
  final digest = await sha512(bytes);
  return Uint8List.sublistView(digest, 0, 32);
}

/// P1: SignedData over [eContent], signed by [key] with signed attributes
/// (contentType, messageDigest). The signature covers the DER SET of the
/// attributes.
Future<Uint8List> cmsSign(
  List<int> eContent,
  SignKey key,
  Random random,
) async {
  final content = Uint8List.fromList(eContent);
  final ski = await cmsKeyId(key.publicKey);
  final digest = await sha512(content);
  final signedAttrs = derSetBody([
    _attribute(_oidContentTypeAttr, derOid(kOidData)),
    _attribute(_oidMessageDigestAttr, derOctets(digest)),
  ]);
  final sig = await key.sign(derTlv(kTagSet, signedAttrs));
  final signerInfo = derSequence([
    derInt(3),
    derImplicit(0, ski),
    _algId(_oidSha512),
    derImplicit(0, signedAttrs, constructed: true),
    _algId(_oidMlDsa87),
    derOctets(sig),
  ]);
  final signedData = derSequence([
    derInt(3),
    derSet([_algId(_oidSha512)]),
    derSequence([derOid(kOidData), derExplicit(0, derOctets(content))]),
    derSet([signerInfo]),
  ]);
  return _contentInfo(_oidSignedData, signedData);
}

/// Checks [bytes] as P1 under [signPub] and returns the signed content. Throws
/// [IntegrityException] for any structure, digest, signer or signature fault.
Future<Uint8List> cmsVerify(List<int> bytes, List<int> signPub) async {
  if (signPub.length != kSignPubBytes) {
    throw ArgumentError.value(signPub, 'signPub', 'not an ML-DSA-87 key');
  }
  final signedData = _unwrapContentInfo(derDecode(bytes), _oidSignedData);
  final sd = _fields(signedData, kTagSequence, 4);
  if (sd[0].asInt() != 3) throw const IntegrityException('SignedData version');
  _expectSetOfAlg(sd[1], _oidSha512);
  final encap = _fields(sd[2], kTagSequence, 2);
  if (encap[0].asOid() != kOidData) {
    throw const IntegrityException('SignedData content type');
  }
  final eContent = _fields(encap[1], derContextTag(0), 1)[0].asOctets();

  final signers = _fields(sd[3], kTagSet, 1);
  final si = _fields(signers[0], kTagSequence, 6);
  if (si[0].asInt() != 3) throw const IntegrityException('SignerInfo version');
  if (si[1].tag != derContextTag(0, constructed: false)) {
    throw const IntegrityException('SignerInfo identifier');
  }
  if (!constantTimeEquals(si[1].content, await cmsKeyId(signPub))) {
    throw const IntegrityException('signer is not this key');
  }
  _expectAlg(si[2], _oidSha512);
  if (si[3].tag != derContextTag(0)) {
    throw const IntegrityException('signed attributes missing');
  }
  final attrs = si[3].children;
  derCheckSetOrder(attrs);
  Uint8List? digest;
  var contentTypes = 0;
  for (final attr in attrs) {
    final pair = _fields(attr, kTagSequence, 2);
    final oid = pair[0].asOid();
    final values = _fields(pair[1], kTagSet, 1);
    if (oid == _oidContentTypeAttr) {
      contentTypes++;
      if (values[0].asOid() != kOidData) {
        throw const IntegrityException('contentType attribute');
      }
    } else if (oid == _oidMessageDigestAttr) {
      if (digest != null) throw const IntegrityException('duplicate digest');
      digest = values[0].asOctets();
    } else {
      throw const IntegrityException('unexpected signed attribute');
    }
  }
  if (contentTypes != 1 || digest == null) {
    throw const IntegrityException('signed attributes incomplete');
  }
  if (!constantTimeEquals(digest, await sha512(eContent))) {
    throw const IntegrityException('message digest does not match');
  }
  _expectAlg(si[4], _oidMlDsa87);
  final sig = si[5].asOctets();
  if (sig.length != kSignatureBytes) {
    throw const IntegrityException('signature size');
  }
  final ok = await verifySignature(
    Uint8List.fromList(signPub),
    derTlv(kTagSet, si[3].content),
    sig,
  );
  if (!ok) throw const IntegrityException('signature does not verify');
  return eContent;
}

/// The content of P1 [bytes] without checking the signature. Only for reading
/// a structure whose signer is not known yet; a caller that trusts the content
/// must still run [cmsVerify]. Throws [IntegrityException] for a bad structure.
Uint8List cmsEContent(List<int> bytes) {
  final sd = _fields(
    _unwrapContentInfo(derDecode(bytes), _oidSignedData),
    kTagSequence,
    4,
  );
  final encap = _fields(sd[2], kTagSequence, 2);
  return _fields(encap[1], derContextTag(0), 1)[0].asOctets();
}

/// P2: [plaintext] sealed to the raw ML-KEM-1024 key [boxPub]. The CEK is
/// random and single use. The KEK is HKDF-SHA-512 of the ML-KEM shared secret
/// over the DER CMSORIforKEMOtherInfo (RFC 9629 section 5).
Future<Uint8List> cmsSealTo(
  List<int> plaintext,
  List<int> boxPub,
  Random random,
) async {
  final enc = await encapsulate(Uint8List.fromList(boxPub));
  final cek = randomBytes(random, _kekBytes);
  final kek = await _kemKek(enc.secret, _kemOtherInfo());
  final wrapped = await aesKeyWrap(kek, cek);
  final kemri = derSequence([
    derInt(0),
    derImplicit(0, await cmsKeyId(boxPub)),
    _algId(_oidMlKem1024),
    derOctets(enc.ct),
    _algId(_oidHkdfSha512),
    derInt(_kekBytes),
    _algId(_oidAes256Wrap),
    derOctets(wrapped),
  ]);
  final ori = derImplicit(
    4,
    cat([derOid(_oidOriKem), kemri]),
    constructed: true,
  );
  return _authEnveloped(plaintext, cek, ori, kOidData, random);
}

/// Opens P2 [bytes] sent to [key].
Future<Uint8List> cmsOpenWith(List<int> bytes, KemKey key) async {
  final env = _openEnvelope(bytes, kOidData, kDerMaxInput);
  final ori = _fields(env.recipient, derContextTag(4), 2);
  if (ori[0].asOid() != _oidOriKem) {
    throw const IntegrityException('recipient is not KEMRecipientInfo');
  }
  final f = _fields(ori[1], kTagSequence, 8);
  if (f[0].asInt() != 0) {
    throw const IntegrityException('KEMRecipientInfo version');
  }
  if (f[1].tag != derContextTag(0, constructed: false)) {
    throw const IntegrityException('recipient identifier');
  }
  if (!constantTimeEquals(f[1].content, await cmsKeyId(key.publicKey))) {
    throw const IntegrityException('not sent to this key');
  }
  _expectAlg(f[2], _oidMlKem1024);
  final kemct = f[3].asOctets();
  _expectAlg(f[4], _oidHkdfSha512);
  if (f[5].asInt() != _kekBytes) throw const IntegrityException('kekLength');
  _expectAlg(f[6], _oidAes256Wrap);
  final wrapped = f[7].asOctets();
  if (wrapped.length != _wrappedKeyBytes) {
    throw const IntegrityException('encryptedKey size');
  }
  final ss = key.decapsulate(kemct);
  final kek = await _kemKek(ss, _kemOtherInfo());
  final cek = await aesKeyUnwrap(kek, wrapped);
  return _openContent(env, cek);
}

/// P3: [plaintext] sealed under [kek], a 32-byte key the caller derived, with
/// [keyId] as the KEKIdentifier. The caller binds slot context into [kek] and
/// [keyId], so a ciphertext moved elsewhere fails to open.
Future<Uint8List> cmsSealKek(
  List<int> plaintext,
  List<int> kek,
  List<int> keyId,
  Random random, {
  String contentType = kOidData,
}) async {
  _checkKek(kek);
  if (keyId.isEmpty) throw ArgumentError.value(keyId, 'keyId', 'empty');
  final cek = randomBytes(random, _kekBytes);
  final wrapped = await aesKeyWrap(kek, cek);
  final kekri = derImplicit(
    2,
    cat([
      derInt(4),
      derSequence([derOctets(keyId)]),
      _algId(_oidAes256Wrap),
      derOctets(wrapped),
    ]),
    constructed: true,
  );
  return _authEnveloped(plaintext, cek, kekri, contentType, random);
}

/// Opens P3 [bytes] sealed under [kek] with [keyId].
Future<Uint8List> cmsOpenKek(
  List<int> bytes,
  List<int> kek,
  List<int> keyId, {
  String contentType = kOidData,
  int maxLength = kDerMaxInput,
}) async {
  _checkKek(kek);
  final env = _openEnvelope(bytes, contentType, maxLength);
  final f = _fields(env.recipient, derContextTag(2), 4);
  if (f[0].asInt() != 4) {
    throw const IntegrityException('KEKRecipientInfo version');
  }
  final id = _fields(f[1], kTagSequence, 1)[0].asOctets();
  if (!constantTimeEquals(id, keyId)) {
    throw const IntegrityException('wrong key identifier');
  }
  _expectAlg(f[2], _oidAes256Wrap);
  final wrapped = f[3].asOctets();
  if (wrapped.length != _wrappedKeyBytes) {
    throw const IntegrityException('encryptedKey size');
  }
  final cek = await aesKeyUnwrap(kek, wrapped);
  return _openContent(env, cek);
}

/// OneAsymmetricKey holding an ML-DSA-87 seed (RFC 9881, seed CHOICE [0]).
Uint8List cmsEncodeSignKey(List<int> seed) {
  if (seed.length != kSignSeedBytes) {
    throw ArgumentError.value(seed.length, 'seed', 'must be 32 bytes');
  }
  return _oneAsymmetricKey(_oidMlDsa87, seed);
}

/// OneAsymmetricKey holding an ML-KEM-1024 seed (RFC 9935, seed CHOICE [0]).
Uint8List cmsEncodeKemKey(List<int> seed) {
  if (seed.length != kKemSeedBytes) {
    throw ArgumentError.value(seed.length, 'seed', 'must be 64 bytes');
  }
  return _oneAsymmetricKey(_oidMlKem1024, seed);
}

/// The key package content: the sign key, then the box key.
Uint8List cmsEncodeKeyPackage(List<int> signSeed, List<int> kemSeed) =>
    derSequence([cmsEncodeSignKey(signSeed), cmsEncodeKemKey(kemSeed)]);

/// Reads a key package written by [cmsEncodeKeyPackage].
({Uint8List signSeed, Uint8List kemSeed}) cmsDecodeKeyPackage(List<int> der) {
  final pkg = _fields(derDecode(der), kTagSequence, 2);
  return (
    signSeed: _seedOf(pkg[0], _oidMlDsa87, kSignSeedBytes),
    kemSeed: _seedOf(pkg[1], _oidMlKem1024, kKemSeedBytes),
  );
}

Uint8List _oneAsymmetricKey(String oid, List<int> seed) =>
    derSequence([derInt(0), _algId(oid), derOctets(derImplicit(0, seed))]);

Uint8List _seedOf(DerValue v, String oid, int length) {
  final f = _fields(v, kTagSequence, 3);
  if (f[0].asInt() != 0) {
    throw const IntegrityException('OneAsymmetricKey version');
  }
  _expectAlg(f[1], oid);
  final choice = derDecode(f[2].asOctets());
  if (choice.tag != derContextTag(0, constructed: false) ||
      choice.content.length != length) {
    throw const IntegrityException('private key is not a seed');
  }
  return Uint8List.fromList(choice.content);
}

/// The DER CMSORIforKEMOtherInfo: wrap, then kekLength, no ukm.
Uint8List _kemOtherInfo() =>
    derSequence([_algId(_oidAes256Wrap), derInt(_kekBytes)]);

Future<Uint8List> _kemKek(Uint8List ss, Uint8List info) =>
    hkdfSha512(ss, salt: const [], info: info, length: _kekBytes);

/// P3 under [key], a symmetric key of any length. The KEK is
/// HKDF-SHA-512 of [key] over [label] and [context], so a ciphertext opens
/// only under the same label and context it was sealed with: moving it to
/// another slot fails. The keyIdentifier names the same context.
Future<Uint8List> sealSym({
  required List<int> key,
  required String label,
  required List<int> context,
  required List<int> plain,
  required Random random,
}) async {
  final kek = await derive(key, label, [context], _kekBytes);
  return cmsSealKek(plain, kek, await cmsKeyId(context), random);
}

/// Opens [sealed] from [sealSym] under the same [key], [label] and [context].
Future<Uint8List> openSym({
  required List<int> key,
  required String label,
  required List<int> context,
  required List<int> sealed,
  int maxLength = kDerMaxInput,
}) async {
  final kek = await derive(key, label, [context], _kekBytes);
  return cmsOpenKek(sealed, kek, await cmsKeyId(context), maxLength: maxLength);
}

/// The content layer shared by P2 and P3: the CEK seals [plaintext] with
/// AES-256-GCM. authAttrs appear only for a content type other than id-data,
/// and their DER SET is the AAD.
Future<Uint8List> _authEnveloped(
  List<int> plaintext,
  Uint8List cek,
  Uint8List recipient,
  String contentType,
  Random random,
) async {
  final nonce = randomBytes(random, gcmNonceBytes);
  final authAttrs = contentType == kOidData
      ? null
      : derSetBody([_attribute(_oidContentTypeAttr, derOid(contentType))]);
  final aad = authAttrs == null ? Uint8List(0) : derTlv(kTagSet, authAttrs);
  final box = await aes256GcmSeal(
    key: cek,
    nonce: nonce,
    aad: aad,
    plain: plaintext,
  );
  final ae = derSequence([
    derInt(0),
    derSet([recipient]),
    derSequence([
      derOid(contentType),
      derSequence([
        derOid(_oidAes256Gcm),
        derSequence([derOctets(nonce), derInt(gcmTagBytes)]),
      ]),
      derImplicit(0, box.cipherText),
    ]),
    if (authAttrs != null) derImplicit(1, authAttrs, constructed: true),
    derOctets(box.tag),
  ]);
  return _contentInfo(_oidAuthEnveloped, ae);
}

class _Envelope {
  const _Envelope(
    this.recipient,
    this.nonce,
    this.ciphertext,
    this.mac,
    this.aad,
  );

  final DerValue recipient;
  final Uint8List nonce;
  final Uint8List ciphertext;
  final Uint8List mac;
  final Uint8List aad;
}

/// Parses an AuthEnvelopedData of [contentType] with exactly one recipient.
_Envelope _openEnvelope(List<int> bytes, String contentType, int maxLength) {
  final ae = _fields(
    _unwrapContentInfo(
      derDecode(bytes, maxLength: maxLength),
      _oidAuthEnveloped,
    ),
    kTagSequence,
    -1,
  );
  if (ae.length < 4 || ae.length > 5) {
    throw const IntegrityException('malformed AuthEnvelopedData');
  }
  if (ae[0].asInt() != 0) {
    throw const IntegrityException('AuthEnvelopedData version');
  }
  final recipients = _fields(ae[1], kTagSet, 1);
  final eci = _fields(ae[2], kTagSequence, 3);
  if (eci[0].asOid() != contentType) {
    throw const IntegrityException('content type of another structure');
  }
  final params = _fields(eci[1], kTagSequence, 2);
  if (params[0].asOid() != _oidAes256Gcm) {
    throw const IntegrityException('content cipher is not AES-256-GCM');
  }
  final gcm = _fields(params[1], kTagSequence, 2);
  final nonce = gcm[0].asOctets();
  if (nonce.length != gcmNonceBytes || gcm[1].asInt() != gcmTagBytes) {
    throw const IntegrityException('GCM parameters');
  }
  final ciphertext = eci[2];
  if (ciphertext.tag != derContextTag(0, constructed: false)) {
    throw const IntegrityException('encrypted content missing');
  }

  var next = 3;
  Uint8List aad = Uint8List(0);
  if (ae.length == 5) {
    // id-data carries no authAttrs: its AAD is empty. RFC 5083 requires them
    // only for other content types.
    if (contentType == kOidData) {
      throw const IntegrityException('authAttrs on id-data');
    }
    final attrs = ae[next++];
    if (attrs.tag != derContextTag(1)) {
      throw const IntegrityException('unexpected field in AuthEnvelopedData');
    }
    derCheckSetOrder(attrs.children);
    var contentTypes = 0;
    for (final attr in attrs.children) {
      final pair = _fields(attr, kTagSequence, 2);
      if (pair[0].asOid() != _oidContentTypeAttr) continue;
      contentTypes++;
      final values = _fields(pair[1], kTagSet, 1);
      if (values[0].asOid() != contentType) {
        throw const IntegrityException('contentType attribute');
      }
    }
    if (contentTypes != 1) {
      throw const IntegrityException('authAttrs incomplete');
    }
    aad = derTlv(kTagSet, attrs.content);
  } else if (contentType != kOidData) {
    throw const IntegrityException('authAttrs required');
  }
  final mac = ae[next].asOctets();
  if (mac.length != gcmTagBytes) throw const IntegrityException('MAC size');

  return _Envelope(
    recipients[0],
    Uint8List.fromList(nonce),
    ciphertext.content,
    Uint8List.fromList(mac),
    aad,
  );
}

Future<Uint8List> _openContent(_Envelope env, Uint8List cek) async {
  final plain = await aes256GcmOpen(
    key: cek,
    nonce: env.nonce,
    aad: env.aad,
    cipherText: env.ciphertext,
    tag: env.mac,
  );
  if (plain == null) {
    throw const IntegrityException('content does not authenticate');
  }
  return plain;
}

void _checkKek(List<int> kek) {
  if (kek.length != _kekBytes) {
    throw ArgumentError.value(kek.length, 'kek', 'must be 32 bytes');
  }
}

Uint8List _algId(String oid) => derSequence([derOid(oid)]);

/// An AlgorithmIdentifier whose parameters are absent, as RFC 9882, 9881 and
/// 8619 require for these OIDs.
void _expectAlg(DerValue v, String oid) {
  final f = _fields(v, kTagSequence, 1);
  if (f[0].asOid() != oid) {
    throw const IntegrityException('unexpected algorithm');
  }
}

void _expectSetOfAlg(DerValue v, String oid) {
  final f = _fields(v, kTagSet, 1);
  _expectAlg(f[0], oid);
}

Uint8List _attribute(String oid, List<int> value) => derSequence([
  derOid(oid),
  derSet([value]),
]);

Uint8List _contentInfo(String oid, List<int> content) =>
    derSequence([derOid(oid), derExplicit(0, content)]);

DerValue _unwrapContentInfo(DerValue ci, String oid) {
  final f = _fields(ci, kTagSequence, 2);
  if (f[0].asOid() != oid) {
    throw const IntegrityException('content type of another structure');
  }
  return _fields(f[1], derContextTag(0), 1)[0];
}

/// The children of [v] when it has [tag] and [count] of them. A [count] of -1
/// accepts any number.
List<DerValue> _fields(DerValue v, int tag, int count) {
  if (v.tag != tag || (count >= 0 && v.children.length != count)) {
    throw const IntegrityException('malformed CMS structure');
  }
  return v.children;
}

/// The wire form of a signature: a P1 CMS whose eContent is [message]. Every
/// signature the server or a member checks is one, never a raw ML-DSA value.
Future<Uint8List> wireSign(SignKey key, List<int> message, [Random? random]) =>
    cmsSign(message, key, random ?? const OpenSslRandom());

/// Whether [wire] is a P1 signature by [signPub] over exactly [message].
Future<bool> wireVerifies(
  Uint8List signPub,
  List<int> message,
  Uint8List wire,
) async {
  if (signPub.length != kSignPubBytes) return false;
  try {
    return constantTimeEquals(await cmsVerify(wire, signPub), message);
  } on IntegrityException {
    return false;
  }
}
