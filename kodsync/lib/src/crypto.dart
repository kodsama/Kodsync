import 'dart:convert';
import 'dart:ffi';
import 'dart:math';
import 'dart:typed_data';

import 'codec.dart';
import 'errors.dart';
import 'tls/openssl.dart';

final Uint8List _zeroSalt = Uint8List(64);

/// The bytes that open every label, signed message and commitment: the protocol
/// name and version, then [name]. A caller adds its own newline, as the
/// signed messages do.
Uint8List versioned(String name) =>
    utf8.encode('kodsync/$kProtocolVersion/$name');

/// Symmetric keys, epoch secrets and HKDF output are 64 bytes: a 256-bit key
/// has no margin against a quantum search of a 256-bit space.
const int kKeyBytes = 64;
const int kHashBytes = 64;

/// Auth tags for epochs and recovery kits: HMAC-SHA512.
const int kAuthBytes = 64;

/// The protocol version. Every label and context names it, so an object made
/// for another protocol never verifies or opens as this one.
const int kProtocolVersion = 2;

/// HKDF-SHA512 with a 64 byte zero salt and
/// `info = "kodsync/2/" + label || lp(part)...`. A part is a [String] (UTF-8)
/// or a byte list. [length] defaults to [kKeyBytes].
Future<Uint8List> derive(
  List<int> ikm,
  String label, [
  List<Object> parts = const [],
  int length = kKeyBytes,
]) => hkdfSha512(
  ikm,
  salt: _zeroSalt,
  info: cat([
    versioned(label),
    for (final p in parts) lp(p is String ? utf8.encode(p) : p as List<int>),
  ]),
  length: length,
);

/// HKDF-SHA512 (RFC 5869). An empty [salt] is the zero salt of HMAC.
Future<Uint8List> hkdfSha512(
  List<int> ikm, {
  required List<int> salt,
  required List<int> info,
  required int length,
}) async {
  // RFC 5869 caps the output at 255 hash blocks. The native buffer is sized
  // from [length], so an out-of-range value must not reach it.
  RangeError.checkValueInInterval(length, 1, 255 * kHashBytes, 'length');
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  final kdf = lib.kdfFetch(nullptr, n.cString('HKDF'), nullptr);
  final ctx = kdf == nullptr ? nullptr : lib.kdfCtxNew(kdf);
  try {
    // Unreachable: OpenSSL 3.5 always has HKDF
    // coverage:ignore-start
    if (ctx == nullptr) throw OpenSslFailure('HKDF: ${lib.drainErrors()}');
    // coverage:ignore-end
    final out = n.room(length);
    _ok(
      lib,
      lib.kdfDerive(
        ctx,
        out,
        length,
        n.params({'digest': 'SHA512', 'key': ikm, 'salt': salt, 'info': info}),
      ),
      'EVP_KDF_derive',
    );
    return n.copy(out, length);
  } finally {
    if (ctx != nullptr) lib.kdfCtxFree(ctx);
    if (kdf != nullptr) lib.kdfFree(kdf);
    n.close();
  }
}

/// HMAC-SHA512 (RFC 2104). Synchronous: one native call over the given bytes.
Uint8List hmacSha512(List<int> key, List<int> data) {
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    final out = n.room(kHashBytes);
    final length = n.size(kHashBytes);
    if (lib.evpQMac(
          nullptr,
          n.cString('HMAC'),
          nullptr,
          n.cString('SHA512'),
          nullptr,
          n.bytes(key).cast(),
          key.length,
          n.bytes(data).cast(),
          data.length,
          out,
          kHashBytes,
          length,
        ) ==
        nullptr) {
      // Unreachable: HMAC-SHA512 with a valid digest name cannot fail
      // coverage:ignore-start
      throw OpenSslFailure('HMAC: ${lib.drainErrors()}');
      // coverage:ignore-end
    }
    return n.copy(out, length.value);
  } finally {
    n.close();
  }
}

/// SHA-1 (FIPS 180-4) for the RFC 6455 accept key only. Not for any secret.
Uint8List sha1Sync(List<int> data) => _digest(data, 20, (lib) => lib.evpSha1());

/// SHA-384 for key fingerprints.
Uint8List sha384Sync(List<int> data) =>
    _digest(data, 48, (lib) => lib.evpSha384());

Future<Uint8List> sha512(List<int> data) async =>
    _digest(data, kHashBytes, (lib) => lib.evpSha512());

/// SHA-256 (FIPS 180-4), for the 8-bit BIP-39 checksum.
Future<Uint8List> sha256(List<int> data) async =>
    _digest(data, 32, (lib) => lib.evpSha256());

/// SHA-512 fed a piece at a time, so a stream upload or download never holds
/// the whole file. [finish] frees the native context. A hash dropped half way
/// is freed by the finalizer.
final class BlobHash {
  BlobHash() : _ctx = _DigestCtx(OpenSsl.instance) {
    _finalizer.attach(this, _ctx, detach: this);
  }

  static final Finalizer<_DigestCtx> _finalizer = Finalizer((c) => c.free());

  final _DigestCtx _ctx;

  void add(List<int> bytes) {
    if (bytes.isEmpty) return;
    final n = SecureArena(_ctx.lib);
    try {
      _ctx.update(n.bytes(bytes), bytes.length);
    } finally {
      n.close();
    }
  }

  Uint8List finish() {
    _finalizer.detach(this);
    try {
      return _ctx.finish();
    } finally {
      _ctx.free();
    }
  }
}

/// The native SHA-512 context behind a [BlobHash]. A finished context refuses
/// more input, so the freed context is never used.
final class _DigestCtx {
  _DigestCtx(this.lib) : _md = _mdCtx(lib) {
    // Unreachable: SHA-512 init cannot fail
    // coverage:ignore-start
    if (lib.digestInitEx(_md, lib.evpSha512(), nullptr) != 1) {
      lib.mdCtxFree(_md);
      throw OpenSslFailure('EVP_DigestInit_ex: ${lib.drainErrors()}');
    }
    // coverage:ignore-end
  }

  final OpenSsl lib;
  final Handle _md;
  bool _finished = false;
  bool _freed = false;

  void update(Pointer<Uint8> bytes, int length) {
    _requireOpen();
    _ok(lib, lib.digestUpdate(_md, bytes.cast(), length), 'EVP_DigestUpdate');
  }

  Uint8List finish() {
    _requireOpen();
    _finished = true;
    final n = SecureArena(lib);
    try {
      final out = n.room(kHashBytes);
      final length = n.uint32();
      _ok(lib, lib.digestFinal(_md, out, length), 'EVP_DigestFinal_ex');
      return n.copy(out, length.value);
    } finally {
      n.close();
    }
  }

  void free() {
    if (_freed) return;
    _freed = true;
    lib.mdCtxFree(_md);
  }

  void _requireOpen() {
    if (_finished) throw StateError('BlobHash is already finished');
  }
}

Uint8List _digest(List<int> data, int length, Handle Function(OpenSsl) type) {
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    final out = n.room(length);
    final outLength = n.uint32();
    _ok(
      lib,
      lib.evpDigest(
        n.bytes(data).cast(),
        data.length,
        out,
        outLength,
        type(lib),
        nullptr,
      ),
      'EVP_Digest',
    );
    return n.copy(out, outLength.value);
  } finally {
    n.close();
  }
}

/// AES-256-GCM nonce bytes. OpenSSL copies the IV for the cipher's length, so
/// any other length would read past the caller's buffer.
const int gcmNonceBytes = 12;

void _checkGcmNonce(List<int> nonce) {
  if (nonce.length != gcmNonceBytes) {
    throw ArgumentError.value(nonce.length, 'nonce', 'must be 12 bytes');
  }
}

/// AES-256 keys are 32 bytes. OpenSSL reads the cipher's key length from the
/// caller's buffer, so any other length would read past it.
const int _aes256KeyBytes = 32;

void _checkAes256Key(List<int> key) {
  if (key.length != _aes256KeyBytes) {
    throw ArgumentError.value(key.length, 'key', 'must be 32 bytes');
  }
}

/// AES-256-GCM (NIST SP 800-38D) with a 32-byte [key], a 12-byte [nonce] and a
/// 16-byte tag.
Future<({Uint8List cipherText, Uint8List tag})> aes256GcmSeal({
  required List<int> key,
  required List<int> nonce,
  required List<int> aad,
  required List<int> plain,
}) async {
  _checkAes256Key(key);
  _checkGcmNonce(nonce);
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  final ctx = _cipherCtx(lib);
  try {
    _ok(
      lib,
      lib.encryptInitEx(ctx, lib.evpAes256Gcm(), nullptr, nullptr, nullptr),
      'EVP_EncryptInit_ex',
    );
    _ok(
      lib,
      lib.encryptInitEx(ctx, nullptr, nullptr, n.bytes(key), n.bytes(nonce)),
      'EVP_EncryptInit_ex',
    );
    final written = n.int32();
    if (aad.isNotEmpty) {
      _ok(
        lib,
        lib.encryptUpdate(
          ctx,
          nullptr,
          written,
          n.bytes(aad).cast(),
          aad.length,
        ),
        'EVP_EncryptUpdate',
      );
    }
    final out = n.room(plain.length);
    _ok(
      lib,
      lib.encryptUpdate(ctx, out, written, n.bytes(plain).cast(), plain.length),
      'EVP_EncryptUpdate',
    );
    final cipherLength = written.value;
    _ok(
      lib,
      lib.encryptFinal(ctx, out + cipherLength, written),
      'EVP_EncryptFinal_ex',
    );
    final tag = n.room(gcmTagBytes);
    _ok(
      lib,
      lib.cipherCtxCtrl(ctx, _ctrlAeadGetTag, gcmTagBytes, tag.cast()),
      'EVP_CTRL_AEAD_GET_TAG',
    );
    return (
      cipherText: n.copy(out, cipherLength + written.value),
      tag: n.copy(tag, gcmTagBytes),
    );
  } finally {
    lib.cipherCtxFree(ctx);
    n.close();
  }
}

/// The plaintext of [cipherText], or null when the tag does not verify. A tag
/// of any length but [gcmTagBytes] never verifies: OpenSSL would compare only
/// the bytes given.
Future<Uint8List?> aes256GcmOpen({
  required List<int> key,
  required List<int> nonce,
  required List<int> aad,
  required List<int> cipherText,
  required List<int> tag,
}) async {
  _checkAes256Key(key);
  _checkGcmNonce(nonce);
  if (tag.length != gcmTagBytes) return null;
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  final ctx = _cipherCtx(lib);
  try {
    _ok(
      lib,
      lib.decryptInitEx(ctx, lib.evpAes256Gcm(), nullptr, nullptr, nullptr),
      'EVP_DecryptInit_ex',
    );
    _ok(
      lib,
      lib.decryptInitEx(ctx, nullptr, nullptr, n.bytes(key), n.bytes(nonce)),
      'EVP_DecryptInit_ex',
    );
    final written = n.int32();
    if (aad.isNotEmpty) {
      _ok(
        lib,
        lib.decryptUpdate(
          ctx,
          nullptr,
          written,
          n.bytes(aad).cast(),
          aad.length,
        ),
        'EVP_DecryptUpdate',
      );
    }
    final out = n.room(cipherText.length);
    _ok(
      lib,
      lib.decryptUpdate(
        ctx,
        out,
        written,
        n.bytes(cipherText).cast(),
        cipherText.length,
      ),
      'EVP_DecryptUpdate',
    );
    final plainLength = written.value;
    _ok(
      lib,
      lib.cipherCtxCtrl(ctx, _ctrlAeadSetTag, tag.length, n.bytes(tag).cast()),
      'EVP_CTRL_AEAD_SET_TAG',
    );
    if (lib.decryptFinal(ctx, out + plainLength, written) != 1) {
      lib.clearErrors();
      return null;
    }
    return n.copy(out, plainLength + written.value);
  } finally {
    lib.cipherCtxFree(ctx);
    n.close();
  }
}

/// RFC 3394 AES key wrap with the default initial value, as id-aes256-wrap.
Future<Uint8List> aesKeyWrap(List<int> kek, List<int> plain) async {
  if (plain.length % 8 != 0 || plain.length < 16) {
    throw ArgumentError.value(plain.length, 'plain', 'not a key wrap input');
  }
  return (await _keyWrap(kek, plain, encrypt: true))!;
}

/// RFC 3394 unwrap. A failed initial-value check is an integrity fault.
Future<Uint8List> aesKeyUnwrap(List<int> kek, List<int> wrapped) async {
  // A wrapped key is at least two 8-byte blocks. An empty input makes OpenSSL
  // unwrap with no integrity check, and can hang.
  if (wrapped.length % 8 != 0 || wrapped.length < 24) {
    throw const IntegrityException('key wrap size');
  }
  final plain = await _keyWrap(kek, wrapped, encrypt: false);
  if (plain == null) throw const IntegrityException('key wrap does not check');
  return plain;
}

/// The output of an AES key wrap, or null when an unwrap does not check. The
/// wrap context needs [_wrapAllow] before its cipher is initialised.
Future<Uint8List?> _keyWrap(
  List<int> kek,
  List<int> input, {
  required bool encrypt,
}) async {
  _checkAes256Key(kek);
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  final ctx = _cipherCtx(lib);
  try {
    lib.cipherCtxSetFlags(ctx, _wrapAllow);
    final cipher = lib.evpAes256Wrap();
    final init = encrypt ? lib.encryptInitEx : lib.decryptInitEx;
    final update = encrypt ? lib.encryptUpdate : lib.decryptUpdate;
    final fin = encrypt ? lib.encryptFinal : lib.decryptFinal;
    _ok(lib, init(ctx, cipher, nullptr, nullptr, nullptr), 'EVP_CipherInit_ex');
    _ok(
      lib,
      init(ctx, nullptr, nullptr, n.bytes(kek), nullptr),
      'EVP_CipherInit_ex',
    );
    final out = n.room(input.length + 8);
    final written = n.int32();
    final updated =
        update(ctx, out, written, n.bytes(input).cast(), input.length) == 1;
    final length = written.value;
    if (!updated || fin(ctx, out + length, written) != 1) {
      // Unreachable: a wrap of a valid key over whole 8-byte blocks cannot fail
      // coverage:ignore-start
      if (encrypt) throw OpenSslFailure('AES key wrap: ${lib.drainErrors()}');
      // coverage:ignore-end
      lib.clearErrors();
      return null;
    }
    return n.copy(out, length + written.value);
  } finally {
    lib.cipherCtxFree(ctx);
    n.close();
  }
}

/// Whether [signPub] makes [signature] valid over [message], with the empty
/// context. Every signature check in the package goes through this.
Future<bool> verifySignature(
  Uint8List signPub,
  List<int> message,
  Uint8List signature,
) async {
  if (signPub.length != kSignPubBytes || signature.length != kSignatureBytes) {
    return false;
  }
  // Unreachable: OpenSSL 3.5 imports every 2592-byte ML-DSA-87 public key, and
  // a key that verifies nothing returns false without an error.
  // coverage:ignore-start
  try {
    return await _publicKey('ML-DSA-87', signPub, (lib, n, key) {
      final md = _mdCtx(lib);
      try {
        _ok(
          lib,
          lib.digestVerifyInitEx(
            md,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            key,
            n.params({}),
          ),
          'EVP_DigestVerifyInit_ex',
        );
        final ok =
            lib.digestVerify(
              md,
              n.bytes(signature),
              signature.length,
              n.bytes(message).cast(),
              message.length,
            ) ==
            1;
        if (!ok) lib.clearErrors();
        return ok;
      } finally {
        lib.mdCtxFree(md);
      }
    });
  } on OpenSslFailure {
    return false;
  }
  // coverage:ignore-end
}

/// ML-DSA-87 (FIPS 204) raw public key and signature sizes.
const int kSignPubBytes = 2592;
const int kSignatureBytes = 4627;

/// ML-DSA-87 key generation seed (FIPS 204 xi).
const int kSignSeedBytes = 32;

/// ML-KEM-1024 (FIPS 203) raw encapsulation key and ciphertext sizes.
const int kKemPubBytes = 1568;
const int kKemCiphertextBytes = 1568;

/// ML-KEM-1024 key generation seed, d || z.
const int kKemSeedBytes = 64;

/// AES-256-GCM tag bytes.
const int gcmTagBytes = 16;

const int _ctrlAeadGetTag = 0x10;
const int _ctrlAeadSetTag = 0x11;

/// `EVP_CIPHER_CTX_FLAG_WRAP_ALLOW`: lets a context run an AES key wrap.
const int _wrapAllow = 0x1;

/// Draws seeds from the RBG only. A key's seed is random and stored; it is
/// never derived from another secret, so no KDF output becomes a signing or
/// decapsulation key (FIPS 204 3.5).
Uint8List drawSignSeed(Random random) => randomBytes(random, kSignSeedBytes);

Uint8List drawKemSeed(Random random) => randomBytes(random, kKemSeedBytes);

/// Bytes from libcrypto's DRBG. Production draws keys, seeds and nonces from
/// here, so the FIPS statements about the DRBG hold. [Random] stays the seam:
/// tests inject a seeded one.
final class OpenSslRandom implements Random {
  const OpenSslRandom();

  static const int _span = 1 << 32;

  @override
  int nextInt(int max) {
    RangeError.checkValueInInterval(max, 1, _span, 'max');
    final lib = OpenSsl.instance;
    final n = SecureArena(lib);
    try {
      final buf = n.room(4);
      // Rejecting the top sliver keeps every residue equally likely.
      final limit = _span - _span % max;
      while (true) {
        // Unreachable: OpenSSL's seeded DRBG fails only when the platform
        // entropy source is gone, which a test cannot simulate.
        // coverage:ignore-start
        if (lib.randBytes(buf, 4) != 1) {
          throw OpenSslFailure('RAND_bytes: ${lib.drainErrors()}');
        }
        // coverage:ignore-end
        final b = buf.asTypedList(4);
        final v = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
        if (v < limit) return v % max;
      }
    } finally {
      n.close();
    }
  }

  /// [length] bytes from one RAND_bytes call. [nextInt] costs one call per
  /// draw, so a buffer of more than a few bytes comes from here.
  Uint8List bytes(int length) {
    RangeError.checkNotNegative(length, 'length');
    final lib = OpenSsl.instance;
    final n = SecureArena(lib);
    try {
      final buf = n.room(length);
      // Unreachable: OpenSSL's seeded DRBG fails only when the platform
      // entropy source is gone, which a test cannot simulate.
      // coverage:ignore-start
      if (lib.randBytes(buf, length) != 1) {
        throw OpenSslFailure('RAND_bytes: ${lib.drainErrors()}');
      }
      // coverage:ignore-end
      return Uint8List.fromList(buf.asTypedList(length));
    } finally {
      n.close();
    }
  }

  @override
  double nextDouble() => nextInt(_span) / _span;

  @override
  bool nextBool() => nextInt(2) == 1;
}

/// An ML-DSA-87 signing key, held as its 32-byte seed. Each signature imports
/// the expanded key for the call alone and frees it on return. OpenSSL clears
/// the expanded key when it frees it (`ossl_ml_dsa_key_reset`, OpenSSL 4.1.1
/// crypto/ml_dsa/ml_dsa_key.c), so no key stays in native memory.
class SignKey {
  SignKey._(this.seed, this.publicKey);

  /// Build from [seed], which must be [kSignSeedBytes] long.
  factory SignKey.fromSeed(List<int> seed) {
    if (seed.length != kSignSeedBytes) {
      throw ArgumentError.value(seed.length, 'seed', 'must be 32 bytes');
    }
    final s = Uint8List.fromList(seed);
    return SignKey._(
      s,
      _seedKey('ML-DSA-87', s, (lib, _, key) => rawPublicKey(lib, key)),
    );
  }

  /// The 32-byte seed. Store this, not the expanded key.
  final Uint8List seed;

  /// The raw ML-DSA-87 public key, [kSignPubBytes] long.
  final Uint8List publicKey;

  /// The raw signature over [message]: hedged, pure, with an empty context.
  /// OpenSSL draws the 32 hedge bytes from its DRBG on every call (FIPS 204
  /// 5.4). No test-entropy is passed, so the signature is approved under a
  /// FIPS provider.
  Future<Uint8List> sign(List<int> message) async =>
      _seedKey('ML-DSA-87', seed, (lib, n, key) {
        final md = _mdCtx(lib);
        try {
          _ok(
            lib,
            lib.digestSignInitEx(
              md,
              nullptr,
              nullptr,
              nullptr,
              nullptr,
              key,
              n.params({}),
            ),
            'EVP_DigestSignInit_ex',
          );
          final msg = n.bytes(message);
          final length = n.size();
          _ok(
            lib,
            lib.digestSign(md, nullptr, length, msg.cast(), message.length),
            'EVP_DigestSign',
          );
          final sig = n.room(length.value);
          _ok(
            lib,
            lib.digestSign(md, sig, length, msg.cast(), message.length),
            'EVP_DigestSign',
          );
          return n.copy(sig, length.value);
        } finally {
          lib.mdCtxFree(md);
        }
      });
}

/// An ML-KEM-1024 key pair, held as its 64-byte seed. Decapsulation imports
/// the expanded key for the call alone.
class KemKey {
  KemKey._(this.seed, this.publicKey);

  /// Build from [seed], which must be [kKemSeedBytes] long.
  factory KemKey.fromSeed(List<int> seed) {
    if (seed.length != kKemSeedBytes) {
      throw ArgumentError.value(seed.length, 'seed', 'must be 64 bytes');
    }
    final s = Uint8List.fromList(seed);
    return KemKey._(
      s,
      _seedKey('ML-KEM-1024', s, (lib, _, key) => rawPublicKey(lib, key)),
    );
  }

  /// The 64-byte seed. Store this, not the expanded key.
  final Uint8List seed;

  /// The raw ML-KEM-1024 encapsulation key, [kKemPubBytes] long.
  final Uint8List publicKey;

  /// The shared secret that [ct] carries to this key. A tampered ciphertext
  /// yields a wrong secret, which the AEAD above then refuses.
  Uint8List decapsulate(Uint8List ct) {
    if (ct.length != kKemCiphertextBytes) {
      throw const IntegrityException('malformed KEM ciphertext');
    }
    return _seedKey(
      'ML-KEM-1024',
      seed,
      (lib, n, key) => _kemDecapsulate(lib, n, key, ct),
    );
  }
}

/// A fresh shared secret for the raw ML-KEM-1024 key [publicKey], and the
/// ciphertext that carries it. OpenSSL draws the encapsulation randomness from
/// its DRBG. Throws [IntegrityException] for a key that is not a valid
/// ML-KEM-1024 key.
Future<({Uint8List ct, Uint8List secret})> encapsulate(
  Uint8List publicKey,
) async {
  if (publicKey.length != kKemPubBytes) {
    throw const IntegrityException('KEM key of the wrong size');
  }
  try {
    return await _publicKey('ML-KEM-1024', publicKey, _kemEncapsulate);
  } on OpenSslFailure {
    throw const IntegrityException('KEM key is not a valid ML-KEM key');
  }
}

/// The bytes a device or recovery key signs to answer a server challenge. The
/// app is length-prefixed in it, as in chain entries, so a signature made for
/// one app does not verify for another. [origin], `https://host[:port]` of
/// the server the device dialed, binds the signature to that server: one
/// that relays another server's challenge gets a signature the other refuses.
/// Null gives the 1.3.0 form, which servers still take from older clients.
Uint8List challengeMessage({
  required String purpose,
  required String app,
  required String challenge,
  required String poolId,
  required String deviceId,
  String? origin,
}) => cat([
  versioned('$purpose\n'),
  lpStr(app),
  utf8.encode(
    '$challenge\n$poolId\n$deviceId${origin == null ? '' : '\n$origin'}',
  ),
]);

void _ok(OpenSsl lib, int result, String call) {
  if (result != 1) throw OpenSslFailure('$call: ${lib.drainErrors()}');
}

Handle _cipherCtx(OpenSsl lib) {
  final ctx = lib.cipherCtxNew();
  // Unreachable: allocation only
  // coverage:ignore-start
  if (ctx == nullptr) throw OpenSslFailure('EVP_CIPHER_CTX_new failed');
  // coverage:ignore-end
  return ctx;
}

Handle _mdCtx(OpenSsl lib) {
  final ctx = lib.mdCtxNew();
  // Unreachable: allocation only
  // coverage:ignore-start
  if (ctx == nullptr) throw OpenSslFailure('EVP_MD_CTX_new failed');
  // coverage:ignore-end
  return ctx;
}

Handle _keyCtx(OpenSsl lib, Handle key) {
  final ctx = lib.pkeyCtxNewFromPkey(nullptr, key, nullptr);
  // Unreachable: a context for a key that imported cannot fail
  // coverage:ignore-start
  if (ctx == nullptr) {
    throw OpenSslFailure('EVP_PKEY_CTX_new: ${lib.drainErrors()}');
  }
  // coverage:ignore-end
  return ctx;
}

/// Runs [use] on the key that [algorithm] imports from [values] under
/// [selection]. The key is freed and the native buffers zeroed on every path.
T _withKey<T>(
  String algorithm,
  int selection,
  Map<String, Object> values,
  T Function(OpenSsl lib, SecureArena n, Handle key) use,
) {
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    final key = importKey(lib, n, algorithm, selection, values);
    try {
      return use(lib, n, key);
    } finally {
      lib.pkeyFree(key);
    }
  } finally {
    n.close();
  }
}

T _seedKey<T>(
  String algorithm,
  List<int> seed,
  T Function(OpenSsl lib, SecureArena n, Handle key) use,
) => _withKey(algorithm, kSelectKeyPair, {'seed': seed}, use);

T _publicKey<T>(
  String algorithm,
  List<int> raw,
  T Function(OpenSsl lib, SecureArena n, Handle key) use,
) => _withKey(algorithm, kSelectPublic, {'pub': raw}, use);

({Uint8List ct, Uint8List secret}) _kemEncapsulate(
  OpenSsl lib,
  SecureArena n,
  Handle key,
) {
  final ctx = _keyCtx(lib, key);
  try {
    _ok(lib, lib.encapsulateInit(ctx, nullptr), 'EVP_PKEY_encapsulate_init');
    final ctLength = n.size();
    final ssLength = n.size();
    _ok(
      lib,
      lib.encapsulate(ctx, nullptr, ctLength, nullptr, ssLength),
      'EVP_PKEY_encapsulate',
    );
    final ct = n.room(ctLength.value);
    final ss = n.room(ssLength.value);
    _ok(
      lib,
      lib.encapsulate(ctx, ct, ctLength, ss, ssLength),
      'EVP_PKEY_encapsulate',
    );
    return (ct: n.copy(ct, ctLength.value), secret: n.copy(ss, ssLength.value));
  } finally {
    lib.pkeyCtxFree(ctx);
  }
}

Uint8List _kemDecapsulate(
  OpenSsl lib,
  SecureArena n,
  Handle key,
  Uint8List ct,
) {
  final ctx = _keyCtx(lib, key);
  try {
    _ok(lib, lib.decapsulateInit(ctx, nullptr), 'EVP_PKEY_decapsulate_init');
    final wrapped = n.bytes(ct);
    final length = n.size();
    _ok(
      lib,
      lib.decapsulate(ctx, nullptr, length, wrapped, ct.length),
      'EVP_PKEY_decapsulate',
    );
    final ss = n.room(length.value);
    _ok(
      lib,
      lib.decapsulate(ctx, ss, length, wrapped, ct.length),
      'EVP_PKEY_decapsulate',
    );
    return n.copy(ss, length.value);
  } finally {
    lib.pkeyCtxFree(ctx);
  }
}
