import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:meta/meta.dart';

import 'openssl.dart';

/// Length of the ML-DSA seed (FIPS 204 xi) an identity is built from.
const int kMlDsaSeedBytes = 32;

/// `MBSTRING_ASC`, the ASCII string type for `X509_NAME_add_entry_by_txt`.
const int _mbstringAscii = 0x1001;

/// The common name is spliced into the `DNS:` SAN conf string, where a comma
/// starts another entry and a colon or equals sign is read as a separator.
/// Whitespace is left out for the same reason.
final _dnsNameChars = RegExp(r'^[A-Za-z0-9.-]+$');

/// A device or kit key: an ML-DSA-87 X.509 v3 self-signed certificate over a
/// key rebuilt from a 32-byte seed. The certificate is the TLS identity; its
/// [publicKey] is what peers pin.
final class TlsIdentity {
  TlsIdentity._(this._handles, this.publicKey) {
    _finalizer.attach(this, _handles, detach: this);
  }

  /// Identities built and not yet freed. A native key left to the finalizer
  /// stays held until a garbage collection that may never come, so tests check
  /// that the code that owns an identity frees it.
  @visibleForTesting
  static int get openCount => _IdentityHandles._open;

  static final Finalizer<_IdentityHandles> _finalizer = Finalizer(
    (h) => h.free(),
  );

  final _IdentityHandles _handles;

  /// Raw ML-DSA-87 public key, [kSignPubBytes] bytes.
  final Uint8List publicKey;

  /// Builds the identity. Equal seeds give equal keys. The certificate is
  /// valid for ten years and names [commonName] in its subject and as its
  /// DNS subjectAltName, so it must be letters, digits, hyphens and dots.
  factory TlsIdentity.fromSeed(
    Uint8List seed, {
    String commonName = 'kodsync',
  }) {
    if (seed.length != kMlDsaSeedBytes) {
      throw ArgumentError.value(seed.length, 'seed', 'must be 32 bytes');
    }
    if (!_dnsNameChars.hasMatch(commonName)) {
      throw ArgumentError.value(
        commonName,
        'commonName',
        'must be letters, digits, hyphens and dots',
      );
    }
    final lib = OpenSsl.instance;
    final key = _keyFromSeed(lib, seed);
    Handle? cert;
    try {
      cert = _selfSigned(lib, key, commonName);
      final publicKey = rawPublicKey(lib, key);
      return TlsIdentity._(_IdentityHandles(lib, key, cert), publicKey);
    } catch (_) {
      // Unreachable: cleanup after X509_new, which fails only on allocation
      // coverage:ignore-start
      if (cert != null) lib.x509Free(cert);
      // coverage:ignore-end
      // Unreachable: cleanup after a key built from a valid seed; allocation only
      // coverage:ignore-start
      lib.pkeyFree(key);
      // coverage:ignore-end
      rethrow;
    }
  }

  /// The X.509 certificate. Owned by this identity; refused after [close].
  Handle get certificate => _handles.checked().cert;

  /// The ML-DSA-87 private key. Owned by this identity; refused after [close].
  Handle get privateKey => _handles.checked().key;

  /// Frees the certificate and key. Sessions that used them must be closed
  /// first.
  void close() {
    _finalizer.detach(this);
    _handles.free();
  }
}

final class _IdentityHandles {
  _IdentityHandles(this._lib, this.key, this.cert) {
    _open++;
  }

  static int _open = 0;

  final OpenSsl _lib;
  final Handle key;
  final Handle cert;
  bool _freed = false;

  /// The handles, for a use while the identity is open. A session built on a
  /// closed identity would hand OpenSSL freed objects.
  _IdentityHandles checked() {
    if (_freed) throw StateError('TLS identity is closed');
    return this;
  }

  void free() {
    if (_freed) return;
    _freed = true;
    _open--;
    _lib.x509Free(cert);
    _lib.pkeyFree(key);
  }
}

/// Raw ML-DSA-87 public key of the certificate [cert]. Borrowed, not freed.
Uint8List certificatePublicKey(OpenSsl lib, Handle cert) {
  final pkey = lib.x509Pubkey(cert);
  if (pkey == nullptr) throw TlsFailure('certificate has no public key');
  return rawPublicKey(lib, pkey);
}

Handle _keyFromSeed(OpenSsl lib, Uint8List seed) {
  final n = SecureArena(lib);
  try {
    return importKey(lib, n, 'ML-DSA-87', kSelectKeyPair, {'seed': seed});
  } finally {
    n.close();
  }
}

Handle _selfSigned(OpenSsl lib, Handle key, String commonName) {
  final cert = lib.x509New();
  if (cert == nullptr) throw TlsFailure('X509_new: ${lib.drainErrors()}');
  try {
    checkOpenSsl(lib, lib.x509SetVersion(cert, 2), 'X509_set_version');
    checkOpenSsl(
      lib,
      lib.asn1IntegerSet(lib.x509Serial(cert), 1),
      'ASN1_INTEGER_set',
    );
    const tenYears = 10 * 365 * 24 * 3600;
    if (lib.x509GmtimeAdj(lib.x509NotBefore(cert), 0) == nullptr ||
        lib.x509GmtimeAdj(lib.x509NotAfter(cert), tenYears) == nullptr) {
      // Unreachable: allocation-only call on a new certificate
      // coverage:ignore-start
      throw TlsFailure('X509_gmtime_adj: ${lib.drainErrors()}');
      // coverage:ignore-end
    }
    using((arena) {
      final name = lib.x509NameNew();
      // Unreachable: allocation only
      // coverage:ignore-start
      if (name == nullptr) {
        throw TlsFailure('X509_NAME_new: ${lib.drainErrors()}');
      }
      // coverage:ignore-end
      try {
        final bytes = utf8.encode(commonName);
        final cn = arena<Uint8>(bytes.length)
          ..asTypedList(bytes.length).setAll(0, bytes);
        checkOpenSsl(
          lib,
          lib.x509NameAddEntry(
            name,
            'CN'.toNativeUtf8(allocator: arena),
            _mbstringAscii,
            cn,
            bytes.length,
            -1,
            0,
          ),
          'X509_NAME_add_entry_by_txt',
        );
        checkOpenSsl(
          lib,
          lib.x509SetSubject(cert, name),
          'X509_set_subject_name',
        );
        checkOpenSsl(
          lib,
          lib.x509SetIssuer(cert, name),
          'X509_set_issuer_name',
        );
      } finally {
        lib.x509NameFree(name);
      }
    });
    // OpenSSL 4 matches a host name against subjectAltName alone, so the name
    // goes there too, not only in the subject.
    using((arena) {
      final san = lib.x509v3ExtConfNid(
        nullptr,
        nullptr,
        lib.objTxt2Nid('subjectAltName'.toNativeUtf8(allocator: arena)),
        'DNS:$commonName'.toNativeUtf8(allocator: arena),
      );
      if (san == nullptr) {
        // Unreachable: the name check above leaves only names OpenSSL takes,
        // and a longer one fails first, at the subject's 64-character cap; so
        // this fails only when an allocation does.
        // coverage:ignore-start
        throw TlsFailure('X509V3_EXT_conf_nid: ${lib.drainErrors()}');
        // coverage:ignore-end
      }
      try {
        checkOpenSsl(lib, lib.x509AddExt(cert, san, -1), 'X509_add_ext');
      } finally {
        lib.x509ExtensionFree(san);
      }
    });
    checkOpenSsl(lib, lib.x509SetPubkey(cert, key), 'X509_set_pubkey');
    if (lib.x509Sign(cert, key, nullptr) <= 0) {
      // Unreachable: signing a valid certificate with a valid key cannot fail
      // coverage:ignore-start
      throw TlsFailure('X509_sign: ${lib.drainErrors()}');
      // coverage:ignore-end
    }
    return cert;
  } catch (_) {
    // Unreachable: cleanup after a failure above, which cannot occur
    // coverage:ignore-start
    lib.x509Free(cert);
    // coverage:ignore-end
    rethrow;
  }
}
