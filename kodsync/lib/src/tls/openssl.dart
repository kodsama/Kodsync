import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'bundled.dart';

import '../errors.dart';

/// OpenSSL 3.5.0: the first release with ML-KEM and ML-DSA in TLS and X.509.
const int kOpenSslMinVersion = 0x30500000;

/// The TLS profile's key-exchange group and signature algorithm, as OpenSSL
/// names them.
const String kProfileGroup = 'MLKEM1024';
const String kProfileSigalg = 'mldsa87';

/// A TLS handshake refused, a profile not met, or an OpenSSL failure.
class TlsFailure extends KodsyncException {
  const TlsFailure(super.message);
}

/// A TLS failure that says the peer is not the one pinned or trusted, or that
/// it broke the TLS profile or the record format. A connection that dies
/// during a handshake is a plain [TlsFailure] instead: the route is down, but
/// nothing is wrong with the peer.
class TlsIntegrityFailure extends TlsFailure {
  const TlsIntegrityFailure(super.message);
}

/// An opaque OpenSSL object pointer.
typedef Handle = Pointer<Void>;

/// Native verify callback: `int (int preverify_ok, X509_STORE_CTX *ctx)`.
typedef VerifyNative = Int32 Function(Int32, Pointer<Void>);

/// Bindings for the libssl and libcrypto calls the TLS profile needs. Every
/// function is looked up by name and kept behind [OpenSsl.instance], so a
/// missing symbol fails at the first use instead of at load.
final class OpenSsl {
  OpenSsl._(this._ssl, this._crypto);

  final DynamicLibrary _ssl;
  final DynamicLibrary _crypto;

  static OpenSsl? _loaded;
  static String? _loadedSsl;
  static String? _loadedCrypto;

  /// The libraries [load] opened, or the platform default names when none
  /// were opened yet.
  static OpenSsl get instance => _loaded ?? load();

  /// Opens libssl and libcrypto. A null path uses the platform default name,
  /// and no paths return what is already loaded. An explicit pair is loaded
  /// once per process: a different explicit pair after it is a [StateError].
  /// An explicit pair replaces a default one, which is only a fallback. Throws
  /// [TlsFailure] when a library is missing or older than 3.5.0.
  static OpenSsl load({String? libsslPath, String? libcryptoPath}) {
    final loaded = _loaded;
    if (loaded != null &&
        (libsslPath == null && libcryptoPath == null ||
            (libsslPath == _loadedSsl && libcryptoPath == _loadedCrypto))) {
      return loaded;
    }
    // libcrypto first: libssl needs it, and on Linux the loader finds it only
    // by its soname among the libraries already loaded, not beside libssl.
    final crypto = _open(libcryptoPath, 'crypto');
    final lib = OpenSsl._(_open(libsslPath, 'ssl'), crypto);
    checkVersion(lib.versionNumber());
    lib._checkProfileSupport();
    if (loaded != null && (_loadedSsl != null || _loadedCrypto != null)) {
      throw StateError(
        'OpenSSL is already loaded from ${_loadedSsl ?? 'the default names'} '
        'and ${_loadedCrypto ?? 'the default names'}; a process loads one pair',
      );
    }
    _loadedSsl = libsslPath;
    _loadedCrypto = libcryptoPath;
    return _loaded = lib;
  }

  /// Refuses a libssl that cannot run the profile. The version check reads
  /// libcrypto only, so a libssl from before 3.5 paired with a newer libcrypto
  /// would pass it. Creating a context and naming the profile's group and
  /// signature algorithm shows the libssl knows both.
  void _checkProfileSupport() {
    try {
      final ctx = sslCtxNew(tlsClientMethod());
      if (ctx == nullptr) {
        throw TlsFailure('libssl: SSL_CTX_new: ${drainErrors()}');
      }
      try {
        final accepted = using(
          (arena) =>
              sslCtxCtrl(
                    ctx,
                    ctrlSetGroupsList,
                    0,
                    kProfileGroup.toNativeUtf8(allocator: arena).cast<Void>(),
                  ) ==
                  1 &&
              sslCtxCtrl(
                    ctx,
                    ctrlSetSigalgsList,
                    0,
                    kProfileSigalg.toNativeUtf8(allocator: arena).cast<Void>(),
                  ) ==
                  1,
        );
        if (!accepted) {
          throw TlsFailure(
            'libssl does not know $kProfileGroup and $kProfileSigalg: ${drainErrors()}',
          );
        }
      } finally {
        sslCtxFree(ctx);
      }
    } on ArgumentError catch (e) {
      throw TlsFailure('libssl is not OpenSSL 3.5 or newer: $e');
    }
  }

  /// Refuses an OpenSSL version number below 3.5.0, in the `OpenSSL_version_num`
  /// encoding (0xMNNFFPPSS).
  static void checkVersion(int number) {
    if (number < kOpenSslMinVersion) {
      final major = (number >> 28) & 0xF;
      final minor = (number >> 20) & 0xFF;
      final patch = (number >> 12) & 0xFF;
      throw TlsFailure(
        'OpenSSL 3.5.0 or newer is required, found $major.$minor.$patch',
      );
    }
  }

  /// Opens one library. A null [path] means the library is in the directory
  /// named by [kOpenSslDirVariable] when that is set, or on the loader's search
  /// path otherwise.
  /// An explicit [path] wins, then `KODSYNC_OPENSSL_DIR`, then the OpenSSL the
  /// build hook bundled, then the platform's default name.
  static DynamicLibrary _open(String? path, String lib) {
    final name = _defaultName(lib);
    try {
      if (path != null) return DynamicLibrary.open(path);
      final dir = Platform.environment[kOpenSslDirVariable];
      if (dir == null || dir.isEmpty) {
        // Unreachable: the suite always names its OpenSSL in KODSYNC_OPENSSL_DIR;
        // tool/openssl/probe.sh loads the bundled one on every CI platform
        // coverage:ignore-start
        final bundled = bundledOpenSslPaths();
        if (bundled != null) {
          return DynamicLibrary.open(lib == 'ssl' ? bundled.$1 : bundled.$2);
        }
        // coverage:ignore-end
      }
      // Unreachable: iOS process loading; the suite runs on macOS and Linux only
      // coverage:ignore-start
      if (Platform.isIOS) {
        return DynamicLibrary.process();
      }
      // coverage:ignore-end
      return DynamicLibrary.open(openSslLibraryPath(name, dir));
    } on ArgumentError catch (e) {
      throw TlsFailure('cannot load ${path ?? name}: $e');
    }
  }

  static String _defaultName(String lib) =>
      defaultLibraryName(lib, Platform.operatingSystem);

  // --- libcrypto ----------------------------------------------------------

  late final int Function() _versionNum = _crypto
      .lookupFunction<Uint32 Function(), int Function()>('OpenSSL_version_num');

  int versionNumber() => _versionNum();

  late final Handle Function() bioSMem = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('BIO_s_mem');
  late final Handle Function(Handle) bioNew = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'BIO_new',
      );
  late final int Function(Handle) bioFree = _crypto
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>('BIO_free');
  late final int Function(Handle, Pointer<Uint8>, int) bioRead = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Int32),
        int Function(Handle, Pointer<Uint8>, int)
      >('BIO_read');
  late final int Function(Handle, Pointer<Uint8>, int) bioWrite = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Int32),
        int Function(Handle, Pointer<Uint8>, int)
      >('BIO_write');
  late final int Function(Handle, int, int, Handle) bioCtrl = _crypto
      .lookupFunction<
        Long Function(Handle, Int32, Long, Handle),
        int Function(Handle, int, int, Handle)
      >('BIO_ctrl');
  late final Handle Function(Pointer<Uint8>, int) bioNewMemBuf = _crypto
      .lookupFunction<
        Handle Function(Pointer<Uint8>, Int32),
        Handle Function(Pointer<Uint8>, int)
      >('BIO_new_mem_buf');
  late final Handle Function(Handle, Handle, Handle, Handle) pemReadBioX509 =
      _crypto.lookupFunction<
        Handle Function(Handle, Handle, Handle, Handle),
        Handle Function(Handle, Handle, Handle, Handle)
      >('PEM_read_bio_X509');

  late final Handle Function() x509New = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('X509_new');
  late final void Function(Handle) x509Free = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'X509_free',
      );
  late final int Function(Handle, int) x509SetVersion = _crypto
      .lookupFunction<Int32 Function(Handle, Long), int Function(Handle, int)>(
        'X509_set_version',
      );
  late final Handle Function(Handle) x509Serial = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'X509_get0_serialNumber',
      );
  late final int Function(Handle, int) asn1IntegerSet = _crypto
      .lookupFunction<Int32 Function(Handle, Long), int Function(Handle, int)>(
        'ASN1_INTEGER_set',
      );
  late final Handle Function(Handle) x509NotBefore = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'X509_getm_notBefore',
      );
  late final Handle Function(Handle) x509NotAfter = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'X509_getm_notAfter',
      );
  late final Handle Function(Handle, int) x509GmtimeAdj = _crypto
      .lookupFunction<
        Handle Function(Handle, Long),
        Handle Function(Handle, int)
      >('X509_gmtime_adj');
  late final int Function(Handle, Handle) x509SetPubkey = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle),
        int Function(Handle, Handle)
      >('X509_set_pubkey');
  late final Handle Function(Handle) x509Pubkey = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'X509_get0_pubkey',
      );
  late final int Function(Handle, Handle, Handle) x509Sign = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle, Handle),
        int Function(Handle, Handle, Handle)
      >('X509_sign');
  late final int Function(Handle) x509SignatureNid = _crypto
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>(
        'X509_get_signature_nid',
      );
  late final Handle Function() x509NameNew = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('X509_NAME_new');
  late final Handle Function(Handle, Handle, int, Pointer<Utf8>)
  x509v3ExtConfNid = _crypto
      .lookupFunction<
        Handle Function(Handle, Handle, Int32, Pointer<Utf8>),
        Handle Function(Handle, Handle, int, Pointer<Utf8>)
      >('X509V3_EXT_conf_nid');
  late final int Function(Handle, Handle, int) x509AddExt = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle, Int32),
        int Function(Handle, Handle, int)
      >('X509_add_ext');
  late final void Function(Handle) x509ExtensionFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'X509_EXTENSION_free',
      );
  late final void Function(Handle) x509NameFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'X509_NAME_free',
      );
  late final int Function(
    Handle,
    Pointer<Utf8>,
    int,
    Pointer<Uint8>,
    int,
    int,
    int,
  )
  x509NameAddEntry = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Utf8>,
          Int32,
          Pointer<Uint8>,
          Int32,
          Int32,
          Int32,
        ),
        int Function(Handle, Pointer<Utf8>, int, Pointer<Uint8>, int, int, int)
      >('X509_NAME_add_entry_by_txt');
  late final int Function(Handle, Handle) x509SetSubject = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle),
        int Function(Handle, Handle)
      >('X509_set_subject_name');
  late final int Function(Handle, Handle) x509SetIssuer = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle),
        int Function(Handle, Handle)
      >('X509_set_issuer_name');
  late final int Function(Handle, Handle) x509StoreAdd = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle),
        int Function(Handle, Handle)
      >('X509_STORE_add_cert');
  late final Handle Function(Handle) storeCtxCurrentCert = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'X509_STORE_CTX_get_current_cert',
      );
  late final int Function(Handle) storeCtxDepth = _crypto
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>(
        'X509_STORE_CTX_get_error_depth',
      );
  late final int Function(Pointer<Utf8>) objTxt2Nid = _crypto
      .lookupFunction<
        Int32 Function(Pointer<Utf8>),
        int Function(Pointer<Utf8>)
      >('OBJ_txt2nid');

  late final Handle Function(Handle, Pointer<Utf8>, Handle) pkeyCtxNewFromName =
      _crypto.lookupFunction<
        Handle Function(Handle, Pointer<Utf8>, Handle),
        Handle Function(Handle, Pointer<Utf8>, Handle)
      >('EVP_PKEY_CTX_new_from_name');
  late final void Function(Handle) pkeyCtxFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'EVP_PKEY_CTX_free',
      );
  late final int Function(Handle) pkeyFromdataInit = _crypto
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>(
        'EVP_PKEY_fromdata_init',
      );
  late final int Function(Handle, Pointer<Handle>, int, Pointer<Void>)
  pkeyFromdata = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Handle>, Int32, Pointer<Void>),
        int Function(Handle, Pointer<Handle>, int, Pointer<Void>)
      >('EVP_PKEY_fromdata');
  late final void Function(Handle) pkeyFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'EVP_PKEY_free',
      );
  late final int Function(Handle, Pointer<Uint8>, Pointer<UintPtr>)
  pkeyRawPublic = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Pointer<UintPtr>),
        int Function(Handle, Pointer<Uint8>, Pointer<UintPtr>)
      >('EVP_PKEY_get_raw_public_key');

  // --- libcrypto primitives -----------------------------------------------

  late final int Function(Pointer<Uint8>, int) randBytes = _crypto
      .lookupFunction<
        Int32 Function(Pointer<Uint8>, Int32),
        int Function(Pointer<Uint8>, int)
      >('RAND_bytes');

  late final void Function(Pointer<Void>, int) cleanse = _crypto
      .lookupFunction<
        Void Function(Pointer<Void>, UintPtr),
        void Function(Pointer<Void>, int)
      >('OPENSSL_cleanse');
  late final int Function(Pointer<Void>, Pointer<Void>, int) memcmp = _crypto
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<Void>, UintPtr),
        int Function(Pointer<Void>, Pointer<Void>, int)
      >('CRYPTO_memcmp');

  late final Handle Function() evpSha256 = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_sha256');
  late final Handle Function() evpSha1 = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_sha1');
  late final Handle Function() evpSha384 = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_sha384');
  late final Handle Function() evpSha512 = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_sha512');
  late final int Function(
    Pointer<Void>,
    int,
    Pointer<Uint8>,
    Pointer<Uint32>,
    Handle,
    Handle,
  )
  evpDigest = _crypto
      .lookupFunction<
        Int32 Function(
          Pointer<Void>,
          UintPtr,
          Pointer<Uint8>,
          Pointer<Uint32>,
          Handle,
          Handle,
        ),
        int Function(
          Pointer<Void>,
          int,
          Pointer<Uint8>,
          Pointer<Uint32>,
          Handle,
          Handle,
        )
      >('EVP_Digest');
  late final Handle Function() mdCtxNew = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_MD_CTX_new');
  late final void Function(Handle) mdCtxFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'EVP_MD_CTX_free',
      );
  late final int Function(Handle, Handle, Handle) digestInitEx = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle, Handle),
        int Function(Handle, Handle, Handle)
      >('EVP_DigestInit_ex');
  late final int Function(Handle, Pointer<Void>, int) digestUpdate = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Void>, UintPtr),
        int Function(Handle, Pointer<Void>, int)
      >('EVP_DigestUpdate');
  late final int Function(Handle, Pointer<Uint8>, Pointer<Uint32>) digestFinal =
      _crypto.lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Pointer<Uint32>),
        int Function(Handle, Pointer<Uint8>, Pointer<Uint32>)
      >('EVP_DigestFinal_ex');

  /// One-shot HMAC by name, `EVP_Q_mac` with the digest as [subalg].
  late final Pointer<Uint8> Function(
    Pointer<Void>,
    Pointer<Utf8>,
    Pointer<Void>,
    Pointer<Utf8>,
    Pointer<Void>,
    Pointer<Void>,
    int,
    Pointer<Void>,
    int,
    Pointer<Uint8>,
    int,
    Pointer<UintPtr>,
  )
  evpQMac = _crypto
      .lookupFunction<
        Pointer<Uint8> Function(
          Pointer<Void>,
          Pointer<Utf8>,
          Pointer<Void>,
          Pointer<Utf8>,
          Pointer<Void>,
          Pointer<Void>,
          UintPtr,
          Pointer<Void>,
          UintPtr,
          Pointer<Uint8>,
          UintPtr,
          Pointer<UintPtr>,
        ),
        Pointer<Uint8> Function(
          Pointer<Void>,
          Pointer<Utf8>,
          Pointer<Void>,
          Pointer<Utf8>,
          Pointer<Void>,
          Pointer<Void>,
          int,
          Pointer<Void>,
          int,
          Pointer<Uint8>,
          int,
          Pointer<UintPtr>,
        )
      >('EVP_Q_mac');

  late final Handle Function(Pointer<Void>, Pointer<Utf8>, Pointer<Void>)
  kdfFetch = _crypto
      .lookupFunction<
        Handle Function(Pointer<Void>, Pointer<Utf8>, Pointer<Void>),
        Handle Function(Pointer<Void>, Pointer<Utf8>, Pointer<Void>)
      >('EVP_KDF_fetch');
  late final void Function(Handle) kdfFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'EVP_KDF_free',
      );
  late final Handle Function(Handle) kdfCtxNew = _crypto
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'EVP_KDF_CTX_new',
      );
  late final void Function(Handle) kdfCtxFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'EVP_KDF_CTX_free',
      );
  late final int Function(Handle, Pointer<Uint8>, int, Pointer<OsslParam>)
  kdfDerive = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, UintPtr, Pointer<OsslParam>),
        int Function(Handle, Pointer<Uint8>, int, Pointer<OsslParam>)
      >('EVP_KDF_derive');

  late final Handle Function() cipherCtxNew = _crypto
      .lookupFunction<Handle Function(), Handle Function()>(
        'EVP_CIPHER_CTX_new',
      );
  late final void Function(Handle) cipherCtxFree = _crypto
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'EVP_CIPHER_CTX_free',
      );
  late final void Function(Handle, int) cipherCtxSetFlags = _crypto
      .lookupFunction<Void Function(Handle, Int32), void Function(Handle, int)>(
        'EVP_CIPHER_CTX_set_flags',
      );
  late final int Function(Handle, int, int, Pointer<Void>) cipherCtxCtrl =
      _crypto.lookupFunction<
        Int32 Function(Handle, Int32, Int32, Pointer<Void>),
        int Function(Handle, int, int, Pointer<Void>)
      >('EVP_CIPHER_CTX_ctrl');
  late final Handle Function() evpAes256Gcm = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_aes_256_gcm');
  late final Handle Function() evpAes256Wrap = _crypto
      .lookupFunction<Handle Function(), Handle Function()>('EVP_aes_256_wrap');
  late final int Function(
    Handle,
    Handle,
    Handle,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
  encryptInitEx = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle, Handle, Pointer<Uint8>, Pointer<Uint8>),
        int Function(Handle, Handle, Handle, Pointer<Uint8>, Pointer<Uint8>)
      >('EVP_EncryptInit_ex');
  late final int Function(
    Handle,
    Handle,
    Handle,
    Pointer<Uint8>,
    Pointer<Uint8>,
  )
  decryptInitEx = _crypto
      .lookupFunction<
        Int32 Function(Handle, Handle, Handle, Pointer<Uint8>, Pointer<Uint8>),
        int Function(Handle, Handle, Handle, Pointer<Uint8>, Pointer<Uint8>)
      >('EVP_DecryptInit_ex');
  late final int Function(
    Handle,
    Pointer<Uint8>,
    Pointer<Int32>,
    Pointer<Void>,
    int,
  )
  encryptUpdate = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Uint8>,
          Pointer<Int32>,
          Pointer<Void>,
          Int32,
        ),
        int Function(Handle, Pointer<Uint8>, Pointer<Int32>, Pointer<Void>, int)
      >('EVP_EncryptUpdate');
  late final int Function(
    Handle,
    Pointer<Uint8>,
    Pointer<Int32>,
    Pointer<Void>,
    int,
  )
  decryptUpdate = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Uint8>,
          Pointer<Int32>,
          Pointer<Void>,
          Int32,
        ),
        int Function(Handle, Pointer<Uint8>, Pointer<Int32>, Pointer<Void>, int)
      >('EVP_DecryptUpdate');
  late final int Function(Handle, Pointer<Uint8>, Pointer<Int32>) encryptFinal =
      _crypto.lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Pointer<Int32>),
        int Function(Handle, Pointer<Uint8>, Pointer<Int32>)
      >('EVP_EncryptFinal_ex');
  late final int Function(Handle, Pointer<Uint8>, Pointer<Int32>) decryptFinal =
      _crypto.lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Pointer<Int32>),
        int Function(Handle, Pointer<Uint8>, Pointer<Int32>)
      >('EVP_DecryptFinal_ex');

  late final Handle Function(Handle, Handle, Pointer<Utf8>) pkeyCtxNewFromPkey =
      _crypto.lookupFunction<
        Handle Function(Handle, Handle, Pointer<Utf8>),
        Handle Function(Handle, Handle, Pointer<Utf8>)
      >('EVP_PKEY_CTX_new_from_pkey');
  late final int Function(Handle, Pointer<OsslParam>) encapsulateInit = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<OsslParam>),
        int Function(Handle, Pointer<OsslParam>)
      >('EVP_PKEY_encapsulate_init');
  late final int Function(
    Handle,
    Pointer<Uint8>,
    Pointer<UintPtr>,
    Pointer<Uint8>,
    Pointer<UintPtr>,
  )
  encapsulate = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Uint8>,
          Pointer<UintPtr>,
          Pointer<Uint8>,
          Pointer<UintPtr>,
        ),
        int Function(
          Handle,
          Pointer<Uint8>,
          Pointer<UintPtr>,
          Pointer<Uint8>,
          Pointer<UintPtr>,
        )
      >('EVP_PKEY_encapsulate');
  late final int Function(Handle, Pointer<OsslParam>) decapsulateInit = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<OsslParam>),
        int Function(Handle, Pointer<OsslParam>)
      >('EVP_PKEY_decapsulate_init');
  late final int Function(
    Handle,
    Pointer<Uint8>,
    Pointer<UintPtr>,
    Pointer<Uint8>,
    int,
  )
  decapsulate = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Uint8>,
          Pointer<UintPtr>,
          Pointer<Uint8>,
          UintPtr,
        ),
        int Function(
          Handle,
          Pointer<Uint8>,
          Pointer<UintPtr>,
          Pointer<Uint8>,
          int,
        )
      >('EVP_PKEY_decapsulate');

  late final int Function(
    Handle,
    Handle,
    Pointer<Utf8>,
    Handle,
    Pointer<Utf8>,
    Handle,
    Pointer<OsslParam>,
  )
  digestSignInitEx = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<OsslParam>,
        ),
        int Function(
          Handle,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<OsslParam>,
        )
      >('EVP_DigestSignInit_ex');
  late final int Function(
    Handle,
    Pointer<Uint8>,
    Pointer<UintPtr>,
    Pointer<Void>,
    int,
  )
  digestSign = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Uint8>,
          Pointer<UintPtr>,
          Pointer<Void>,
          UintPtr,
        ),
        int Function(
          Handle,
          Pointer<Uint8>,
          Pointer<UintPtr>,
          Pointer<Void>,
          int,
        )
      >('EVP_DigestSign');
  late final int Function(
    Handle,
    Handle,
    Pointer<Utf8>,
    Handle,
    Pointer<Utf8>,
    Handle,
    Pointer<OsslParam>,
  )
  digestVerifyInitEx = _crypto
      .lookupFunction<
        Int32 Function(
          Handle,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<OsslParam>,
        ),
        int Function(
          Handle,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<Utf8>,
          Handle,
          Pointer<OsslParam>,
        )
      >('EVP_DigestVerifyInit_ex');
  late final int Function(Handle, Pointer<Uint8>, int, Pointer<Void>, int)
  digestVerify = _crypto
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, UintPtr, Pointer<Void>, UintPtr),
        int Function(Handle, Pointer<Uint8>, int, Pointer<Void>, int)
      >('EVP_DigestVerify');

  late final int Function() errGetError = _crypto
      .lookupFunction<Uint32 Function(), int Function()>('ERR_get_error');
  late final void Function(int, Pointer<Utf8>, int) errErrorString = _crypto
      .lookupFunction<
        Void Function(Uint64, Pointer<Utf8>, UintPtr),
        void Function(int, Pointer<Utf8>, int)
      >('ERR_error_string_n');
  late final void Function() errClearError = _crypto
      .lookupFunction<Void Function(), void Function()>('ERR_clear_error');

  /// The first queued error the PEM reader left other than its clean end (no
  /// start line), or null. Empties the queue.
  String? pemReadError() {
    String? found;
    using((arena) {
      final buf = arena<Uint8>(256);
      for (var code = errGetError(); code != 0; code = errGetError()) {
        if (code & _errReasonMask == _pemNoStartLine || found != null) {
          continue;
        }
        errErrorString(code, buf.cast<Utf8>(), 256);
        found = buf.cast<Utf8>().toDartString();
      }
    });
    return found;
  }

  /// Empties the error queue after a call whose failure was an answer, not a
  /// fault, such as a signature that does not verify.
  void clearErrors() => errClearError();

  /// Every queued OpenSSL error, joined. Empties the queue.
  String drainErrors() {
    final parts = <String>[];
    using((arena) {
      final buf = arena<Uint8>(256);
      for (var code = errGetError(); code != 0; code = errGetError()) {
        errErrorString(code, buf.cast<Utf8>(), 256);
        parts.add(buf.cast<Utf8>().toDartString());
      }
    });
    return parts.isEmpty ? 'no OpenSSL error queued' : parts.join('; ');
  }

  // --- libssl -------------------------------------------------------------

  late final Handle Function() tlsClientMethod = _ssl
      .lookupFunction<Handle Function(), Handle Function()>(
        'TLS_client_method',
      );
  late final Handle Function() tlsServerMethod = _ssl
      .lookupFunction<Handle Function(), Handle Function()>(
        'TLS_server_method',
      );
  late final Handle Function(Handle) sslCtxNew = _ssl
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'SSL_CTX_new',
      );
  late final void Function(Handle) sslCtxFree = _ssl
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'SSL_CTX_free',
      );
  late final int Function(Handle, int, int, Handle) sslCtxCtrl = _ssl
      .lookupFunction<
        Long Function(Handle, Int32, Long, Handle),
        int Function(Handle, int, int, Handle)
      >('SSL_CTX_ctrl');
  late final int Function(Handle, Pointer<Utf8>) sslCtxSetCiphersuites = _ssl
      .lookupFunction<
        Int32 Function(Handle, Pointer<Utf8>),
        int Function(Handle, Pointer<Utf8>)
      >('SSL_CTX_set_ciphersuites');
  late final int Function(Handle, int) sslCtxSetNumTickets = _ssl
      .lookupFunction<
        Int32 Function(Handle, UintPtr),
        int Function(Handle, int)
      >('SSL_CTX_set_num_tickets');
  late final int Function(Handle, int) sslCtxSetMaxEarlyData = _ssl
      .lookupFunction<
        Int32 Function(Handle, Uint32),
        int Function(Handle, int)
      >('SSL_CTX_set_max_early_data');
  late final void Function(Handle, int, Pointer<NativeFunction<VerifyNative>>)
  sslCtxSetVerify = _ssl
      .lookupFunction<
        Void Function(Handle, Int32, Pointer<NativeFunction<VerifyNative>>),
        void Function(Handle, int, Pointer<NativeFunction<VerifyNative>>)
      >('SSL_CTX_set_verify');
  late final Handle Function(Handle) sslCtxCertStore = _ssl
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'SSL_CTX_get_cert_store',
      );
  late final int Function(Handle) sslCtxDefaultVerifyPaths = _ssl
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>(
        'SSL_CTX_set_default_verify_paths',
      );
  late final int Function(Handle, Handle) sslCtxUseCertificate = _ssl
      .lookupFunction<
        Int32 Function(Handle, Handle),
        int Function(Handle, Handle)
      >('SSL_CTX_use_certificate');
  late final int Function(Handle, Handle) sslCtxUsePrivateKey = _ssl
      .lookupFunction<
        Int32 Function(Handle, Handle),
        int Function(Handle, Handle)
      >('SSL_CTX_use_PrivateKey');
  late final Handle Function(Handle) sslNew = _ssl
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'SSL_new',
      );
  late final void Function(Handle) sslFree = _ssl
      .lookupFunction<Void Function(Handle), void Function(Handle)>('SSL_free');
  late final void Function(Handle, Handle, Handle) sslSetBio = _ssl
      .lookupFunction<
        Void Function(Handle, Handle, Handle),
        void Function(Handle, Handle, Handle)
      >('SSL_set_bio');
  late final void Function(Handle) sslSetConnectState = _ssl
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'SSL_set_connect_state',
      );
  late final void Function(Handle) sslSetAcceptState = _ssl
      .lookupFunction<Void Function(Handle), void Function(Handle)>(
        'SSL_set_accept_state',
      );
  late final Handle Function(Handle) sslGet0Param = _ssl
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'SSL_get0_param',
      );
  late final int Function(Handle, Pointer<Utf8>) x509VerifyParamSetIpAsc =
      _crypto.lookupFunction<
        Int32 Function(Handle, Pointer<Utf8>),
        int Function(Handle, Pointer<Utf8>)
      >('X509_VERIFY_PARAM_set1_ip_asc');
  late final int Function(Handle, Pointer<Utf8>) sslSet1Host = _ssl
      .lookupFunction<
        Int32 Function(Handle, Pointer<Utf8>),
        int Function(Handle, Pointer<Utf8>)
      >('SSL_set1_host');
  late final int Function(Handle, int, int, Handle) sslCtrl = _ssl
      .lookupFunction<
        Long Function(Handle, Int32, Long, Handle),
        int Function(Handle, int, int, Handle)
      >('SSL_ctrl');
  late final int Function(Handle) sslDoHandshake = _ssl
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>(
        'SSL_do_handshake',
      );
  late final int Function(Handle, Pointer<Uint8>, int) sslRead = _ssl
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Int32),
        int Function(Handle, Pointer<Uint8>, int)
      >('SSL_read');
  late final int Function(Handle, Pointer<Uint8>, int) sslWrite = _ssl
      .lookupFunction<
        Int32 Function(Handle, Pointer<Uint8>, Int32),
        int Function(Handle, Pointer<Uint8>, int)
      >('SSL_write');
  late final int Function(Handle, int) sslGetError = _ssl
      .lookupFunction<Int32 Function(Handle, Int32), int Function(Handle, int)>(
        'SSL_get_error',
      );
  late final int Function(Handle) sslShutdown = _ssl
      .lookupFunction<Int32 Function(Handle), int Function(Handle)>(
        'SSL_shutdown',
      );
  late final Pointer<Utf8> Function(Handle) sslGroupName = _ssl
      .lookupFunction<
        Pointer<Utf8> Function(Handle),
        Pointer<Utf8> Function(Handle)
      >('SSL_get0_group_name');
  late final Pointer<Utf8> Function(Handle) sslVersion = _ssl
      .lookupFunction<
        Pointer<Utf8> Function(Handle),
        Pointer<Utf8> Function(Handle)
      >('SSL_get_version');
  late final Handle Function(Handle) sslCurrentCipher = _ssl
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'SSL_get_current_cipher',
      );
  late final Pointer<Utf8> Function(Handle) cipherName = _ssl
      .lookupFunction<
        Pointer<Utf8> Function(Handle),
        Pointer<Utf8> Function(Handle)
      >('SSL_CIPHER_get_name');
  late final Handle Function(Handle) sslPeerCertificate = _ssl
      .lookupFunction<Handle Function(Handle), Handle Function(Handle)>(
        'SSL_get1_peer_certificate',
      );
  late final int Function(
    Handle,
    Pointer<Uint8>,
    int,
    Pointer<Utf8>,
    int,
    Pointer<Uint8>,
    int,
    int,
  )
  sslExportKeyingMaterial = _ssl
      .lookupFunction<
        Int32 Function(
          Handle,
          Pointer<Uint8>,
          UintPtr,
          Pointer<Utf8>,
          UintPtr,
          Pointer<Uint8>,
          UintPtr,
          Int32,
        ),
        int Function(
          Handle,
          Pointer<Uint8>,
          int,
          Pointer<Utf8>,
          int,
          Pointer<Uint8>,
          int,
          int,
        )
      >('SSL_export_keying_material');
}

/// A call into libcrypto failed. The message carries the drained OpenSSL
/// error queue.
final class OpenSslFailure extends KodsyncException {
  const OpenSslFailure(super.message);
}

/// Native memory for one libcrypto call. Every byte buffer it hands out is
/// zeroed with `OPENSSL_cleanse` by [close] before the memory is freed, so a
/// call leaves no key, message or secret behind on any path.
final class SecureArena {
  SecureArena(this._lib);

  final OpenSsl _lib;
  final Arena _arena = Arena();
  final List<(Pointer<Uint8>, int)> _buffers = [];

  Pointer<Uint8> _buffer(int length) {
    final out = _arena<Uint8>(max(length, 1));
    _buffers.add((out, length));
    return out;
  }

  /// A native copy of [bytes], zeroed by [close].
  Pointer<Uint8> bytes(List<int> bytes) {
    final out = _buffer(bytes.length);
    out.asTypedList(bytes.length).setAll(0, bytes);
    return out;
  }

  /// Room for [length] output bytes, cleansed by [close].
  Pointer<Uint8> room(int length) => _buffer(length);

  /// The first [length] bytes at [p], copied out to the Dart heap.
  Uint8List copy(Pointer<Uint8> p, int length) =>
      Uint8List.fromList(p.asTypedList(length));

  /// A NUL-terminated copy of [text].
  Pointer<Utf8> cString(String text) => text.toNativeUtf8(allocator: _arena);

  /// A cell for one handle out-parameter.
  Pointer<Handle> handleCell() => _arena<Handle>()..value = nullptr;

  /// A `size_t` cell holding [value], for an in-out length.
  Pointer<UintPtr> size([int value = 0]) => _arena<UintPtr>()..value = value;

  /// An `int` cell, for an out-length of an EVP update or final call.
  Pointer<Int32> int32() => _arena<Int32>()..value = 0;

  /// A `unsigned int` cell, for an out-length of a digest call.
  Pointer<Uint32> uint32() => _arena<Uint32>()..value = 0;

  /// A terminated `OSSL_PARAM` array with one entry per key. A [String] is a
  /// UTF-8 value and a byte list an octet value.
  Pointer<OsslParam> params(Map<String, Object> values) {
    final out = _arena<OsslParam>(values.length + 1);
    var i = 0;
    for (final MapEntry(:key, :value) in values.entries) {
      final p = (out + i++).ref
        ..key = cString(key)
        ..returnSize = 0;
      switch (value) {
        case String():
          p
            ..dataType = _paramUtf8String
            ..data = cString(value).cast()
            ..dataSize = utf8.encode(value).length;
        default:
          final octets = value as List<int>;
          p
            ..dataType = _paramOctetString
            ..data = bytes(octets).cast()
            ..dataSize = octets.length;
      }
    }
    (out + i).ref
      ..key = nullptr
      ..dataType = 0
      ..data = nullptr
      ..dataSize = 0
      ..returnSize = 0;
    return out;
  }

  void close() {
    for (final (p, length) in _buffers) {
      _lib.cleanse(p.cast(), length);
    }
    _arena.releaseAll();
  }
}

/// `OSSL_PARAM` as libcrypto lays it out on 64-bit and 32-bit targets.
final class OsslParam extends Struct {
  external Pointer<Utf8> key;

  @Uint32()
  external int dataType;

  external Pointer<Void> data;

  @UintPtr()
  external int dataSize;

  @UintPtr()
  external int returnSize;
}

/// `OSSL_PARAM_UTF8_STRING` and `OSSL_PARAM_OCTET_STRING`.
const int _paramUtf8String = 4;
const int _paramOctetString = 5;

/// `EVP_PKEY_PUBLIC_KEY` and `EVP_PKEY_KEYPAIR`: the selections an import
/// takes.
const int kSelectPublic = 0x86;
const int kSelectKeyPair = 0x87;

/// Raw public key of [pkey], as the algorithm defines it.
Uint8List rawPublicKey(OpenSsl lib, Handle pkey) => using((arena) {
  final length = arena<UintPtr>();
  if (lib.pkeyRawPublic(pkey, nullptr, length) != 1) {
    // Unreachable: EVP_PKEY raw export of a valid key cannot fail
    // coverage:ignore-start
    throw TlsFailure('public key export failed: ${lib.drainErrors()}');
    // coverage:ignore-end
  }
  final out = arena<Uint8>(length.value);
  if (lib.pkeyRawPublic(pkey, out, length) != 1) {
    // Unreachable: EVP_PKEY raw export of a valid key cannot fail
    // coverage:ignore-start
    throw TlsFailure('public key export failed: ${lib.drainErrors()}');
    // coverage:ignore-end
  }
  return Uint8List.fromList(out.asTypedList(length.value));
});

/// Imports a key of [algorithm] from [values] under [selection]. The caller
/// frees the handle with [OpenSsl.pkeyFree]. Throws [OpenSslFailure] when
/// libcrypto refuses the values, e.g. a public key that is not valid.
Handle importKey(
  OpenSsl lib,
  SecureArena n,
  String algorithm,
  int selection,
  Map<String, Object> values,
) {
  final ctx = lib.pkeyCtxNewFromName(nullptr, n.cString(algorithm), nullptr);
  if (ctx == nullptr) {
    // Unreachable: load refuses OpenSSL below 3.5, which has every algorithm here
    // coverage:ignore-start
    throw OpenSslFailure('no $algorithm: ${lib.drainErrors()}');
    // coverage:ignore-end
  }
  try {
    final out = n.handleCell();
    if (lib.pkeyFromdataInit(ctx) != 1 ||
        lib.pkeyFromdata(ctx, out, selection, n.params(values).cast()) != 1 ||
        out.value == nullptr) {
      throw OpenSslFailure('$algorithm import: ${lib.drainErrors()}');
    }
    return out.value;
  } finally {
    lib.pkeyCtxFree(ctx);
  }
}

/// `ERR_REASON_MASK`: the reason part of an error code.
const int _errReasonMask = 0x7FFFFF;

/// `PEM_R_NO_START_LINE`: the reason the PEM reader stops at the end of input.
const int _pemNoStartLine = 108;

/// `BIO_CTRL_PENDING`: bytes waiting in a memory BIO.
const int bioCtrlPending = 10;

/// `SSL_CTRL_SET_GROUPS_LIST` and `SSL_CTRL_SET_SIGALGS_LIST`, from ssl.h.
const int ctrlSetGroupsList = 92;
const int ctrlSetSigalgsList = 98;

/// The environment variable naming the directory that holds libssl and
/// libcrypto, for a desktop or command-line app whose OpenSSL is not on the
/// loader's search path. Explicit `SyncConfig` paths take precedence over it.
const String kOpenSslDirVariable = 'KODSYNC_OPENSSL_DIR';

/// The path to open for the library file [name]: inside [dir] when it is set,
/// the bare name (the loader's search) when not. A relative [dir] would resolve
/// against the working directory, so it is refused.
///
/// Windows resolves a bare DLL name in the current directory too, so with no
/// [dir] there it refuses: a copy planted there would load in place of the
/// library. The other systems search their loader paths only, which is safe.
String openSslLibraryPath(String name, String? dir, {String? operatingSystem}) {
  if (dir == null || dir.isEmpty) {
    if ((operatingSystem ?? Platform.operatingSystem) == 'windows') {
      throw OpenSslFailure(
        'no OpenSSL library is bundled for this platform, and none is '
        'configured: set $kOpenSslDirVariable to an absolute folder holding '
        '$name, or pass openSslLibssl and openSslLibcrypto in SyncConfig',
      );
    }
    return name;
  }
  if (!File(dir).isAbsolute) {
    throw TlsFailure('$kOpenSslDirVariable must be an absolute path: $dir');
  }
  return '$dir/$name';
}

/// The platform's default file name of libssl ([lib] `ssl`) or libcrypto
/// (`crypto`) for OpenSSL 4, given the `Platform.operatingSystem` name.
String defaultLibraryName(String lib, String operatingSystem) {
  switch (operatingSystem) {
    case 'macos':
      return 'lib$lib.4.dylib';
    case 'windows':
      return 'lib$lib-4-x64.dll';
    case 'android':
      return 'lib$lib.so';
    default:
      return 'lib$lib.so.4';
  }
}

/// Throws [TlsFailure] with the drained error queue unless [result] is 1.
void checkOpenSsl(OpenSsl lib, int result, String what) {
  if (result != 1) throw TlsFailure('$what: ${lib.drainErrors()}');
}
