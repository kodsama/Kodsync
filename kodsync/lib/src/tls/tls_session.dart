import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../codec.dart';
import '../crypto.dart';
import '../errors.dart';
import '../peer_session.dart';
import 'identity.dart';
import 'openssl.dart';

/// Accepts a peer whose raw ML-DSA-87 public key is given.
typedef PinCheck = bool Function(Uint8List publicKey);

/// Exporter label that binds an offer proof to one TLS session.
const String kOfferProofLabel = 'kodsync offer proof';

/// The profile's values, as OpenSSL names them.
const String _profileVersion = 'TLSv1.3';

/// The alerts by which a peer refuses this device's certificate, as OpenSSL
/// words them in its error queue.
final RegExp _certificateAlert = RegExp(
  r'alert (unknown ca|bad certificate|unsupported certificate|certificate revoked|certificate expired|certificate unknown|certificate required)',
);
const String _profileCipher = 'TLS_AES_256_GCM_SHA384';

// SSL_CTRL_* numbers used through SSL_ctrl and SSL_CTX_ctrl, from ssl.h.
const int _ctrlSetMinProto = 123;
const int _ctrlSetMaxProto = 124;
const int _ctrlSetTlsextHostname = 55;
const int _ctrlGetPeerSignatureName = 141;

const int _tls13Version = 0x0304;
const int _verifyPeer = 0x01;
const int _verifyFailIfNoPeerCert = 0x02;
const int _sslErrorSsl = 1;
const int _sslErrorWantRead = 2;
const int _sslErrorZeroReturn = 6;

/// Largest TLS record on the wire: 2^14 plaintext plus AEAD overhead.
const int _maxRecordBytes = 16384 + 256;

/// Largest plaintext handed to one SSL_write or taken from one SSL_read.
const int _maxPlaintext = 16384;

/// Verifies the peer's certificate chain.
enum _Verify { none, pinned, chain }

/// A TLS 1.3 session over any [PeerChannel], run as OpenSSL memory BIOs. It
/// is itself a [PeerChannel] of application bytes, so a relay WebSocket, a
/// punched TCP socket or a plain socket carry it alike.
///
/// The profile is fixed: TLS 1.3 only, MLKEM1024, mldsa87 and
/// TLS_AES_256_GCM_SHA384, no tickets, no early data. A handshake that
/// negotiates anything else fails.
final class TlsSession implements PeerChannel {
  TlsSession._(this._transport, this._lib, this._native) {
    _finalizer.attach(this, _native, detach: this);
  }

  static final Finalizer<_Native> _finalizer = Finalizer((n) => n.free());

  final PeerChannel _transport;
  final OpenSsl _lib;
  final _Native _native;
  Uint8List _peerKey = Uint8List(0);

  /// Raw ML-DSA-87 key of the peer, empty when the peer sent no certificate.
  Uint8List get peerPublicKey => _peerKey;

  final BytesBuilder _plain = BytesBuilder(copy: false);
  Future<void> _outbox = Future<void>.value();
  bool _closed = false;

  /// A client that dials one member and pins that member's key. [identity],
  /// when given, makes the connection mutual.
  static Future<TlsSession> connectPinned(
    PeerChannel transport, {
    required PinCheck pin,
    TlsIdentity? identity,
    Duration timeout = kPeerTimeout,
  }) => _open(
    transport,
    client: true,
    verify: _Verify.pinned,
    pin: pin,
    identity: identity,
    timeout: timeout,
  );

  /// A client that checks the server's X.509 chain against [anchorsPem] (or
  /// the OpenSSL default paths when null) and checks [hostname]. Every chain
  /// certificate must be signed by ML-DSA-87.
  static Future<TlsSession> connectChain(
    PeerChannel transport, {
    required String hostname,
    List<String>? anchorsPem,
    Duration timeout = kPeerTimeout,
  }) => _open(
    transport,
    client: true,
    verify: _Verify.chain,
    hostname: hostname,
    anchorsPem: anchorsPem,
    timeout: timeout,
  );

  /// A server presenting [identity]. With [requirePeer] the client must send
  /// a certificate whose key that check accepts; without it no client
  /// certificate is asked for.
  static Future<TlsSession> accept(
    PeerChannel transport, {
    required TlsIdentity identity,
    PinCheck? requirePeer,
    Duration timeout = kPeerTimeout,
  }) => _open(
    transport,
    client: false,
    verify: requirePeer == null ? _Verify.none : _Verify.pinned,
    pin: requirePeer,
    identity: identity,
    timeout: timeout,
  );

  static Future<TlsSession> _open(
    PeerChannel transport, {
    required bool client,
    required _Verify verify,
    PinCheck? pin,
    TlsIdentity? identity,
    String? hostname,
    List<String>? anchorsPem,
    required Duration timeout,
  }) async {
    final lib = OpenSsl.instance;
    final _Native native;
    try {
      native = _Native.create(
        lib,
        client: client,
        verify: verify,
        pin: pin,
        identity: identity,
        hostname: hostname,
        anchorsPem: anchorsPem,
      );
    } catch (_) {
      await closeQuietly(transport);
      rethrow;
    }
    final session = TlsSession._(transport, lib, native);
    try {
      await session._handshake(native, timeout);
      session._peerKey = _peerCertificateKey(lib, native.ssl);
      session._checkNegotiated(peerRequired: verify != _Verify.none);
      return session;
    } catch (_) {
      await session._abort();
      rethrow;
    }
  }

  /// The profile is also checked on what was negotiated, so a peer that
  /// answers outside it fails even if OpenSSL accepted the offer.
  void _checkNegotiated({required bool peerRequired}) {
    final ssl = _native.ssl;
    final cipher = _lib.sslCurrentCipher(ssl);
    final group = _lib.sslGroupName(ssl);
    final version = _lib.sslVersion(ssl).toDartString();
    final cipherName = cipher == nullptr
        ? ''
        : _lib.cipherName(cipher).toDartString();
    final groupName = group == nullptr ? '' : group.toDartString();
    checkNegotiatedProfile(version, groupName, cipherName);
    final sigalg = using((arena) {
      final out = arena<Pointer<Utf8>>()..value = nullptr;
      final found = _lib.sslCtrl(
        ssl,
        _ctrlGetPeerSignatureName,
        0,
        out.cast<Void>(),
      );
      return found == 1 && out.value != nullptr
          ? out.value.toDartString()
          : null;
    });
    checkPeerSigalg(
      sigalg,
      peerAuthenticated: _peerKey.isNotEmpty,
      peerRequired: peerRequired,
    );
  }

  /// Frees everything without close_notify: the handshake did not finish.
  Future<void> _abort() async {
    _closed = true;
    _finalizer.detach(this);
    await closeQuietly(_transport);
    _native.free();
  }

  /// Sends application bytes, split into records as needed.
  @override
  Future<void> write(Uint8List bytes) async {
    var offset = 0;
    while (offset < bytes.length) {
      // Checked per record: a close during a flush leaves no SSL object to
      // write to.
      _requireOpen();
      final end = min(bytes.length, offset + _maxPlaintext);
      _sslWrite(Uint8List.sublistView(bytes, offset, end));
      await _flush();
      offset = end;
    }
  }

  /// Reads exactly [count] application bytes. Throws [PeerException] when the
  /// peer sends close_notify first, or on a timeout.
  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    _requireOpen();
    final watch = Stopwatch()..start();
    while (_plain.length < count) {
      final chunk = await _nextChunk(timeLeft(watch, timeout));
      if (chunk == null) {
        throw const PeerUnreachableException('peer closed the connection');
      }
      _plain.add(chunk);
    }
    final all = _plain.takeBytes();
    if (all.length > count) _plain.add(Uint8List.sublistView(all, count));
    return Uint8List.sublistView(all, 0, count);
  }

  /// Reads whatever application bytes arrive next, at least one. Returns null
  /// once the peer sends close_notify. A transport that ends without
  /// close_notify is an error, not an end of stream.
  Future<Uint8List?> readSome(Duration timeout) async {
    _requireOpen();
    if (_plain.length > 0) return _plain.takeBytes();
    return _nextChunk(timeout);
  }

  /// Keying material from the TLS exporter for [label], bound to this session.
  Uint8List exportKey(String label, {int length = 32}) {
    _requireOpen();
    final n = SecureArena(_lib);
    try {
      final out = n.room(length);
      final labelPtr = n.cString(label);
      _lib.clearErrors();
      final rc = _lib.sslExportKeyingMaterial(
        _native.ssl,
        out,
        length,
        labelPtr,
        labelPtr.length,
        nullptr,
        0,
        0,
      );
      if (rc != 1) throw TlsFailure('exporter: ${_lib.drainErrors()}');
      return n.copy(out, length);
    } finally {
      n.close();
    }
  }

  /// Sends close_notify, then closes the transport and frees OpenSSL state.
  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    _finalizer.detach(this);
    try {
      _lib.sslShutdown(_native.ssl);
      // Bounded: a peer that stopped reading must not hold the close.
      await _flush().timeout(kCloseWait);
    } catch (_) {
      // The peer may already be gone; close_notify is best effort.
    }
    await closeQuietly(_transport);
    _native.free();
  }

  void _requireOpen() {
    if (_closed) throw const PeerUnreachableException('TLS session is closed');
  }

  Handle get _ssl => _native.ssl;

  Future<Uint8List?> _nextChunk(Duration timeout) async {
    while (true) {
      _requireOpen();
      final step = _sslRead();
      // Not awaited: the output queues behind writes still pending, and a
      // read that waited for them would stall a peer that also writes first.
      // A failed write stays in the queue, so the next write reports it.
      _flush().ignore();
      if (step.data != null) return step.data;
      if (step.closed) return null;
      await _pumpRecord(timeout);
    }
  }

  ({Uint8List? data, bool closed}) _sslRead() {
    final arena = SecureArena(_lib);
    try {
      final buf = arena.room(_maxPlaintext);
      _lib.clearErrors();
      final n = _lib.sslRead(_ssl, buf, _maxPlaintext);
      if (n > 0) return (data: arena.copy(buf, n), closed: false);
      switch (_lib.sslGetError(_ssl, n)) {
        case _sslErrorWantRead:
          return (data: null, closed: false);
        case _sslErrorZeroReturn:
          return (data: null, closed: true);
        // A record that fails its AEAD check or its format after the handshake:
        // the peer, not the route, is at fault.
        case _sslErrorSsl:
          throw TlsIntegrityFailure('TLS record failed: ${_lib.drainErrors()}');
        default:
          throw TlsFailure('TLS read failed: ${_lib.drainErrors()}');
      }
    } finally {
      arena.close();
    }
  }

  void _sslWrite(Uint8List data) {
    final arena = SecureArena(_lib);
    try {
      final buf = arena.bytes(data);
      _lib.clearErrors();
      final n = _lib.sslWrite(_ssl, buf, data.length);
      if (n != data.length) {
        // Unreachable: SSL_write to a memory BIO fails only on allocation or a dead session
        // coverage:ignore-start
        throw TlsFailure('TLS write failed: ${_lib.drainErrors()}');
        // coverage:ignore-end
      }
    } finally {
      arena.close();
    }
  }

  /// Handshake: each step drains OpenSSL's output to the transport, then
  /// feeds back one peer record when OpenSSL needs more input.
  ///
  /// SSL_get_error reads this thread's error queue, so the call and its error
  /// check run in one synchronous span, with the queue cleared before the call.
  Future<void> _handshake(_Native native, Duration timeout) async {
    while (true) {
      _lib.clearErrors();
      final ret = _lib.sslDoHandshake(native.ssl);
      final wantRead =
          ret != 1 && _lib.sslGetError(native.ssl, ret) == _sslErrorWantRead;
      final detail = ret == 1 || wantRead ? '' : _lib.drainErrors();
      await _flush();
      if (ret == 1) return;
      if (wantRead) {
        await _pumpRecord(timeout);
        continue;
      }
      final rejection = native.rejection;
      if (rejection != null) {
        throw TlsIntegrityFailure('TLS handshake failed: $rejection');
      }
      // The peer's alert says it does not trust this device's certificate: the
      // same mismatch seen from the other side.
      if (_certificateAlert.hasMatch(detail)) {
        throw TlsIntegrityFailure('TLS handshake failed: $detail');
      }
      throw TlsFailure('TLS handshake failed: $detail');
    }
  }

  /// Reads one TLS record from the transport into the read BIO.
  Future<void> _pumpRecord(Duration timeout) async {
    final header = await _transport.read(5, timeout);
    final length = (header[3] << 8) | header[4];
    if (length > _maxRecordBytes) {
      throw TlsIntegrityFailure('TLS record of $length bytes');
    }
    final body = await _transport.read(length, timeout);
    // A close may have freed the BIO while the read was parked.
    _requireOpen();
    using((arena) {
      final total = 5 + length;
      final buf = arena<Uint8>(total)
        ..asTypedList(total).setAll(0, header)
        ..asTypedList(total).setAll(5, body);
      _lib.clearErrors();
      final n = _lib.bioWrite(_native.rbio, buf, total);
      if (n != total) {
        // Unreachable: BIO_write to a memory BIO fails only on allocation
        // coverage:ignore-start
        throw TlsFailure('TLS input BIO: ${_lib.drainErrors()}');
        // coverage:ignore-end
      }
    });
  }

  /// Queues OpenSSL's pending output on the transport, in order.
  Future<void> _flush() {
    final out = _takeOutgoing();
    if (out.isEmpty) return _outbox;
    // A failed write stays in the chain: later writes then fail with it, so
    // no record goes out after a hole in the stream.
    final sent = _outbox.then((_) => _transport.write(out));
    _outbox = sent;
    return sent;
  }

  Uint8List _takeOutgoing() => using((arena) {
    final pending = _lib.bioCtrl(_native.wbio, bioCtrlPending, 0, nullptr);
    if (pending <= 0) return Uint8List(0);
    final buf = arena<Uint8>(pending);
    final n = _lib.bioRead(_native.wbio, buf, pending);
    if (n <= 0) return Uint8List(0);
    return Uint8List.fromList(buf.asTypedList(n));
  });

  static Uint8List _peerCertificateKey(OpenSsl lib, Handle ssl) {
    final cert = lib.sslPeerCertificate(ssl);
    if (cert == nullptr) return Uint8List(0);
    try {
      return certificatePublicKey(lib, cert);
    } finally {
      lib.x509Free(cert);
    }
  }
}

/// Owns every OpenSSL object of one session. Freed once, by [free].
final class _Native {
  _Native._(this.lib, this.ctx);

  final OpenSsl lib;
  final Handle ctx;
  Handle ssl = nullptr;
  Handle rbio = nullptr;
  Handle wbio = nullptr;
  NativeCallable<VerifyNative>? verify;
  String? rejection;
  bool _freed = false;

  static _Native create(
    OpenSsl lib, {
    required bool client,
    required _Verify verify,
    PinCheck? pin,
    TlsIdentity? identity,
    String? hostname,
    List<String>? anchorsPem,
  }) {
    final ctx = lib.sslCtxNew(
      client ? lib.tlsClientMethod() : lib.tlsServerMethod(),
    );
    if (ctx == nullptr) throw TlsFailure('SSL_CTX_new: ${lib.drainErrors()}');
    final native = _Native._(lib, ctx);
    try {
      _profile(lib, ctx);
      if (identity != null) {
        checkOpenSsl(
          lib,
          lib.sslCtxUseCertificate(ctx, identity.certificate),
          'certificate',
        );
        checkOpenSsl(
          lib,
          lib.sslCtxUsePrivateKey(ctx, identity.privateKey),
          'private key',
        );
      }
      switch (verify) {
        case _Verify.none:
          break;
        case _Verify.pinned:
          native._pinnedVerify(client: client, pin: pin!);
          break;
        case _Verify.chain:
          native._chainVerify(hostname: hostname!, anchorsPem: anchorsPem);
          break;
      }
      native._newSsl(client: client, hostname: hostname);
      return native;
    } catch (_) {
      native.free();
      rethrow;
    }
  }

  static void _profile(OpenSsl lib, Handle ctx) {
    checkOpenSsl(
      lib,
      lib.sslCtxCtrl(ctx, _ctrlSetMinProto, _tls13Version, nullptr),
      'min version',
    );
    checkOpenSsl(
      lib,
      lib.sslCtxCtrl(ctx, _ctrlSetMaxProto, _tls13Version, nullptr),
      'max version',
    );
    using((arena) {
      checkOpenSsl(
        lib,
        lib.sslCtxCtrl(
          ctx,
          ctrlSetGroupsList,
          0,
          kProfileGroup.toNativeUtf8(allocator: arena).cast<Void>(),
        ),
        'groups',
      );
      checkOpenSsl(
        lib,
        lib.sslCtxCtrl(
          ctx,
          ctrlSetSigalgsList,
          0,
          kProfileSigalg.toNativeUtf8(allocator: arena).cast<Void>(),
        ),
        'signature algorithms',
      );
      checkOpenSsl(
        lib,
        lib.sslCtxSetCiphersuites(
          ctx,
          _profileCipher.toNativeUtf8(allocator: arena),
        ),
        'cipher suites',
      );
    });
    checkOpenSsl(lib, lib.sslCtxSetNumTickets(ctx, 0), 'no tickets');
    checkOpenSsl(lib, lib.sslCtxSetMaxEarlyData(ctx, 0), 'no early data');
  }

  /// Peer key pinned by [pin]. OpenSSL's chain result is ignored: the leaf
  /// key and the CertificateVerify signature it makes carry the identity.
  void _pinnedVerify({required bool client, required PinCheck pin}) {
    final callable = NativeCallable<VerifyNative>.isolateLocal((
      int ok,
      Handle storeCtx,
    ) {
      try {
        if (lib.storeCtxDepth(storeCtx) != 0) return 1;
        final key = certificatePublicKey(
          lib,
          lib.storeCtxCurrentCert(storeCtx),
        );
        if (pin(key)) return 1;
        rejection = 'peer public key not pinned';
        return 0;
      } catch (e) {
        // Unreachable: the verify callback reads a certificate OpenSSL passed, so it throws only on allocation
        // coverage:ignore-start
        rejection = '$e';
        // coverage:ignore-end
        return 0;
      }
    }, exceptionalReturn: 0);
    verify = callable;
    final mode = client ? _verifyPeer : _verifyPeer | _verifyFailIfNoPeerCert;
    lib.sslCtxSetVerify(ctx, mode, callable.nativeFunction);
  }

  /// X.509 chain verification against [anchorsPem]; every certificate in
  /// the chain must be signed by ML-DSA-87.
  void _chainVerify({required String hostname, List<String>? anchorsPem}) {
    final nid = _mlDsa87Nid(lib);
    final callable = NativeCallable<VerifyNative>.isolateLocal((
      int ok,
      Handle storeCtx,
    ) {
      try {
        if (ok != 1) {
          rejection = 'certificate chain rejected';
          return 0;
        }
        final cert = lib.storeCtxCurrentCert(storeCtx);
        if (lib.x509SignatureNid(cert) != nid) {
          rejection = 'certificate not signed by ML-DSA-87';
          return 0;
        }
        return 1;
      } catch (e) {
        // Unreachable: the verify callback reads a certificate OpenSSL passed, so it throws only on allocation
        // coverage:ignore-start
        rejection = '$e';
        // coverage:ignore-end
        return 0;
      }
    }, exceptionalReturn: 0);
    verify = callable;
    lib.sslCtxSetVerify(ctx, _verifyPeer, callable.nativeFunction);
    _loadAnchors(anchorsPem);
  }

  void _loadAnchors(List<String>? anchorsPem) {
    if (anchorsPem == null) {
      checkOpenSsl(
        lib,
        lib.sslCtxDefaultVerifyPaths(ctx),
        'default verify paths',
      );
      return;
    }
    final store = lib.sslCtxCertStore(ctx);
    var count = 0;
    for (final pem in anchorsPem) {
      using((arena) {
        final bytes = utf8.encode(pem);
        final buf = arena<Uint8>(bytes.length)
          ..asTypedList(bytes.length).setAll(0, bytes);
        final bio = lib.bioNewMemBuf(buf, bytes.length);
        if (bio == nullptr) throw TlsFailure('BIO: ${lib.drainErrors()}');
        lib.errClearError();
        try {
          var cert = lib.pemReadBioX509(bio, nullptr, nullptr, nullptr);
          while (cert != nullptr) {
            try {
              checkOpenSsl(lib, lib.x509StoreAdd(store, cert), 'trust anchor');
            } finally {
              lib.x509Free(cert);
            }
            count++;
            cert = lib.pemReadBioX509(bio, nullptr, nullptr, nullptr);
          }
        } finally {
          lib.bioFree(bio);
        }
        // Null is also the reader's answer to a corrupt block, so only a clean
        // end of input ends the loop.
        final failure = lib.pemReadError();
        if (failure != null) throw TlsFailure('trust anchor PEM: $failure');
      });
    }
    if (count == 0) throw const TlsFailure('no trust anchor certificate');
  }

  void _newSsl({required bool client, String? hostname}) {
    final rbio = lib.bioNew(lib.bioSMem());
    final wbio = lib.bioNew(lib.bioSMem());
    if (rbio == nullptr || wbio == nullptr) {
      // Unreachable: BIO allocation failure
      // coverage:ignore-start
      throw TlsFailure('BIO_new: ${lib.drainErrors()}');
      // coverage:ignore-end
    }
    this.rbio = rbio;
    this.wbio = wbio;
    ssl = lib.sslNew(ctx);
    if (ssl == nullptr) throw TlsFailure('SSL_new: ${lib.drainErrors()}');
    lib.sslSetBio(ssl, rbio, wbio);
    if (client) {
      lib.sslSetConnectState(ssl);
      if (hostname != null) {
        using((arena) {
          final name = hostname.toNativeUtf8(allocator: arena);
          // An address is not a DNS name: RFC 6066 keeps it out of SNI, and the
          // name check matches DNS names only. The verifier checks the address
          // against the certificate's IP SANs instead.
          if (InternetAddress.tryParse(hostname) != null) {
            checkOpenSsl(
              lib,
              lib.x509VerifyParamSetIpAsc(lib.sslGet0Param(ssl), name),
              'address',
            );
          } else {
            checkOpenSsl(
              lib,
              lib.sslCtrl(ssl, _ctrlSetTlsextHostname, 0, name.cast<Void>()),
              'SNI',
            );
            checkOpenSsl(lib, lib.sslSet1Host(ssl, name), 'hostname');
          }
        });
      }
    } else {
      lib.sslSetAcceptState(ssl);
    }
  }

  void free() {
    if (_freed) return;
    _freed = true;
    if (ssl != nullptr) {
      lib.sslFree(ssl); // frees the BIOs it owns
    } else {
      // Unreachable: SSL_new failure path: allocation only
      // coverage:ignore-start
      if (rbio != nullptr) lib.bioFree(rbio);
      // coverage:ignore-end
      // Unreachable: SSL_new failure path: allocation only
      // coverage:ignore-start
      if (wbio != nullptr) lib.bioFree(wbio);
      // coverage:ignore-end
    }
    lib.sslCtxFree(ctx);
    verify?.close();
  }
}

int _mlDsa87Nid(OpenSsl lib) => using((arena) {
  final nid = lib.objTxt2Nid('ML-DSA-87'.toNativeUtf8(allocator: arena));
  if (nid == 0) throw TlsFailure('OpenSSL does not know ML-DSA-87');
  return nid;
});

/// HMAC-SHA-512 output length: the offer proof.
const int kOfferProofBytes = 64;

/// A [PinCheck] that accepts the raw key whose SHA-384 is [fingerprint], the
/// value a QR code carries. A fingerprint of any other length matches nothing.
PinCheck pinFingerprint(Uint8List fingerprint) =>
    (key) => constantTimeEquals(keyFingerprint(key), fingerprint);

/// SHA-384 of a raw ML-DSA-87 public key: the value an offer's QR code carries.
Uint8List keyFingerprint(Uint8List rawKey) => sha384Sync(rawKey);

/// Offer session: the joiner presents its ML-DSA-87 certificate, which the
/// QR's fingerprint pins; the member proves the offer secret inside the
/// session. External PSK is not used: CNSA 2.0 allows a PSK only together
/// with certificate authentication (draft-becker-cnsa2-tls-profile §9).
Uint8List offerProof(TlsSession session, Uint8List offerSecret) => hmacSha512(
  offerSecret,
  session.exportKey(kOfferProofLabel, length: kOfferProofBytes),
);

/// Member side of the offer: sends the proof as the first application bytes.
Future<void> sendOfferProof(TlsSession session, Uint8List offerSecret) =>
    session.write(offerProof(session, offerSecret));

/// Joiner side of the offer: true when the member's proof matches.
Future<bool> checkOfferProof(
  TlsSession session,
  Uint8List offerSecret, {
  Duration timeout = kPeerTimeout,
}) async {
  final got = await session.read(kOfferProofBytes, timeout);
  return constantTimeEquals(got, offerProof(session, offerSecret));
}

/// Refuses a peer that authenticated with anything but mldsa87. A lookup that
/// fails or names nothing is a refusal too, so an unknown algorithm is never
/// read as the profile's. A peer that presented no certificate signs nothing
/// that is checked, so it passes only where no certificate was asked for: a
/// handshake a resumed or PSK session finished without one must not stand in
/// for the pinned key.
void checkPeerSigalg(
  String? sigalg, {
  required bool peerAuthenticated,
  required bool peerRequired,
}) {
  if (!peerAuthenticated) {
    if (peerRequired) {
      throw TlsIntegrityFailure('the peer presented no certificate');
    }
    return;
  }
  if (sigalg != kProfileSigalg) {
    throw TlsIntegrityFailure(
      'peer signed with ${sigalg ?? 'an unknown algorithm'}, outside the TLS profile',
    );
  }
}

/// Refuses a negotiated protocol version, key-exchange group or cipher suite
/// outside the TLS profile. The context offers only the profile's values, so
/// a mismatch here means a broken profile, and the check says so.
void checkNegotiatedProfile(String version, String group, String cipher) {
  if (version != _profileVersion ||
      group != kProfileGroup ||
      cipher != _profileCipher) {
    throw TlsIntegrityFailure(
      'negotiated $version $group $cipher, outside the TLS profile',
    );
  }
}
