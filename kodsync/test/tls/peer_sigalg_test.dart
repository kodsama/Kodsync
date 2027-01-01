import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:test/test.dart';

void main() {
  group('the peer signature algorithm', () {
    test('mldsa87 passes', () {
      expect(
        () => checkPeerSigalg(
          'mldsa87',
          peerAuthenticated: true,
          peerRequired: true,
        ),
        returnsNormally,
      );
    });

    test('an unknown algorithm is refused, not read as the profile', () {
      expect(
        () =>
            checkPeerSigalg(null, peerAuthenticated: true, peerRequired: true),
        throwsA(isA<TlsFailure>()),
      );
    });

    test('another algorithm is refused', () {
      expect(
        () => checkPeerSigalg(
          'ecdsa_secp256r1_sha256',
          peerAuthenticated: true,
          peerRequired: true,
        ),
        throwsA(isA<TlsFailure>()),
      );
    });

    test('a peer that presented no certificate is not checked', () {
      expect(
        () => checkPeerSigalg(
          null,
          peerAuthenticated: false,
          peerRequired: false,
        ),
        returnsNormally,
      );
    });

    test('a session that asked for a certificate and got none is refused', () {
      expect(
        () =>
            checkPeerSigalg(null, peerAuthenticated: false, peerRequired: true),
        throwsA(isA<TlsFailure>()),
      );
    });
  });

  group('the negotiated profile', () {
    test('TLS 1.3, MLKEM1024 and TLS_AES_256_GCM_SHA384 pass', () {
      expect(
        () => checkNegotiatedProfile(
          'TLSv1.3',
          'MLKEM1024',
          'TLS_AES_256_GCM_SHA384',
        ),
        returnsNormally,
      );
    });

    test('another version is refused', () {
      expect(
        () => checkNegotiatedProfile(
          'TLSv1.2',
          'MLKEM1024',
          'TLS_AES_256_GCM_SHA384',
        ),
        throwsA(isA<TlsFailure>()),
      );
    });

    test('another group is refused', () {
      expect(
        () => checkNegotiatedProfile(
          'TLSv1.3',
          'X25519',
          'TLS_AES_256_GCM_SHA384',
        ),
        throwsA(isA<TlsFailure>()),
      );
    });

    test('another cipher suite is refused', () {
      expect(
        () => checkNegotiatedProfile(
          'TLSv1.3',
          'MLKEM1024',
          'TLS_AES_128_GCM_SHA256',
        ),
        throwsA(isA<TlsFailure>()),
      );
    });
  });
}
