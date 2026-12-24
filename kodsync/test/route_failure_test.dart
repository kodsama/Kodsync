import 'dart:async';
import 'dart:io';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_store.dart' show isRouteFailure;
import 'package:kodsync/src/tls/openssl.dart';
import 'package:test/test.dart';

void main() {
  group('a failure that takes the route down', () {
    test('a refused, reset or timed out connection', () {
      expect(isRouteFailure(const SocketException('refused')), isTrue);
      expect(isRouteFailure(TimeoutException('slow')), isTrue);
      expect(
        isRouteFailure(const TlsFailure('TLS handshake failed: reset')),
        isTrue,
      );
    });

    test('a peer that cannot be reached or kept', () {
      expect(
        isRouteFailure(const PeerUnreachableException('peer timed out')),
        isTrue,
      );
      expect(
        isRouteFailure(const PeerUnreachableException('no address for host')),
        isTrue,
      );
    });
  });

  group('an integrity signal that reaches the caller', () {
    test('a TLS pin or certificate that does not match', () {
      expect(
        isRouteFailure(
          const TlsIntegrityFailure(
            'TLS handshake failed: peer public key not pinned',
          ),
        ),
        isFalse,
      );
    });

    test('a TLS record or profile the peer broke', () {
      expect(
        isRouteFailure(const TlsIntegrityFailure('TLS record of 99999 bytes')),
        isFalse,
      );
    });

    test('a peer frame that is malformed or refused', () {
      expect(
        isRouteFailure(const PeerException('malformed seen vector')),
        isFalse,
      );
      expect(
        isRouteFailure(const PeerException('offer proof refused')),
        isFalse,
      );
    });
  });
}
