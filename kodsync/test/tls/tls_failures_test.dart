import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:test/test.dart';

import 'support/tls_support.dart';
import '../support/net.dart';

/// A peer that answers every read after [gap], one record at a time, with a
/// handshake message that never completes: each read on time, the handshake
/// endless.
class _TrickleChannel implements PeerChannel {
  static const Duration gap = Duration(milliseconds: 100);
  int _reads = 0;

  @override
  Future<void> write(Uint8List bytes) async {}

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    await Future<void>.delayed(gap);
    final header = _reads.isEven;
    _reads++;
    if (header) return Uint8List.fromList([0x16, 0x03, 0x03, 0x00, 0x01]);
    return Uint8List.fromList([_reads == 2 ? 0x02 : 0xff]);
  }

  @override
  Future<void> close() async {}
}

/// Serves one record header and counts the body reads that follow it.
class _HeaderOnlyChannel implements PeerChannel {
  _HeaderOnlyChannel(this._header);

  final List<int> _header;
  int bodyReads = 0;

  @override
  Future<void> write(Uint8List bytes) async {}

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    if (_header.isNotEmpty) {
      final out = Uint8List.fromList(_header);
      _header.clear();
      return out;
    }
    bodyReads++;
    throw const PeerException('peer closed the connection');
  }

  @override
  Future<void> close() async {}
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('a trust anchor that is not a certificate', () {
    test('is refused in the handshake, and the connection is closed', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((_) {});
      final transport = await dialPeer(
        '127.0.0.1',
        server.port,
        allowLoopback: true,
      );
      await expectLater(
        TlsSession.connectChain(
          transport,
          hostname: 'localhost',
          anchorsPem: const ['-----BEGIN CERTIFICATE-----\nnot base64\n'],
          timeout: const Duration(seconds: 2),
        ),
        throwsA(isA<TlsFailure>()),
      );
    }, skip: openSslSkip);
  });

  group('a trust anchor block that is corrupt', () {
    test('is refused even after a good certificate, not skipped', () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      server.listen((_) {});
      final transport = await dialPeer(
        '127.0.0.1',
        server.port,
        allowLoopback: true,
      );
      final good = certificatePemOf(TlsIdentity.fromSeed(seedOf(91)));
      await expectLater(
        TlsSession.connectChain(
          transport,
          hostname: 'localhost',
          anchorsPem: [
            good,
            '-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n',
          ],
          timeout: const Duration(seconds: 2),
        ),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            startsWith('trust anchor PEM'),
          ),
        ),
      );
    }, skip: openSslSkip);
  });

  group('a record that fails after the handshake', () {
    test('is an integrity failure, not a route that merely dropped', () async {
      final server = TlsIdentity.fromSeed(seedOf(93), commonName: 'localhost');
      addTearDown(server.close);
      final (clientTcp, serverTcp) = await tcpPair();
      final accepting = TlsSession.accept(
        serverTcp,
        identity: server,
        timeout: const Duration(seconds: 10),
      );
      final client = await TlsSession.connectChain(
        clientTcp,
        hostname: 'localhost',
        anchorsPem: [certificatePemOf(server)],
        timeout: const Duration(seconds: 10),
      );
      await accepting;
      // An application data record whose body was never sealed under the
      // session keys, so its AEAD check fails.
      await serverTcp.write(
        Uint8List.fromList([0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]),
      );
      await expectLater(
        client.read(1, const Duration(seconds: 10)),
        throwsA(isA<TlsIntegrityFailure>()),
      );
    }, skip: openSslSkip);
  });

  group('an outbound handshake that trickles bytes', () {
    test(
      'is cut at the handshake budget, not left to the per-read '
      'timeout',
      () async {
        final started = DateTime.now();
        await expectLater(
          dialMemberTls(
            _TrickleChannel(),
            memberKey: Uint8List(2592),
            identity: TlsIdentity.fromSeed(seedOf(92)),
            timeout: const Duration(seconds: 2),
          ),
          throwsA(isA<PeerException>()),
        );
        expect(
          DateTime.now().difference(started),
          lessThan(const Duration(seconds: 8)),
        );
      },
      skip: openSslSkip,
      timeout: const Timeout(Duration(seconds: 20)),
    );
  });

  group('a certificate chain', () {
    // The fixtures are test keys and certificates made with the openssl CLI:
    // ecdsa-chain.pem is an ML-DSA-87 leaf under an ECDSA P-384 CA, and
    // mldsa-chain.pem is an ML-DSA-87 leaf under an ML-DSA-87 CA. The leaf key
    // is mldsa-leaf.key, the same for both chains.
    test(
      'whose leaf is signed by an ECDSA CA is refused by the chain check',
      () async {
        final port = await freePort();
        final served = await startOpenSslServer([
          '-accept',
          '$port',
          '-cert',
          'test/tls/fixtures/ecdsa-chain.pem',
          '-key',
          'test/tls/fixtures/mldsa-leaf.key',
          '-tls1_3',
          '-groups',
          'MLKEM1024',
        ]);
        addTearDown(served.kill);
        final transport = await dialPeer(
          '127.0.0.1',
          port,
          allowLoopback: true,
        );
        await expectLater(
          TlsSession.connectChain(
            transport,
            hostname: 'localhost',
            anchorsPem: [
              File('test/tls/fixtures/ecdsa-ca.pem').readAsStringSync(),
            ],
            timeout: const Duration(seconds: 5),
          ),
          throwsA(
            isA<TlsFailure>().having(
              (e) => e.message,
              'message',
              contains('not signed by ML-DSA-87'),
            ),
          ),
        );
      },
      skip: openSslSkip,
    );

    // mldsa-ip-chain.pem names its leaf by an IP address SAN, 127.0.0.1, and
    // has no DNS name: an address must match the SAN, not a DNS match.
    test(
      'whose leaf carries the IP address of an IP host is accepted',
      () async {
        final port = await freePort();
        final served = await startOpenSslServer([
          '-accept',
          '$port',
          '-cert',
          'test/tls/fixtures/mldsa-ip-chain.pem',
          '-key',
          'test/tls/fixtures/mldsa-ip-leaf.key',
          '-tls1_3',
          '-groups',
          'MLKEM1024',
        ]);
        addTearDown(served.kill);
        final transport = await dialPeer(
          '127.0.0.1',
          port,
          allowLoopback: true,
        );
        final session = await TlsSession.connectChain(
          transport,
          hostname: '127.0.0.1',
          anchorsPem: [
            File('test/tls/fixtures/mldsa-ip-ca.pem').readAsStringSync(),
          ],
          timeout: const Duration(seconds: 5),
        );
        addTearDown(session.close);
        expect(session.peerPublicKey, isNotEmpty);
      },
      skip: openSslSkip,
    );

    test('whose IP address SAN names another address is refused', () async {
      final port = await freePort();
      final served = await startOpenSslServer([
        '-accept',
        '$port',
        '-cert',
        'test/tls/fixtures/mldsa-ip-chain.pem',
        '-key',
        'test/tls/fixtures/mldsa-ip-leaf.key',
        '-tls1_3',
        '-groups',
        'MLKEM1024',
      ]);
      addTearDown(served.kill);
      final transport = await dialPeer('127.0.0.1', port, allowLoopback: true);
      await expectLater(
        TlsSession.connectChain(
          transport,
          hostname: '127.0.0.2',
          anchorsPem: [
            File('test/tls/fixtures/mldsa-ip-ca.pem').readAsStringSync(),
          ],
          timeout: const Duration(seconds: 5),
        ),
        throwsA(isA<TlsFailure>()),
      );
    }, skip: openSslSkip);

    test('whose leaf and CA are ML-DSA-87 is accepted', () async {
      final port = await freePort();
      final served = await startOpenSslServer([
        '-accept',
        '$port',
        '-cert',
        'test/tls/fixtures/mldsa-chain.pem',
        '-key',
        'test/tls/fixtures/mldsa-leaf.key',
        '-tls1_3',
        '-groups',
        'MLKEM1024',
      ]);
      addTearDown(served.kill);
      final transport = await dialPeer('127.0.0.1', port, allowLoopback: true);
      final session = await TlsSession.connectChain(
        transport,
        hostname: 'localhost',
        anchorsPem: [File('test/tls/fixtures/mldsa-ca.pem').readAsStringSync()],
        timeout: const Duration(seconds: 5),
      );
      await session.close();
    }, skip: openSslSkip);
  });

  group('an identity certificate name', () {
    test('with a character that is not a DNS label is refused, not issued', () {
      for (final name in [
        'a,b',
        'a,DNS:evil.example',
        'a:b',
        'a=b',
        'a b',
        'a\tb',
        'a\n',
        '',
        'héllo',
      ]) {
        expect(
          () => TlsIdentity.fromSeed(Uint8List(32), commonName: name),
          throwsArgumentError,
          reason: 'name ${name.codeUnits}',
        );
      }
    });

    test('of letters, digits, hyphens and dots is issued', () {
      final id = TlsIdentity.fromSeed(
        Uint8List(32),
        commonName: 'node-1.kodsync.local',
      );
      addTearDown(id.close);
      expect(id.publicKey, hasLength(kSignPubBytes));
    }, skip: openSslSkip);
  });

  group('the library path', () {
    test('a path that is not a library is a TlsFailure naming it', () {
      expect(
        () => OpenSsl.load(
          libsslPath: '/nonexistent/libkodsync-missing.dylib',
          libcryptoPath: openSslLibPath('crypto'),
        ),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            startsWith('cannot load /nonexistent/libkodsync-missing.dylib'),
          ),
        ),
      );
    });

    test('a libssl older than 3.5 is refused, though libcrypto is new', () {
      final dir = openSslDir()!;
      final crypto =
          '$dir/${Platform.isMacOS ? 'libcrypto.4.dylib' : 'libcrypto.so.4'}';
      expect(
        () => OpenSsl.load(libsslPath: crypto, libcryptoPath: crypto),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            startsWith('libssl is not OpenSSL 3.5 or newer'),
          ),
        ),
      );
    }, skip: openSslSkip);

    test('without a path, the platform default is tried and refused '
        'unless it is OpenSSL 3.5', () {
      // Either the default library is not 3.5 or newer, or it is missing.
      // Both are TlsFailures; anything else is a loader bug.
      try {
        OpenSsl.load();
      } on TlsFailure {
        return;
      }
    });
  });

  test('ML-DSA-87 identities are built from 32-byte seeds only', () {
    expect(() => TlsIdentity.fromSeed(Uint8List(31)), throwsArgumentError);
  }, skip: openSslSkip);

  group('one process, one library pair', () {
    test('a second, different pair is refused, and the loaded one is kept', () {
      final ssl = openSslLibPath('ssl')!;
      final crypto = openSslLibPath('crypto')!;
      final first = OpenSsl.load(libsslPath: ssl, libcryptoPath: crypto);
      // The same files under another spelling are a different pair by path.
      final dotted = '/./${ssl.substring(1)}';
      expect(
        () => OpenSsl.load(libsslPath: dotted, libcryptoPath: crypto),
        throwsA(isA<StateError>()),
      );
      expect(identical(OpenSsl.instance, first), isTrue);
    }, skip: openSslSkip);
  });

  group('a record', () {
    test('longer than the TLS 1.3 ciphertext bound is refused before its body '
        'is read', () async {
      final channel = _HeaderOnlyChannel([0x16, 0x03, 0x03, 0x41, 0x01]);
      await expectLater(
        TlsSession.connectPinned(
          channel,
          pin: (_) => true,
          timeout: const Duration(seconds: 2),
        ),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            startsWith('TLS record of 16641 bytes'),
          ),
        ),
      );
      expect(channel.bodyReads, 0);
    }, skip: openSslSkip);
  });
}
