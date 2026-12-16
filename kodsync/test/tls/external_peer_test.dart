import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/tls/https_client.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:test/test.dart';

import 'support/tls_support.dart';
import '../support/net.dart';

import 'package:kodsync/src/codec.dart';

const Duration _wait = Duration(seconds: 20);

/// Profile suite: our code against the OpenSSL 3.5 CLI as the other end. The
/// refusal cases are peers offering something outside the profile.
late Directory _work;
late String _cli;
late String _mldsaKey;
late String _mldsaCert;
late String _ecKey;
late String _ecCert;
late Uint8List _mldsaPub;

final List<Process> _children = [];

const List<String> _profile = [
  '-tls1_3',
  '-groups',
  'MLKEM1024',
  '-sigalgs',
  'mldsa87',
  '-ciphersuites',
  'TLS_AES_256_GCM_SHA384',
];

Future<void> _run(List<String> args) async {
  final r = await Process.run(_cli, args);
  if (r.exitCode != 0) {
    throw StateError('openssl ${args.first} failed: ${r.stderr}');
  }
}

void _track(Process process) {
  _children.add(process);
  unawaited(process.stdout.drain<void>());
  unawaited(process.stderr.drain<void>());
}

/// `openssl s_server` on a free port, exiting after one connection.
Future<int> _sServer(List<String> options, {bool once = true}) async {
  final port = await freePort();
  _track(
    await Process.start(_cli, [
      's_server',
      '-accept',
      '$port',
      if (once) ...['-naccept', '1'],
      ...options,
    ]),
  );
  return port;
}

/// `openssl s_client` dialing [port]. Its stdin stays open until the test
/// closes it, so the client ends only when the test says so.
Future<Process> _sClient(int port, List<String> options) async {
  final process = await Process.start(_cli, [
    's_client',
    '-connect',
    '127.0.0.1:$port',
    '-quiet',
    ...options,
  ]);
  _track(process);
  return process;
}

/// Dials until the s_server listens. A refused dial costs the server nothing.
Future<PeerChannel> _dialWhenListening(int port) async {
  for (var attempt = 0; ; attempt++) {
    try {
      return channelOf(
        await Socket.connect(InternetAddress.loopbackIPv4, port),
      );
    } on SocketException {
      if (attempt >= 100) rethrow;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
  }
}

void main() {
  setUpAll(() async {
    if (openSslSkip != null) return;
    loadOpenSsl();
    _cli = openSslCli();
    _work = await Directory.systemTemp.createTemp('kodsync-tls-');
    _mldsaKey = '${_work.path}/mldsa.key';
    _mldsaCert = '${_work.path}/mldsa.pem';
    _ecKey = '${_work.path}/ec.key';
    _ecCert = '${_work.path}/ec.pem';
    final pubDer = '${_work.path}/mldsa.pub.der';
    await _run(['genpkey', '-algorithm', 'ML-DSA-87', '-out', _mldsaKey]);
    await _run([
      'req', '-x509', '-new', '-key', _mldsaKey, //
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
      '-days', '2', '-out', _mldsaCert,
    ]);
    await _run([
      'pkey',
      '-in',
      _mldsaKey,
      '-pubout',
      '-outform',
      'DER',
      '-out',
      pubDer,
    ]);
    _mldsaPub = rawKeyFromSpkiDer(await File(pubDer).readAsBytes());
    await _run([
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-keyout',
      _ecKey,
      '-subj',
      '/CN=localhost',
      '-days',
      '2',
      '-out',
      _ecCert,
    ]);
  });

  tearDownAll(() async {
    for (final child in _children) {
      child.kill();
      await child.exitCode;
    }
    if (openSslSkip == null) await _work.delete(recursive: true);
  });

  group('identity certificate', () {
    test('is an X.509 v3 ML-DSA-87 certificate that verifies itself', () async {
      final identity = TlsIdentity.fromSeed(
        seedOf(80),
        commonName: 'localhost',
      );
      addTearDown(identity.close);
      final pem = '${_work.path}/identity.pem';
      await File(pem).writeAsString(certificatePemOf(identity));

      final text = await Process.run(_cli, [
        'x509',
        '-in',
        pem,
        '-noout',
        '-text',
      ]);
      expect(text.stdout, contains('Version: 3'));
      expect(text.stdout, contains('Signature Algorithm: ML-DSA-87'));
      expect(text.stdout, contains('Public Key Algorithm: ML-DSA-87'));

      final verify = await Process.run(_cli, ['verify', '-CAfile', pem, pem]);
      expect(verify.exitCode, 0, reason: '${verify.stdout}${verify.stderr}');

      // The certificate's key is the one the seed derives.
      final pubPem = await Process.run(_cli, [
        'x509',
        '-in',
        pem,
        '-pubkey',
        '-noout',
      ]);
      final pubPemFile = File('${_work.path}/identity.pub.pem')
        ..writeAsStringSync(pubPem.stdout as String);
      final pubDer = '${_work.path}/identity.pub.der';
      await _run([
        'pkey',
        '-pubin',
        '-in',
        pubPemFile.path,
        '-outform',
        'DER',
        '-out',
        pubDer,
      ]);
      expect(
        rawKeyFromSpkiDer(await File(pubDer).readAsBytes()),
        equals(identity.publicKey),
      );
    }, skip: openSslSkip);
  });

  group('our client against OpenSSL as server', () {
    test('negotiates MLKEM1024 with ML-DSA-87 and pins the key', () async {
      final pem = await File(_mldsaCert).readAsString();
      final chainPort = await _sServer([
        '-cert',
        _mldsaCert,
        '-key',
        _mldsaKey,
        ..._profile,
      ]);
      final chain = await TlsSession.connectChain(
        await _dialWhenListening(chainPort),
        hostname: 'localhost',
        anchorsPem: [pem],
        timeout: _wait,
      );
      expect(chain.peerPublicKey, equals(_mldsaPub));
      await chain.close();

      final pinnedPort = await _sServer([
        '-cert',
        _mldsaCert,
        '-key',
        _mldsaKey,
        ..._profile,
      ]);
      final pinned = await TlsSession.connectPinned(
        await _dialWhenListening(pinnedPort),
        pin: (key) => constantTimeEquals(key, _mldsaPub),
        timeout: _wait,
      );
      expect(pinned.peerPublicKey, equals(_mldsaPub));
      await pinned.close();
    }, skip: openSslSkip);

    // Each server offers one thing outside the profile.
    final refusals = <(String, List<String> Function())>[
      (
        'X25519',
        () => [
          '-cert',
          _mldsaCert,
          '-key',
          _mldsaKey,
          '-tls1_3',
          '-groups',
          'X25519',
          '-sigalgs',
          'mldsa87',
        ],
      ),
      (
        'X25519MLKEM768',
        () => [
          '-cert',
          _mldsaCert,
          '-key',
          _mldsaKey,
          '-tls1_3',
          '-groups',
          'X25519MLKEM768',
          '-sigalgs',
          'mldsa87',
        ],
      ),
      (
        'TLS 1.2',
        () => [
          '-cert',
          _ecCert,
          '-key',
          _ecKey,
          '-tls1_2',
          '-cipher',
          'ECDHE-ECDSA-AES256-GCM-SHA384',
        ],
      ),
      (
        'TLS_AES_128_GCM_SHA256',
        () => [
          '-cert',
          _mldsaCert,
          '-key',
          _mldsaKey,
          '-tls1_3',
          '-groups',
          'MLKEM1024',
          '-sigalgs',
          'mldsa87',
          '-ciphersuites',
          'TLS_AES_128_GCM_SHA256',
        ],
      ),
      (
        'ECDSA certificate',
        () => ['-cert', _ecCert, '-key', _ecKey, ..._profile],
      ),
    ];
    for (final (name, options) in refusals) {
      test('refuses a server offering $name', () async {
        final pem = await File(
          name == 'ECDSA certificate' || name == 'TLS 1.2'
              ? _ecCert
              : _mldsaCert,
        ).readAsString();
        final port = await _sServer(options());
        await expectLater(
          TlsSession.connectChain(
            await _dialWhenListening(port),
            hostname: 'localhost',
            anchorsPem: [pem],
            timeout: _wait,
          ),
          throwsA(isA<TlsFailure>()),
        );
      }, skip: openSslSkip);
    }

    test('refuses a server key that is not pinned', () async {
      final port = await _sServer([
        '-cert',
        _ecCert,
        '-key',
        _ecKey,
        ..._profile,
      ]);
      await expectLater(
        TlsSession.connectPinned(
          await _dialWhenListening(port),
          pin: (key) => constantTimeEquals(key, _mldsaPub),
          timeout: _wait,
        ),
        throwsA(isA<TlsFailure>()),
      );
    }, skip: openSslSkip);

    test('reads an HTTPS response from s_server -www', () async {
      final pem = await File(_mldsaCert).readAsString();
      final port = await _sServer([
        '-cert',
        _mldsaCert,
        '-key',
        _mldsaKey,
        '-www',
        ..._profile,
      ], once: false);
      // A probe that sends nothing waits out the server's start-up.
      await (await _dialWhenListening(port)).close();
      final client = ProfileHttpClient(anchorsPem: [pem], timeout: _wait);
      addTearDown(client.close);
      final response = await client.get(Uri.parse('https://localhost:$port/'));
      expect(response.statusCode, 200);
      expect(response.body, isNotEmpty);
    }, skip: openSslSkip);
  });

  group('our server against OpenSSL as client', () {
    late TlsIdentity server;

    setUp(() {
      server = TlsIdentity.fromSeed(seedOf(70), commonName: 'localhost');
    });
    tearDown(() => server.close());

    /// Listens, starts an s_client with [options] against the listener, and
    /// returns the accept future and the client process.
    Future<(Future<TlsSession>, Process)> dialedBy(
      List<String> options, {
      bool pinMember = false,
    }) async {
      final listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(listener.close);
      final incoming = listener.first;
      final client = await _sClient(listener.port, options);
      final accepting = incoming.then(
        (raw) => TlsSession.accept(
          channelOf(raw),
          identity: server,
          requirePeer: pinMember
              ? (key) => constantTimeEquals(key, _mldsaPub)
              : null,
          timeout: _wait,
        ),
      );
      return (accepting, client);
    }

    test(
      'accepts an ML-DSA-87 client on MLKEM1024 and reads its key',
      () async {
        final (accepting, client) = await dialedBy([
          '-cert',
          _mldsaCert,
          '-key',
          _mldsaKey,
          ..._profile,
        ], pinMember: true);
        final session = await accepting;
        expect(session.peerPublicKey, equals(_mldsaPub));
        await session.close();
        client.stdin.close();
        await client.exitCode;
      },
      skip: openSslSkip,
    );

    test('refuses a client offering X25519 only', () async {
      final (accepting, client) = await dialedBy([
        '-groups',
        'X25519',
        '-tls1_3',
      ]);
      await expectLater(accepting, throwsA(isA<TlsFailure>()));
      client.stdin.close();
      await client.exitCode;
    }, skip: openSslSkip);

    test('refuses a client on TLS 1.2', () async {
      final (accepting, client) = await dialedBy(['-tls1_2']);
      await expectLater(accepting, throwsA(isA<TlsFailure>()));
      client.stdin.close();
      await client.exitCode;
    }, skip: openSslSkip);

    test('refuses a client with an ECDSA certificate', () async {
      final (accepting, client) = await dialedBy([
        '-cert',
        _ecCert,
        '-key',
        _ecKey,
        ..._profile,
      ], pinMember: true);
      await expectLater(accepting, throwsA(isA<TlsFailure>()));
      client.stdin.close();
      await client.exitCode;
    }, skip: openSslSkip);
  });
}
