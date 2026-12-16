import 'dart:async';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/tls/tls_session.dart';
import 'package:test/test.dart';

import 'support/tls_support.dart';

import 'package:kodsync/src/codec.dart';

const Duration _wait = Duration(seconds: 10);

Uint8List _bytes(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('OpenSSL loading', () {
    test('refuses a library older than 3.5.0', () {
      expect(
        () => OpenSsl.checkVersion(0x30400000),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            contains('found 3.4.0'),
          ),
        ),
      );
    });

    test('names the patch level it found', () {
      expect(
        () => OpenSsl.checkVersion(0x30405000),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            contains('found 3.4.5'),
          ),
        ),
      );
    });

    test('accepts 3.5.0 and later', () {
      expect(() => OpenSsl.checkVersion(kOpenSslMinVersion), returnsNormally);
      expect(() => OpenSsl.checkVersion(0x30500900), returnsNormally);
    }, skip: openSslSkip);
  });

  group('identity', () {
    test('builds a 2592-byte ML-DSA-87 key from a seed', () {
      final a = TlsIdentity.fromSeed(seedOf(1));
      final b = TlsIdentity.fromSeed(seedOf(1));
      final c = TlsIdentity.fromSeed(seedOf(2));
      addTearDown(() {
        a.close();
        b.close();
        c.close();
      });
      expect(a.publicKey, hasLength(kSignPubBytes));
      expect(a.publicKey, equals(b.publicKey));
      expect(a.publicKey, isNot(equals(c.publicKey)));
    }, skip: openSslSkip);

    test('rejects a seed that is not 32 bytes', () {
      expect(
        () => TlsIdentity.fromSeed(Uint8List(31)),
        throwsA(isA<ArgumentError>()),
      );
    }, skip: openSslSkip);

    test('its certificate and key are refused after close', () {
      final id = TlsIdentity.fromSeed(seedOf(3))..close();
      expect(() => id.certificate, throwsStateError);
      expect(() => id.privateKey, throwsStateError);
    }, skip: openSslSkip);
  });

  group('mutual pinned sessions', () {
    test('exchange bytes and agree on the exporter and keys', () async {
      final server = TlsIdentity.fromSeed(seedOf(10));
      final member = TlsIdentity.fromSeed(seedOf(11));
      addTearDown(() {
        server.close();
        member.close();
      });
      final (clientTcp, serverTcp) = await tcpPair();

      final accepting = TlsSession.accept(
        serverTcp,
        identity: server,
        requirePeer: (key) => constantTimeEquals(key, member.publicKey),
        timeout: _wait,
      );
      final client = await TlsSession.connectPinned(
        clientTcp,
        pin: (key) => constantTimeEquals(key, server.publicKey),
        identity: member,
        timeout: _wait,
      );
      final accepted = await accepting;

      expect(client.peerPublicKey, equals(server.publicKey));
      expect(accepted.peerPublicKey, equals(member.publicKey));
      expect(client.exportKey('label'), equals(accepted.exportKey('label')));
      expect(
        client.exportKey('label'),
        isNot(equals(client.exportKey('other'))),
      );

      await client.write(_bytes('ping'));
      expect(await accepted.read(4, _wait), equals(_bytes('ping')));
      await accepted.write(_bytes('pong!'));
      expect(await client.read(5, _wait), equals(_bytes('pong!')));

      final big = Uint8List.fromList(List.generate(70000, (i) => i & 0xff));
      await client.write(big);
      expect(await accepted.read(big.length, _wait), equals(big));

      await client.close();
      expect(await accepted.readSome(_wait), isNull);
      await accepted.close();
    }, skip: openSslSkip);

    test('client refuses a server key that is not the pinned one', () async {
      final server = TlsIdentity.fromSeed(seedOf(20));
      final other = TlsIdentity.fromSeed(seedOf(21));
      addTearDown(() {
        server.close();
        other.close();
      });
      final (clientTcp, serverTcp) = await tcpPair();
      final accepting = TlsSession.accept(
        serverTcp,
        identity: server,
        timeout: _wait,
      ).then<Object?>((s) => s, onError: (Object e) => e);

      await expectLater(
        TlsSession.connectPinned(
          clientTcp,
          pin: (key) => constantTimeEquals(key, other.publicKey),
          timeout: _wait,
        ),
        throwsA(
          isA<TlsFailure>().having(
            (e) => e.message,
            'message',
            contains('not pinned'),
          ),
        ),
      );
      expect(await accepting, isA<TlsFailure>());
    }, skip: openSslSkip);

    test('server refuses a client key it does not accept', () async {
      final server = TlsIdentity.fromSeed(seedOf(30));
      final stranger = TlsIdentity.fromSeed(seedOf(31));
      final expected = TlsIdentity.fromSeed(seedOf(32));
      addTearDown(() {
        server.close();
        stranger.close();
        expected.close();
      });
      final (clientTcp, serverTcp) = await tcpPair();
      final accepting = TlsSession.accept(
        serverTcp,
        identity: server,
        requirePeer: (key) => constantTimeEquals(key, expected.publicKey),
        timeout: _wait,
      );
      final accepted = accepting.then<Object?>(
        (s) => s,
        onError: (Object e) => e,
      );
      final client = await TlsSession.connectPinned(
        clientTcp,
        pin: (key) => constantTimeEquals(key, server.publicKey),
        identity: stranger,
        timeout: _wait,
      );
      // TLS 1.3 lets the client finish first; the server's refusal arrives
      // as an alert on the next read.
      await expectLater(client.read(1, _wait), throwsA(isA<TlsFailure>()));
      expect(await accepted, isA<TlsFailure>());
    }, skip: openSslSkip);
  });

  group('chain sessions', () {
    test('verify a server certificate by PEM anchor and hostname', () async {
      final server = TlsIdentity.fromSeed(seedOf(40), commonName: 'localhost');
      addTearDown(server.close);
      final (clientTcp, serverTcp) = await tcpPair();
      final accepting = TlsSession.accept(
        serverTcp,
        identity: server,
        timeout: _wait,
      );
      final client = await TlsSession.connectChain(
        clientTcp,
        hostname: 'localhost',
        anchorsPem: [certificatePemOf(server)],
        timeout: _wait,
      );
      final accepted = await accepting;
      expect(client.peerPublicKey, equals(server.publicKey));
      expect(accepted.peerPublicKey, isEmpty);
      await client.write(_bytes('hi'));
      expect(await accepted.read(2, _wait), equals(_bytes('hi')));
      await client.close();
      await accepted.close();
    }, skip: openSslSkip);

    test('refuse a hostname the certificate does not carry', () async {
      final server = TlsIdentity.fromSeed(seedOf(41), commonName: 'localhost');
      addTearDown(server.close);
      final (clientTcp, serverTcp) = await tcpPair();
      final accepting = TlsSession.accept(
        serverTcp,
        identity: server,
        timeout: _wait,
      ).then<Object?>((s) => s, onError: (Object e) => e);
      await expectLater(
        TlsSession.connectChain(
          clientTcp,
          hostname: 'elsewhere.example',
          anchorsPem: [certificatePemOf(server)],
          timeout: _wait,
        ),
        throwsA(isA<TlsFailure>()),
      );
      await accepting;
    }, skip: openSslSkip);
  });

  group('closing while an operation is parked', () {
    late TlsIdentity server;

    setUp(() => server = TlsIdentity.fromSeed(seedOf(41)));
    tearDown(() => server.close());

    test('a write that outlives the close is a peer failure', () async {
      final (client, accepted, gated) = await _gatedPair(server);
      addTearDown(accepted.close);
      final hold = Completer<void>();
      gated.holdWrites = hold.future;
      final writing = client
          .write(Uint8List(40000))
          .then<Object?>((_) => null, onError: (Object e) => e);
      final closing = client.close();
      hold.complete();
      await closing;
      expect(await writing, isA<PeerException>());
    }, skip: openSslSkip);

    test('a read parked on the transport is refused after the close', () async {
      final (client, accepted, gated) = await _gatedPair(server);
      addTearDown(accepted.close);
      final entered = Completer<void>();
      final release = Completer<void>();
      gated.readAnswer = (count) async {
        if (!entered.isCompleted) entered.complete();
        await release.future;
        return Uint8List(count);
      };
      final reading = client
          .read(1, _wait)
          .then<Object?>((_) => null, onError: (Object e) => e);
      await entered.future;
      await client.close();
      release.complete();
      expect(await reading, isA<PeerException>());
    }, skip: openSslSkip);

    test('an OpenSSL error queued while a handshake write is parked does not fail it', () async {
      final id = TlsIdentity.fromSeed(seedOf(30));
      addTearDown(id.close);
      final (clientTcp, serverTcp) = await tcpPair();
      final gated = _GatedChannel(clientTcp);
      final entered = Completer<void>();
      final release = Completer<void>();
      gated.holdWrites = release.future;
      gated.onWrite = () {
        if (!entered.isCompleted) entered.complete();
      };
      final accepting = TlsSession.accept(
        serverTcp,
        identity: id,
        timeout: _wait,
      );
      final connecting = TlsSession.connectPinned(
        gated,
        pin: (key) => constantTimeEquals(key, id.publicKey),
        timeout: _wait,
      );
      await entered.future;
      _queueOpenSslError();
      release.complete();
      final client = await connecting;
      final accepted = await accepting;
      addTearDown(() async {
        await client.close();
        await accepted.close();
      });
      expect(
        client.exportKey('kodsync test'),
        accepted.exportKey('kodsync test'),
      );
    }, skip: openSslSkip);

    test(
      'a transport write that failed is never followed by another record',
      () async {
        final id = TlsIdentity.fromSeed(seedOf(31));
        addTearDown(id.close);
        final (client, accepted, gated) = await _gatedPair(id);
        addTearDown(accepted.close);
        gated.failNextWrite = true;
        final first = await client
            .write(Uint8List(10))
            .then<Object?>((_) => null, onError: (Object e) => e);
        expect(first, isA<PeerException>());
        final sent = gated.writes;
        final second = await client
            .write(Uint8List(10))
            .then<Object?>((_) => null, onError: (Object e) => e);
        expect(second, isNotNull);
        expect(gated.writes, sent);
      },
      skip: openSslSkip,
    );
  });

  group('offer session', () {
    test(
      'joiner pins the fingerprint, member proves the offer secret',
      () async {
        final joiner = TlsIdentity.fromSeed(seedOf(50));
        addTearDown(joiner.close);
        final secret = Uint8List.fromList(List.filled(32, 9));
        final fingerprint = sha384Sync(joiner.publicKey);
        expect(fingerprint, hasLength(48));
        final (memberTcp, joinerTcp) = await tcpPair();

        final joining = TlsSession.accept(
          joinerTcp,
          identity: joiner,
          timeout: _wait,
        );
        final member = await TlsSession.connectPinned(
          memberTcp,
          pin: pinFingerprint(fingerprint),
          timeout: _wait,
        );
        final joined = await joining;
        await sendOfferProof(member, secret);
        expect(await checkOfferProof(joined, secret, timeout: _wait), isTrue);
        await member.close();
        await joined.close();
      },
      skip: openSslSkip,
    );

    test('a member without the offer secret is refused', () async {
      final joiner = TlsIdentity.fromSeed(seedOf(51));
      addTearDown(joiner.close);
      final (memberTcp, joinerTcp) = await tcpPair();
      final joining = TlsSession.accept(
        joinerTcp,
        identity: joiner,
        timeout: _wait,
      );
      final member = await TlsSession.connectPinned(
        memberTcp,
        pin: (key) => constantTimeEquals(key, joiner.publicKey),
        timeout: _wait,
      );
      final joined = await joining;
      await sendOfferProof(member, Uint8List.fromList(List.filled(32, 8)));
      expect(
        await checkOfferProof(
          joined,
          Uint8List.fromList(List.filled(32, 9)),
          timeout: _wait,
        ),
        isFalse,
      );
      await member.close();
      await joined.close();
    }, skip: openSslSkip);

    test('a SHA-256 fingerprint of the key is refused', () async {
      final joiner = TlsIdentity.fromSeed(seedOf(52));
      addTearDown(joiner.close);
      final sha256Fingerprint = await sha256(joiner.publicKey);
      final (memberTcp, joinerTcp) = await tcpPair();
      final joining = TlsSession.accept(
        joinerTcp,
        identity: joiner,
        timeout: _wait,
      ).then<Object?>((s) => s, onError: (Object e) => e);
      await expectLater(
        TlsSession.connectPinned(
          memberTcp,
          pin: pinFingerprint(sha256Fingerprint),
          timeout: _wait,
        ),
        throwsA(isA<TlsFailure>()),
      );
      await joining;
    }, skip: openSslSkip);

    test('a proof under another key, padded to 64 bytes, is refused', () async {
      final joiner = TlsIdentity.fromSeed(seedOf(53));
      addTearDown(joiner.close);
      final secret = Uint8List.fromList(List.filled(32, 7));
      final (memberTcp, joinerTcp) = await tcpPair();
      final joining = TlsSession.accept(
        joinerTcp,
        identity: joiner,
        timeout: _wait,
      );
      final member = await TlsSession.connectPinned(
        memberTcp,
        pin: (key) => constantTimeEquals(key, joiner.publicKey),
        timeout: _wait,
      );
      final joined = await joining;
      final exporter = member.exportKey(kOfferProofLabel, length: 64);
      final legacy = hmacSha512(Uint8List(32), exporter);
      await member.write(
        Uint8List.fromList([...legacy, ...List.filled(32, 0)]),
      );
      expect(await checkOfferProof(joined, secret, timeout: _wait), isFalse);
      await member.close();
      await joined.close();
    }, skip: openSslSkip);
  });
}

/// A channel whose writes and reads a test can hold, so a session can be closed
/// while one of its operations is parked on the transport.
final class _GatedChannel implements PeerChannel {
  _GatedChannel(this._inner);

  final PeerChannel _inner;

  /// Every write waits for this before it reaches the transport.
  Future<void>? holdWrites;

  /// When set, reads are answered by this instead of the transport.
  Future<Uint8List> Function(int count)? readAnswer;

  /// Writes that reached this channel, failed or not.
  int writes = 0;

  /// Called as each write starts, before any hold.
  void Function()? onWrite;

  /// The next write throws instead of reaching the transport.
  bool failNextWrite = false;

  @override
  Future<void> write(Uint8List bytes) async {
    writes++;
    onWrite?.call();
    if (failNextWrite) {
      failNextWrite = false;
      throw const PeerException('transport write failed');
    }
    final hold = holdWrites;
    if (hold != null) await hold;
    return _inner.write(bytes);
  }

  @override
  Future<Uint8List> read(int count, Duration timeout) {
    final answer = readAnswer;
    return answer == null ? _inner.read(count, timeout) : answer(count);
  }

  @override
  Future<void> close() => _inner.close();
}

/// Leaves one error on this thread's OpenSSL queue, as an unrelated failed
/// call would.
void _queueOpenSslError() {
  final lib = OpenSsl.instance;
  using((arena) {
    final junk = arena<Uint8>(4)..asTypedList(4).setAll(0, [1, 2, 3, 4]);
    final bio = lib.bioNewMemBuf(junk, 4);
    try {
      lib.pemReadBioX509(bio, nullptr, nullptr, nullptr);
    } finally {
      lib.bioFree(bio);
    }
  });
}

Future<(TlsSession client, TlsSession server, _GatedChannel gated)> _gatedPair(
  TlsIdentity server,
) async {
  final (clientTcp, serverTcp) = await tcpPair();
  final gated = _GatedChannel(clientTcp);
  final accepting = TlsSession.accept(
    serverTcp,
    identity: server,
    timeout: _wait,
  );
  final client = await TlsSession.connectPinned(
    gated,
    pin: (key) => constantTimeEquals(key, server.publicKey),
    timeout: _wait,
  );
  return (client, await accepting, gated);
}
