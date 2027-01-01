import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain_state.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/tls/openssl.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

Uint8List fill(int n, int v) => Uint8List.fromList(List.filled(n, v));

Uint8List bytes(int n, [int start = 0]) =>
    Uint8List.fromList([for (var i = 0; i < n; i++) (start + i) & 0xff]);

void main() {
  group('derive', () {
    // Vectors from Python's cryptography package (HKDF-SHA512, 64 zero byte
    // salt, info built by hand in a throwaway venv), so the pinned hex does
    // not rest on this package's own derive(). bytes(64) is 0x00..0x3f.
    final ikm = bytes(64);
    const parts = ['notes', 'ABCDEFGHJKMNPQRS'];

    test('matches the pinned vector for L = 64, the default', () async {
      expect(
        hex(await derive(ikm, 'record', parts)),
        'f24f135ce43a00a371e1e7577832408d688f4f18eba13e9523086be78284f678d64bcfaf4d58975b286b8bdb3f39310847c3b6a2a593ab6f282fc7bd55c4fa3b',
      );
    });

    test('matches the pinned vector for L = 3', () async {
      expect(hex(await derive(ikm, 'keyword', parts, 3)), '80d132');
    });

    test('length prefixes keep part boundaries apart', () async {
      expect(
        await derive(ikm, 'x', ['ab', 'c']),
        isNot(await derive(ikm, 'x', ['a', 'bc'])),
      );
    });
  });

  group('HMAC-SHA512', () {
    // RFC 4231 test cases 1, 2 and 6.
    test('RFC 4231 test case 1', () async {
      expect(
        hex(hmacSha512(fill(20, 0x0b), 'Hi There'.codeUnits)),
        '87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cd'
        'edaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854',
      );
    });

    test('RFC 4231 test case 2', () async {
      expect(
        hex(
          hmacSha512(
            'Jefe'.codeUnits,
            'what do ya want for nothing?'.codeUnits,
          ),
        ),
        '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554'
        '9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
      );
    });

    test('RFC 4231 test case 6 (key longer than the block)', () async {
      expect(
        hex(
          hmacSha512(
            fill(131, 0xaa),
            'Test Using Larger Than Block-Size Key - Hash Key First'.codeUnits,
          ),
        ),
        '80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598',
      );
    });
  });

  group('synchronous digests and the library directory', () {
    test('SHA-1 and SHA-384 match FIPS 180-4 for "abc"', () {
      expect(
        hex(sha1Sync(utf8.encode('abc'))),
        'a9993e364706816aba3e25717850c26c9cd0d89d',
      );
      expect(
        hex(sha384Sync(utf8.encode('abc'))),
        'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed'
        '8086072ba1e7cc2358baeca134c825a7',
      );
    });

    test(
      'a library opens inside the configured directory, never by bare name',
      () {
        expect(
          openSslLibraryPath('libssl.3.dylib', '/opt/ssl/lib'),
          '/opt/ssl/lib/libssl.3.dylib',
        );
        for (final dir in [null, '']) {
          expect(
            () => openSslLibraryPath('libssl.3.dylib', dir),
            throwsA(
              isA<OpenSslFailure>().having(
                (e) => e.message,
                'message',
                allOf(contains('KODSYNC_OPENSSL_DIR'), contains('SyncConfig')),
              ),
            ),
            reason: 'dir: $dir',
          );
        }
      },
    );

    test('a relative library directory is refused, not read from the cwd', () {
      expect(
        () => openSslLibraryPath('libssl.3.dylib', 'lib/openssl'),
        throwsA(isA<TlsFailure>()),
      );
    });

    test('a library name with no directory is refused on every system, since '
        'each loader searches paths a planted copy could sit in', () {
      for (final os in ['windows', 'macos', 'linux', 'android']) {
        expect(
          () => openSslLibraryPath(defaultLibraryName('crypto', os), null),
          throwsA(isA<OpenSslFailure>()),
          reason: os,
        );
      }
      expect(
        openSslLibraryPath('libssl-4-x64.dll', '/opt/kodsync'),
        '/opt/kodsync/libssl-4-x64.dll',
      );
    });
  });

  group('AES-256-GCM', () {
    // McGrew and Viega, GCM spec test case 16 (also NIST SP 800-38D examples).
    test('matches the published test case 16', () async {
      final box = await aes256GcmSeal(
        key: hexBytes(
          'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
        ),
        nonce: hexBytes('cafebabefacedbaddecaf888'),
        aad: hexBytes('feedfacedeadbeeffeedfacedeadbeefabaddad2'),
        plain: hexBytes(
          'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
          '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
        ),
      );
      expect(
        hex([...box.cipherText, ...box.tag]),
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece'
        '0f4e1768cddf8853bb2d551b',
      );
    });
  });

  group('PoolKeys', () {
    test('keyword is stable for a fixed naming key', () async {
      final keys = PoolKeys(
        naming: Uint8List(64),
        app: 'notes',
        poolId: 'ABCDEFGH23456789',
        epochs: {1: bytes(64)},
      );
      // The keyword's 3 bytes, pinned from tool/crypto_vectors.py's HKDF.
      expect(await keys.keyword(), keywordFromBits(hexBytes('1718a3')));
    });

    test('record ids are 22 characters and depend on the naming key', () async {
      final a = PoolKeys(
        naming: Uint8List(64),
        app: 'x1',
        poolId: 'ABCDEFGH23456789',
        epochs: {1: bytes(64)},
      );
      final b = PoolKeys(
        naming: bytes(64, 1),
        app: 'x1',
        poolId: 'ABCDEFGH23456789',
        epochs: {1: bytes(64)},
      );
      final id = await a.recordId('notes', 'n1');
      expect(id, hasLength(22));
      expect(id, isNot(await b.recordId('notes', 'n1')));
      expect(id, isNot(await a.recordId('notes', 'n2')));
    });
  });

  group('challenge message', () {
    test('names the app, so a signature for one app fails for another', () {
      Uint8List message(String app) => challengeMessage(
        purpose: 'session',
        app: app,
        challenge: 'CH',
        poolId: 'POOL',
        deviceId: 'DEV',
        origin: 'https://sync.example.com',
      );
      expect(message('notes'), isNot(equals(message('tasks'))));
    });

    test('is the label, the app, then the fields and the origin', () {
      expect(
        challengeMessage(
          purpose: 'create-pool',
          app: 'notes',
          challenge: 'CH',
          poolId: 'POOL',
          deviceId: 'DEV',
          origin: 'https://sync.example.com',
        ),
        equals(
          utf8.encode(
            'kodsync/2/create-pool\n\x00\x05notesCH\nPOOL\nDEV\nhttps://sync.example.com',
          ),
        ),
      );
    });

    test(
      'names the server, so a relayed challenge signs for the wrong one',
      () {
        Uint8List message(String origin) => challengeMessage(
          purpose: 'session',
          app: 'notes',
          challenge: 'CH',
          poolId: 'POOL',
          deviceId: 'DEV',
          origin: origin,
        );
        expect(
          message('https://sync.example.com'),
          equals(
            utf8.encode(
              'kodsync/2/session\n\x00\x05notesCH\nPOOL\nDEV\nhttps://sync.example.com',
            ),
          ),
        );
        expect(
          message('https://a.example'),
          isNot(equals(message('https://b.example'))),
        );
      },
    );
  });

  group('wraps', () {
    const app = 'notes';
    const pool = 'ABCDEFGH23456789';
    final random = Random(3);
    final pk1 = bytes(64, 10);
    final pk2 = bytes(64, 50);
    final head = bytes(64, 3);
    final chainKey = bytes(64, 77);

    late KemKey device;
    late Uint8List devicePub;

    setUp(() async {
      device = KemKey.fromSeed(bytes(64, 99));
      devicePub = device.publicKey;
    });

    Future<EpochKey> epoch1() async => EpochKey(
      naming: Uint8List(64),
      epoch: 1,
      key: pk1,
      auth: await epochAuth(
        app: app,
        poolId: pool,
        epoch: 1,
        key: pk1,
        chainHead: head,
      ),
    );

    Future<EpochKey> epoch2() async => EpochKey(
      naming: Uint8List(64),
      epoch: 2,
      key: pk2,
      auth: await epochAuth(
        app: app,
        poolId: pool,
        epoch: 2,
        key: pk2,
        previousKey: pk1,
        chainHead: head,
      ),
    );

    Future<EpochBinding> binding2() async => EpochBinding(
      actor: 'alice',
      authHash: await epochCommitment(
        epoch: 2,
        key: pk2,
        naming: Uint8List(64),
        auth: (await epoch2()).auth,
      ),
      chainHead: head,
    );

    test(
      'round trip keeps the auth, and the blob is within its bound',
      () async {
        final blob = await wrapEpochKey(
          app: app,
          poolId: pool,
          recipient: 'dev1',
          recipientPub: devicePub,
          chain: chainKey,
          epochKey: await epoch2(),
          random: random,
        );
        // The plaintext is 196 bytes: epoch, key, naming and auth. The outer
        // layer adds the P3 overhead, the inner one the P2 overhead.
        expect(
          blob.length,
          lessThanOrEqualTo(kSymOverhead + kSealToOverhead + 196),
        );
        // The inner P2 is 196 + 1815 bytes: the ML-KEM ciphertext and wrapped
        // key sit inside it, and the outer layer is sealed under the chain.
        final inner = await openSym(
          key: chainKey,
          label: 'wrap',
          context: cat([lpStr(app), lpStr(pool), lpStr('dev1'), u32(2)]),
          sealed: blob,
        );
        expect(inner, hasLength(2011));
        final opened = await unwrapEpochKey(
          app: app,
          poolId: pool,
          recipient: 'dev1',
          box: device,
          chain: chainKey,
          epoch: 2,
          blob: blob,
        );
        expect(opened.key, pk2);
        expect(opened.auth, (await epoch2()).auth);
      },
    );

    test(
      'wrong recipient, epoch, pool, key or chain secret fails to open',
      () async {
        final blob = await wrapEpochKey(
          app: app,
          poolId: pool,
          recipient: 'dev1',
          recipientPub: devicePub,
          chain: chainKey,
          epochKey: await epoch1(),
          random: random,
        );
        Future<void> open({
          String p = pool,
          String r = 'dev1',
          int e = 1,
          KemKey? k,
          Uint8List? chain,
        }) => unwrapEpochKey(
          app: app,
          poolId: p,
          recipient: r,
          box: k ?? device,
          chain: chain ?? chainKey,
          epoch: e,
          blob: blob,
        );
        await expectLater(
          open(p: 'ZZZZZZZZ23456789'),
          throwsA(isA<IntegrityException>()),
        );
        await expectLater(open(r: 'dev2'), throwsA(isA<IntegrityException>()));
        await expectLater(open(e: 2), throwsA(isA<IntegrityException>()));
        await expectLater(
          open(k: KemKey.fromSeed(bytes(64, 7))),
          throwsA(isA<IntegrityException>()),
        );
        // Breaking the KEM alone is not enough: the outer layer needs the chain
        // secret, which a removed device no longer holds.
        await expectLater(
          open(chain: bytes(64, 78)),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('auth chain accepts epochs in order', () async {
      final held = <int, Uint8List>{};
      await acceptEpoch(
        app: app,
        poolId: pool,
        held: held,
        wrap: await epoch1(),
        binding: null,
      );
      await acceptEpoch(
        app: app,
        poolId: pool,
        held: held,
        wrap: await epoch2(),
        binding: await binding2(),
      );
      expect(held.keys, [1, 2]);
    });

    test('a forged epoch made without the previous key is rejected', () async {
      final held = <int, Uint8List>{1: pk1};
      final forgedKey = bytes(32, 200);
      final forgedAuth = await epochAuth(
        app: app,
        poolId: pool,
        epoch: 2,
        key: forgedKey,
        previousKey: bytes(32, 77),
        chainHead: head,
      );
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: held,
          wrap: EpochKey(
            naming: Uint8List(64),
            epoch: 2,
            key: forgedKey,
            auth: forgedAuth,
          ),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(held.containsKey(2), isFalse);
    });

    test('zero auth only passes for epoch 1, and gaps are refused', () async {
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: {1: pk1},
          wrap: EpochKey(
            naming: Uint8List(64),
            epoch: 2,
            key: pk2,
            auth: Uint8List(kAuthBytes),
          ),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: {},
          wrap: EpochKey(
            naming: Uint8List(64),
            epoch: 1,
            key: pk1,
            auth: bytes(64, 1),
          ),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
      // A first epoch above the floor has no predecessor here: the chain's
      // commitment is the only check, and it is accepted.
      final anchored = <int, Uint8List>{};
      await acceptEpoch(
        app: app,
        poolId: pool,
        held: anchored,
        wrap: await epoch2(),
        binding: await binding2(),
      );
      expect(anchored.keys, [2]);
      await acceptEpoch(
        app: app,
        poolId: pool,
        held: {1: pk1},
        wrap: await epoch2(),
        binding: await binding2(),
      );
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: {1: pk1, 2: pk1},
          wrap: EpochKey(
            naming: Uint8List(64),
            epoch: 4,
            key: pk2,
            auth: bytes(64, 4),
          ),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a held epoch whose wrap carries another auth is refused', () async {
      // The key matches the one held, but the auth is not the chain's: kept,
      // it would be sealed into welcomes and kits.
      final good = await epoch2();
      final wrongAuth = EpochKey(
        naming: good.naming,
        epoch: 2,
        key: good.key,
        auth: bytes(64, 9),
      );
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: {1: pk1, 2: good.key},
          wrap: wrongAuth,
          binding: await binding2(),
        ),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: {1: pk1},
          wrap: EpochKey(
            naming: Uint8List(64),
            epoch: 1,
            key: pk1,
            auth: bytes(64, 1),
          ),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a held epoch with a different key is refused', () async {
      await expectLater(
        acceptEpoch(
          app: app,
          poolId: pool,
          held: {1: bytes(64, 1)},
          wrap: await epoch1(),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('sealSym: P3 under a symmetric key', () {
    final key = bytes(64, 9);
    final context = cat([lpStr('notes'), lpStr('pool-a'), bytes(16, 3)]);

    test('opens under the same key, label and context', () async {
      final sealed = await sealSym(
        key: key,
        label: 'record',
        context: context,
        plain: bytes(300),
        random: Random(3),
      );
      expect(
        await openSym(
          key: key,
          label: 'record',
          context: context,
          sealed: sealed,
        ),
        bytes(300),
      );
    });

    test('fails for another context: a record moved to another slot', () async {
      final sealed = await sealSym(
        key: key,
        label: 'record',
        context: context,
        plain: bytes(300),
        random: Random(3),
      );
      final moved = cat([lpStr('notes'), lpStr('pool-a'), bytes(16, 4)]);
      await expectLater(
        openSym(key: key, label: 'record', context: moved, sealed: sealed),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('fails for another label: a record cannot open as a backup', () async {
      final sealed = await sealSym(
        key: key,
        label: 'record',
        context: context,
        plain: bytes(300),
        random: Random(3),
      );
      await expectLater(
        openSym(key: key, label: 'backup', context: context, sealed: sealed),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('fails for another key and for any changed byte', () async {
      final sealed = await sealSym(
        key: key,
        label: 'record',
        context: context,
        plain: bytes(300),
        random: Random(3),
      );
      await expectLater(
        openSym(
          key: bytes(64, 8),
          label: 'record',
          context: context,
          sealed: sealed,
        ),
        throwsA(isA<IntegrityException>()),
      );
      for (final at in [0, 20, 40, 100, sealed.length - 1]) {
        final bent = Uint8List.fromList(sealed)..[at] ^= 1;
        await expectLater(
          openSym(key: key, label: 'record', context: context, sealed: bent),
          throwsA(isA<IntegrityException>()),
          reason: 'byte $at',
        );
      }
    });

    test('adds no more than kSymOverhead to its plaintext', () async {
      final sealed = await sealSym(
        key: key,
        label: 'record',
        context: context,
        plain: bytes(300),
        random: Random(3),
      );
      expect(sealed.length - 300, lessThanOrEqualTo(kSymOverhead));
    });
  });

  group('device seeds come from the RBG only', () {
    test('a stored sign seed reproduces the same key', () {
      final seed = drawSignSeed(Random(5));
      expect(
        SignKey.fromSeed(seed).publicKey,
        SignKey.fromSeed(seed).publicKey,
      );
      expect(SignKey.fromSeed(seed).seed, seed);
    });

    test('a sign seed of the wrong length is refused', () {
      expect(() => SignKey.fromSeed(List.filled(31, 1)), throwsArgumentError);
    });

    test('a stored KEM seed reproduces the same key', () {
      final seed = drawKemSeed(Random(5));
      expect(KemKey.fromSeed(seed).publicKey, KemKey.fromSeed(seed).publicKey);
      expect(KemKey.fromSeed(seed).seed, seed);
    });

    test('the seeds are the RBG bytes, not a KDF output of another secret', () {
      expect(drawSignSeed(Random(5)), randomBytes(Random(5), kSignSeedBytes));
      expect(drawKemSeed(Random(5)), randomBytes(Random(5), kKemSeedBytes));
    });
  });

  group('randomness from the library DRBG', () {
    test('each draw gives fresh bytes of the requested length', () {
      const rng = OpenSslRandom();
      final first = randomBytes(rng, 32);
      expect(first, hasLength(32));
      expect(randomBytes(rng, 32), isNot(first));
    });

    test('bytes gives the requested length, fresh on every call', () {
      const rng = OpenSslRandom();
      final first = rng.bytes(64);
      expect(first, hasLength(64));
      expect(rng.bytes(64), isNot(first));
    });

    test('bytes refuses a negative length', () {
      const rng = OpenSslRandom();
      expect(() => rng.bytes(-1), throwsArgumentError);
      expect(rng.bytes(0), isEmpty);
    });

    test('nextInt stays inside [0, max) for every bound', () {
      const rng = OpenSslRandom();
      for (final max in [1, 2, 7, 256, 1 << 32]) {
        for (var i = 0; i < 50; i++) {
          expect(rng.nextInt(max), inInclusiveRange(0, max - 1));
        }
      }
      expect(() => rng.nextInt(0), throwsRangeError);
    });

    test('nextBool and nextDouble are drawn from the same source', () {
      const rng = OpenSslRandom();
      final doubles = [for (var i = 0; i < 20; i++) rng.nextDouble()];
      expect(doubles, everyElement(inInclusiveRange(0.0, 1.0)));
      expect(doubles.toSet(), hasLength(greaterThan(1)));
      expect([for (var i = 0; i < 40; i++) rng.nextBool()], contains(true));
    });
  });

  group('native input checks', () {
    test(
      'a key unwrap of a length that is not a wrapped key is refused',
      () async {
        for (final length in [0, 7, 16]) {
          await expectLater(
            aesKeyUnwrap(fill(32, 1), fill(length, 2)),
            throwsA(isA<IntegrityException>()),
          );
        }
      },
    );

    test('a GCM tag of another length never opens the message', () async {
      final key = fill(32, 4);
      final nonce = fill(12, 5);
      final aad = [1];
      final plain = [9, 9, 9];
      final box = await aes256GcmSeal(
        key: key,
        nonce: nonce,
        aad: aad,
        plain: plain,
      );
      expect(
        await aes256GcmOpen(
          key: key,
          nonce: nonce,
          aad: aad,
          cipherText: box.cipherText,
          tag: [box.tag[0]],
        ),
        isNull,
      );
      expect(
        await aes256GcmOpen(
          key: key,
          nonce: nonce,
          aad: aad,
          cipherText: box.cipherText,
          tag: box.tag,
        ),
        plain,
      );
    });

    test(
      'an AES-256 key that is not 32 bytes is refused before native use',
      () async {
        for (final length in [0, 16, 31, 33, 64]) {
          await expectLater(
            aes256GcmSeal(
              key: fill(length, 4),
              nonce: fill(12, 5),
              aad: const [],
              plain: const [1],
            ),
            throwsArgumentError,
          );
          await expectLater(
            aes256GcmOpen(
              key: fill(length, 4),
              nonce: fill(12, 5),
              aad: const [],
              cipherText: const [1],
              tag: fill(16, 6),
            ),
            throwsArgumentError,
          );
        }
      },
    );

    test('a key wrap under a key that is not 32 bytes is refused', () async {
      for (final length in [16, 24, 64]) {
        await expectLater(
          aesKeyWrap(fill(length, 1), fill(16, 2)),
          throwsArgumentError,
        );
        await expectLater(
          aesKeyUnwrap(fill(length, 1), fill(24, 2)),
          throwsArgumentError,
        );
      }
    });

    test('an HKDF output outside 1 to 255 hash blocks is refused', () async {
      for (final length in [-1, 0, 255 * 64 + 1]) {
        await expectLater(
          hkdfSha512(
            fill(32, 1),
            salt: const [],
            info: const [],
            length: length,
          ),
          throwsArgumentError,
        );
      }
      expect(
        await hkdfSha512(
          fill(32, 1),
          salt: const [],
          info: const [],
          length: 255 * 64,
        ),
        hasLength(255 * 64),
      );
    });

    test('a GCM nonce that is not 12 bytes is refused', () async {
      await expectLater(
        aes256GcmSeal(
          key: fill(32, 4),
          nonce: fill(3, 5),
          aad: const [],
          plain: const [1],
        ),
        throwsArgumentError,
      );
      await expectLater(
        aes256GcmOpen(
          key: fill(32, 4),
          nonce: fill(13, 5),
          aad: const [],
          cipherText: const [1],
          tag: fill(16, 6),
        ),
        throwsArgumentError,
      );
    });
  });
}
