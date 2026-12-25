import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/backup.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:test/test.dart';

void main() {
  final random = Random.secure();

  group('PoolKeys copies its key arrays', () {
    test('dropBelow leaves the arrays the caller passed intact', () {
      final k1 = randomBytes(random, 64);
      final k2 = randomBytes(random, 64);
      final keys = PoolKeys(
        app: 'a',
        poolId: 'p',
        naming: Uint8List(64),
        epochs: {1: k1, 2: k2},
      );
      keys.dropBelow(2);
      expect(k1.every((b) => b == 0), isFalse);
      expect(keys.key(2), k2);
    });
  });

  group('member record', () {
    Map<String, Object?> json() => {
      'name': 'Pixel',
      'platform': 'android',
      'client': 'notes/1',
      'library': '1.5.0',
      'protocols': [1, 1],
    };

    test('reads back the platform it names', () {
      expect(MemberRecord.fromJson(json()).platform, 'android');
    });

    test('without a platform it does not parse', () {
      expect(
        () => MemberRecord.fromJson(json()..remove('platform')),
        throwsFormatException,
      );
    });
  });

  group('rendezvous topic', () {
    test('is derived under the kodsync/2 label from the naming key', () async {
      final naming = randomBytes(random, 64);
      final keys = PoolKeys(
        app: 'a',
        poolId: 'p',
        naming: naming,
        epochs: {1: randomBytes(random, 64)},
      );
      expect(
        await keys.rendezvousTopic(),
        await derive(naming, 'rendezvous', const [], 32),
      );
    });
  });

  group('recover-complete attester and signature', () {
    Uint8List body(List<Uint8List> fields) => cat(fields);

    test('a countersign with its signature parses', () {
      final b = ChainBody.parse(
        ChainKind.recoverComplete,
        body([lpStr('dev'), lpStr('att'), lp(Uint8List(4))]),
      );
      expect(b.attester, 'att');
    });

    test('an empty attester with a signature is refused', () {
      expect(
        () => ChainBody.parse(
          ChainKind.recoverComplete,
          body([lpStr('dev'), lpStr(''), lp(Uint8List(4))]),
        ),
        throwsFormatException,
      );
    });

    test('an attester with an empty signature is refused', () {
      expect(
        () => ChainBody.parse(
          ChainKind.recoverComplete,
          body([lpStr('dev'), lpStr('att'), lp(Uint8List(0))]),
        ),
        throwsFormatException,
      );
    });
  });

  group('seen vector', () {
    final head = cat([u64(7), Uint8List(64)..[0] = 9]);

    test('a vector with its head and distinct devices parses', () {
      final v = parseSeenVector(
        cat([head, u32(2), lpStr('a'), u64(1), lpStr('b'), u64(2)]),
      );
      expect(v.head.seq, 7);
      expect(v.head.hash[0], 9);
      expect(v.seen, {'a': 1, 'b': 2});
    });

    test('a vector without its head is refused', () {
      expect(() => parseSeenVector(cat([u32(0)])), throwsFormatException);
    });

    test('a repeated device is refused', () {
      expect(
        () => parseSeenVector(
          cat([head, u32(2), lpStr('a'), u64(1), lpStr('a'), u64(2)]),
        ),
        throwsFormatException,
      );
    });
  });

  group('offer QR query', () {
    final secret = b64u(randomBytes(random, 32));
    String qr(String extra) => 'kodsync:offer?v=3&app=app&s=$secret$extra';

    test('a code with one of each key parses', () {
      expect(parseQrText(qr(''), expectedApp: 'app').app, 'app');
    });

    test('a repeated secret is refused', () {
      expect(
        () => parseQrText(qr('&s=$secret'), expectedApp: 'app'),
        throwsA(isA<InvalidCodeException>()),
      );
    });

    test('a repeated version is refused', () {
      expect(
        () => parseQrText('${qr('')}&v=3', expectedApp: 'app'),
        throwsA(isA<InvalidCodeException>()),
      );
    });

    test('repeated endpoints are still read in order', () {
      final fp = b64u(randomBytes(random, 48));
      final parsed = parseQrText(
        qr('&f=$fp&e=a%3A1&e=b%3A2'),
        expectedApp: 'app',
      );
      expect(parsed.endpoints, ['a:1', 'b:2']);
    });
  });

  group('backup', () {
    BackupHeader header(String device) => BackupHeader(
      protocol: 2,
      library: 'x',
      app: 'a',
      client: 'c',
      schema: 1,
      createdAtMs: 0,
      device: device,
    );

    test('a backup over 16 MiB seals and opens', () async {
      final body = randomBytes(random, 17 * 1024 * 1024);
      final key = BackupKey.fromBytes(randomBytes(random, 64));
      final sealed = await SyncBackup.seal(
        body: body,
        key: key,
        header: header('d'),
      );
      expect(await SyncBackup.open(sealed, key), body);
    }, timeout: const Timeout(Duration(minutes: 5)));

    test('a header whose prefix is too long is refused to seal', () async {
      await expectLater(
        SyncBackup.seal(
          body: Uint8List(1),
          key: BackupKey.fromBytes(randomBytes(random, 64)),
          header: header('d' * 70000),
        ),
        throwsArgumentError,
      );
    });

    test(
      'a stored header whose prefix is too long fails as integrity',
      () async {
        final json = utf8.encode(jsonEncode(header('').toJson()));
        final device = 'd' * (65530 - json.length);
        final headerBytes = utf8.encode(jsonEncode(header(device).toJson()));
        expect(headerBytes.length, 65530);
        final bytes = cat([
          utf8.encode('KSBK'),
          u8(2),
          u32(headerBytes.length),
          headerBytes,
          randomBytes(random, 40),
        ]);
        await expectLater(
          SyncBackup.open(bytes, BackupKey.fromBytes(randomBytes(random, 64))),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('a short frame under a valid seal is an integrity fault', () async {
      final key = BackupKey.fromBytes(randomBytes(random, 64));
      final headerBytes = utf8.encode(jsonEncode(header('d').toJson()));
      final prefix = cat([
        utf8.encode('KSBK'),
        u8(kProtocolVersion),
        u32(headerBytes.length),
        headerBytes,
      ]);
      final sealed = await sealSym(
        key: key.material,
        label: 'backup',
        context: prefix,
        plain: Uint8List(2),
        random: random,
      );
      await expectLater(
        SyncBackup.open(cat([prefix, sealed]), key),
        throwsA(isA<IntegrityException>()),
      );
    });
  });
}
