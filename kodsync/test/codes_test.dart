import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/bip39_english.dart';
import 'package:kodsync/src/codec.dart' show b64u;
import 'package:test/test.dart';
import 'package:kodsync/src/codes.dart';

final Uint8List _secret = Uint8List.fromList(List.generate(32, (i) => i));
const String _secretText = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';

void main() {
  group('Crockford pool ids', () {
    test('normalises case, dashes, spaces and look-alikes', () {
      expect(normalizePoolId('0123-4567-89ab-cdef'), '0123456789ABCDEF');
      expect(normalizePoolId('O0I1L1OOOOOOOOOO'), '0011110000000000');
      expect(normalizePoolId('UUUUUUUUUUUUUUUU'), isNull);
      expect(normalizePoolId('0123'), isNull);
    });

    test('formats in groups of four', () {
      expect(formatPoolId('0123456789ABCDEF'), '0123-4567-89AB-CDEF');
    });

    test('generated ids have the right shape', () {
      expect(
        newPoolId(Random(1)),
        matches(RegExp(r'^[0-9A-HJKMNP-TV-Z]{16}$')),
      );
    });
  });

  group('BIP39', () {
    test('standard vector: 256 zero bits give 24 words', () async {
      final words = await encodeBip39(Uint8List(32));
      expect(words, hasLength(24));
      expect(words.join(' '), '${List.filled(23, 'abandon').join(' ')} art');
    });

    test('round trips random entropy', () async {
      final r = Random(7);
      for (var i = 0; i < 20; i++) {
        final e = Uint8List.fromList([
          for (var j = 0; j < 32; j++) r.nextInt(256),
        ]);
        expect(await decodeBip39((await encodeBip39(e)).join(' ')), e);
      }
    });

    test('refuses entropy of any other length', () async {
      await expectLater(encodeBip39(Uint8List(16)), throwsArgumentError);
    });

    test('accepts any case and spacing', () async {
      final text =
          '  ABANDON abandon  abandon abandon abandon abandon '
          '${List.filled(17, 'abandon').join(' ')} ART ';
      expect(await decodeBip39(text), Uint8List(32));
    });

    test('rejects a checksum failure, unknown word and wrong count', () async {
      final bad = '${List.filled(23, 'abandon').join(' ')} abandon';
      await expectLater(decodeBip39(bad), throwsFormatException);
      await expectLater(
        decodeBip39('${List.filled(23, 'abandon').join(' ')} zzzz'),
        throwsFormatException,
      );
      await expectLater(
        decodeBip39('${List.filled(11, 'abandon').join(' ')} about'),
        throwsFormatException,
        reason: 'a 12 word phrase is not a recovery kit',
      );
    });

    test('keyword takes the top 22 bits as two words', () {
      final k = Uint8List.fromList([0xcd, 0x0a, 0x6b]);
      expect(
        keywordFromBits(k),
        '${kBip39English[1640]} ${kBip39English[666]}',
      );
    });
  });

  group('QR text', () {
    final fingerprint = Uint8List(48)..fillRange(0, 48, 7);
    final fingerprintText = b64u(fingerprint);

    test('builds and parses with and without a server', () {
      final plain = buildQrText(app: 'notes', secret: _secret);
      expect(plain, 'kodsync:offer?v=3&app=notes&s=$_secretText');
      final parsed = parseQrText(plain, expectedApp: 'notes');
      expect(parsed.secret, _secret);
      expect(parsed.server, isNull);
      expect(parsed.fingerprint, isNull);

      final custom = buildQrText(
        app: 'notes',
        secret: _secret,
        server: Uri.parse('https://sync.example.com'),
        defaultServer: Uri.parse('https://other.example.com'),
      );
      expect(custom, contains('&server=https%3A%2F%2Fsync.example.com'));
      expect(
        parseQrText(custom, expectedApp: 'notes').server,
        Uri.parse('https://sync.example.com'),
      );
    });

    test('a peer offer names its certificate fingerprint and endpoint', () {
      final text = buildQrText(
        app: 'notes',
        secret: _secret,
        endpoints: const ['192.168.1.5:50123'],
        fingerprint: fingerprint,
      );
      expect(
        text,
        'kodsync:offer?v=3&app=notes&s=$_secretText&f=$fingerprintText'
        '&e=192.168.1.5%3A50123',
      );
      final parsed = parseQrText(text, expectedApp: 'notes');
      expect(parsed.fingerprint, fingerprint);
      expect(parsed.endpoints, ['192.168.1.5:50123']);
    });

    test('the fingerprint goes with endpoints and only with them', () {
      expect(
        () => buildQrText(
          app: 'notes',
          secret: _secret,
          endpoints: const ['192.168.1.5:50123'],
        ),
        throwsArgumentError,
      );
      expect(
        () => buildQrText(
          app: 'notes',
          secret: _secret,
          fingerprint: fingerprint,
        ),
        throwsArgumentError,
      );
      expect(
        () => buildQrText(
          app: 'notes',
          secret: _secret,
          endpoints: const ['192.168.1.5:50123'],
          fingerprint: Uint8List(47),
        ),
        throwsArgumentError,
      );
    });

    test('leaves the server out when it is the default', () {
      final text = buildQrText(
        app: 'notes',
        secret: _secret,
        server: Uri.parse('https://sync.example.com/'),
        defaultServer: Uri.parse('https://sync.example.com'),
      );
      expect(text, isNot(contains('server=')));
    });

    test('rejects other apps, versions, servers and malformed text', () {
      for (final text in [
        'kodsync:offer?v=3&app=photos&s=$_secretText',
        'kodsync:offer?v=1&app=notes&s=$_secretText',
        'kodsync:offer?v=2&app=notes&s=$_secretText',
        'kodsync:offer?v=4&app=notes&s=$_secretText',
        'kodsync:offer?v=3&app=notes&s=AAEC',
        'kodsync:offer?v=3&app=notes&s=$_secretText=',
        'kodsync:offer?v=3&app=notes&code=ABCDEFGHJKMNPQRSTVWX',
        'kodsync:offer?v=3&app=notes',
        'kodsync:offer?v=3&app=notes&s=$_secretText&server=http%3A%2F%2Fevil.example',
        'kodsync:offer?v=3&app=notes&s=$_secretText'
            '&server=https%3A%2F%2Fuser%3Apw%40evil.example',
        'https://example.com/?s=$_secretText',
        'kodsync:offer?%zz',
        '',
      ]) {
        expect(
          () => parseQrText(text, expectedApp: 'notes'),
          throwsA(isA<InvalidCodeException>()),
          reason: text,
        );
      }
    });

    test('rejects a peer offer whose fingerprint or endpoint is missing', () {
      for (final text in [
        // An endpoint without the fingerprint it must pin.
        'kodsync:offer?v=3&app=notes&s=$_secretText&e=192.168.1.5%3A1',
        // A fingerprint of the wrong length, with an endpoint.
        'kodsync:offer?v=3&app=notes&s=$_secretText&f=AAEC&e=192.168.1.5%3A1',
        // A fingerprint with no endpoint to dial.
        'kodsync:offer?v=3&app=notes&s=$_secretText&f=$fingerprintText',
        // A fingerprint that is not base64url text.
        'kodsync:offer?v=3&app=notes&s=$_secretText&f=%21%21%21%21&e=192.168.1.5%3A1',
      ]) {
        expect(
          () => parseQrText(text, expectedApp: 'notes'),
          throwsA(isA<InvalidCodeException>()),
          reason: text,
        );
      }
    });

    test('a typed offer code is no longer accepted', () {
      expect(
        () => parseQrText('ABCDE-FGHJK-MNPQR-STVWX', expectedApp: 'notes'),
        throwsA(isA<InvalidCodeException>()),
      );
    });

    test('refuses a plain http server, loopback included', () {
      expect(
        () => parseQrText(
          'kodsync:offer?v=3&app=notes&s=$_secretText'
          '&server=http%3A%2F%2F127.0.0.1%3A8080',
          expectedApp: 'notes',
        ),
        throwsA(isA<InvalidCodeException>()),
      );
    });
  });
}
