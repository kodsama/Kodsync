import 'dart:typed_data';

import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/folder_store.dart' show checkFolderPath;
import 'package:test/test.dart';

Uint8List _hexBytes(String hex) => Uint8List.fromList([
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);

void main() {
  group('inflateRaw', () {
    test('round trips within the cap', () {
      final data = Uint8List.fromList(List.generate(500, (i) => i % 7));
      expect(inflateRaw(deflateRaw(data), cap: 500), data);
    });

    // Streams written by the earlier deflate implementation. Both must still
    // inflate to the bytes they were made from.
    test('inflates the streams of backups written before the move', () {
      expect(
        inflateRaw(
          _hexBytes(
            '6350a893fac293f4edc40db54d352da7fc0404fc4eb5d46c52bb71e25b12cf17a93a0506b92a91374c612f761c139a9392b5cee0c33bad2531416d3f564c3ba47365d73d8707fb6e999c59b48d63465ad11e172ebe800b7d5d476c3e3d93e83053f2d91265977020ce2a648d93984605dba53b2aabf20a36e8bd7a2233c9cd22e35a53ce945ff31a16fc9b55d2f3a8cc236299d11f16af7313269cf362f963b42cc2a3ec514fc9ac7f0b1ae6fd9a92d3742dc3c26d92cc93577a1b0af256a9dcb9c456a121e6b426c42aee40825dd4161f25b30e89679f6c8e74f55d08e0e372d95394368363dba23326b7f63d70b8b7eb8acea1692b7eb405c52cd17af7c1605d56ca1ca1633b5e8431bd11a9926318f5ffa8ff47fd3feaff51ff8ffa7fd4ffa3fe1ff5ffa8ff8780ff01',
          ),
          cap: 4096,
        ),
        Uint8List.fromList(List.generate(3000, (i) => (i * i * 31 + i) & 0xff)),
      );
      expect(
        inflateRaw(
          _hexBytes('edc13101000000c2a0f54f6d0a3fa00000000080b701'),
          cap: 5000,
        ),
        Uint8List(5000),
      );
    });

    test('refuses output past the cap, back references included', () {
      expect(
        () => inflateRaw(deflateRaw(Uint8List(5000)), cap: 100),
        throwsA(isA<IntegrityException>()),
      );
      expect(
        () => inflateRaw(
          _hexBytes('edc13101000000c2a0f54f6d0a3fa00000000080b701'),
          cap: 4999,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });
    test('refuses bytes that are not a deflate stream', () {
      expect(
        () => inflateRaw(
          Uint8List.fromList([
            122,
            15,
            32,
            230,
            15,
            88,
            185,
            109,
            196,
            137,
            132,
            3,
          ]),
          cap: 100,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('a value an error message shows', () {
    test('escapes control and bidi characters', () {
      expect(shown('a\nb\u202ec'), r'a\u{a}b\u{202e}c');
    });

    test('is cut at 80 characters', () {
      expect(shown('x' * 81), '${'x' * 80}...');
      expect(shown('x' * 80), 'x' * 80);
    });

    test('keeps a path that forges a log line on one line', () {
      expect(
        () => checkFolderPath('a/b\nERROR forged'),
        throwsA(
          isA<KodsyncException>().having(
            (e) => e.message,
            'message',
            isNot(contains('\n')),
          ),
        ),
      );
    });
  });
}
