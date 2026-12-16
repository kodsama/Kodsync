import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:test/test.dart';

// Vectors come from tool/crypto_vectors.py, which computes them with
// cryptography and hashlib alone. These tests replay the same inputs through
// the shipped derivations, so a changed label, byte order or split fails here
// even when every round trip still passes.

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _bytes(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

final Map<String, dynamic> _vectors = jsonDecode(
  File('test/vectors/crypto.json').readAsStringSync(),
) as Map<String, dynamic>;

List<Map<String, dynamic>> _cases(String name) => [
  for (final c in _vectors[name] as List) c as Map<String, dynamic>,
];

/// A part of a vector: text is UTF-8, hex is the raw bytes.
List<Object> _parts(List<dynamic> raw) => [
  for (final p in raw.cast<Map<String, dynamic>>())
    p.containsKey('hex') ? _bytes(p['hex'] as String) : p['text'] as String,
];

void main() {
  test(
    'derive matches the HKDF-SHA512 vectors with length-prefixed parts',
    () async {
      final cases = _cases('derive');
      expect(cases, isNotEmpty);
      for (final c in cases) {
        final out = await derive(
          _bytes(c['ikm'] as String),
          c['label'] as String,
          _parts(c['parts'] as List),
          c['length'] as int,
        );
        expect(_hex(out), c['out'], reason: c['label'] as String);
      }
    },
  );

  test('the sealSym KEK and key identifier match the vectors', () async {
    for (final c in _cases('sealSym')) {
      final context = _bytes(c['context'] as String);
      final kek = await derive(
        _bytes(c['key'] as String),
        c['label'] as String,
        [context],
        32,
      );
      expect(_hex(kek), c['kek'], reason: c['label'] as String);
      expect(
        _hex(Uint8List.sublistView(await sha512(context), 0, 32)),
        c['keyId'],
        reason: c['label'] as String,
      );
    }
  });

  test('the kit KEK and kit id come from the words entropy alone', () async {
    final kit = _vectors['kit'] as Map<String, dynamic>;
    final entropy = _bytes(kit['entropy'] as String);
    expect(_hex(await derive(entropy, 'kit-kek', const [], 32)), kit['kitKek']);
    expect(_hex(await derive(entropy, 'kit-id', const [], 32)), kit['kitId']);
  });
}
