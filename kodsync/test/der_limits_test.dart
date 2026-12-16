import 'dart:typed_data';

import 'package:kodsync/src/der.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

/// A SEQUENCE whose content is [count] NULL values, two bytes each.
Uint8List _flatSequence(int count) {
  final body = Uint8List(count * 2);
  for (var i = 0; i < body.length; i += 2) {
    body[i] = kTagNull;
    body[i + 1] = 0;
  }
  return derTlv(kTagSequence, body);
}

const int kTagNull = 0x05;

void main() {
  test('a 16 MiB flat SEQUENCE is refused before it fans out', () {
    final input = _flatSequence((16 * 1024 * 1024 - 6) ~/ 2);
    expect(() => derDecode(input), throwsA(isA<IntegrityException>()));
  });

  test('a value with 64 children parses, one with 65 is refused', () {
    expect(derDecode(_flatSequence(64)).children.length, 64);
    expect(
      () => derDecode(_flatSequence(65)),
      throwsA(isA<IntegrityException>()),
    );
  });
}
