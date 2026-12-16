import 'dart:typed_data';

import 'package:kodsync/src/adapter.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/padding.dart';
import 'package:test/test.dart';

void main() {
  group('bucketLength', () {
    test('Padmé buckets for normal sensitivity', () {
      expect(bucketLength(10, Sensitivity.normal), 64);
      expect(bucketLength(100, Sensitivity.normal), 104);
      expect(bucketLength(70000, Sensitivity.normal), 71680);
    });

    test('a power of two from 4 KiB for high sensitivity', () {
      expect(bucketLength(10, Sensitivity.high), 4096);
      expect(bucketLength(9000, Sensitivity.high), 16384);
    });
  });

  group('framePadded', () {
    test('round trips and pads to the bucket', () {
      final data = Uint8List.fromList(List.generate(300, (i) => i & 0xff));
      final framed = framePadded(data, Sensitivity.normal);
      expect(framed.length, bucketLength(304, Sensitivity.normal));
      expect(unframePadded(framed), data);
    });

    test('a length that runs past the input is refused', () {
      final framed = cat([u32(50), Uint8List(10)]);
      expect(() => unframePadded(framed), throwsFormatException);
    });
  });
}
