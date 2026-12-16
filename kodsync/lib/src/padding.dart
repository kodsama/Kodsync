import 'dart:typed_data';

import 'adapter.dart';
import 'codec.dart';

/// The size a sealed plaintext of [length] bytes is padded to. `normal` uses
/// Padmé buckets (at most about 12% overhead; the size reveals O(log log n)
/// bits). `high` uses powers of two from 4 KiB, which reveal less and cost
/// more. Lengths under 64 bytes share one bucket, so tiny values stay hidden.
int bucketLength(int length, Sensitivity sensitivity) {
  if (sensitivity == Sensitivity.high) {
    var n = 4096;
    while (n < length) {
      n <<= 1;
    }
    return n;
  }
  final n = length < 64 ? 64 : length;
  final e = n.bitLength - 1;
  final z = e - e.bitLength;
  final mask = (1 << z) - 1;
  return (n + mask) & ~mask;
}

/// A u32 length, the bytes, then zeros up to [bucketLength]. The length lets
/// the reader find the end without trusting the padding.
Uint8List framePadded(List<int> data, Sensitivity sensitivity) {
  final framed = 4 + data.length;
  return cat([
    u32(data.length),
    data,
    Uint8List(bucketLength(framed, sensitivity) - framed),
  ]);
}

/// The bytes [framePadded] framed. Throws [FormatException] for a short input.
Uint8List unframePadded(Uint8List framed) {
  final r = ByteReader(framed);
  return r.take(r.readU32());
}
