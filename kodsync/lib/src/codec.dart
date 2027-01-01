import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'errors.dart';
import 'tls/openssl.dart';

String b64u(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

/// Rejects padding and any spelling [b64u] would not produce.
Uint8List unb64u(String text) {
  if (text.contains('=') || text.length % 4 == 1) {
    throw const FormatException('not canonical base64url');
  }
  final bytes = Uint8List.fromList(
    base64Url.decode(text.padRight((text.length + 3) ~/ 4 * 4, '=')),
  );
  if (b64u(bytes) != text) {
    throw const FormatException('not canonical base64url');
  }
  return bytes;
}

/// Overwrites [bytes] with zeros once the library is done with them. This is
/// best effort: the runtime may have copied the buffer, and a copy it made
/// is out of reach. Only buffers the library owns should be passed in.
void wipeBytes(Uint8List bytes) => bytes.fillRange(0, bytes.length, 0);

Uint8List randomBytes(Random random, int length) =>
    Uint8List.fromList([for (var i = 0; i < length; i++) random.nextInt(256)]);

Uint8List cat(Iterable<List<int>> parts) {
  final out = BytesBuilder(copy: false);
  for (final p in parts) {
    out.add(p);
  }
  return out.takeBytes();
}

Uint8List u8(int n) => Uint8List.fromList([n]);

Uint8List u16(int n) {
  RangeError.checkValueInInterval(n, 0, 0xffff, 'u16');
  return Uint8List(2)..buffer.asByteData().setUint16(0, n);
}

Uint8List u32(int n) {
  RangeError.checkValueInInterval(n, 0, 0xffffffff, 'u32');
  return Uint8List(4)..buffer.asByteData().setUint32(0, n);
}

/// Two 32-bit halves, because `getUint64` is missing on the web.
Uint8List u64(int n) {
  RangeError.checkValueInInterval(n, 0, 0x1fffffffffffff, 'u64');
  final bd = ByteData(8)
    ..setUint32(0, n ~/ 0x100000000)
    ..setUint32(4, n % 0x100000000);
  return bd.buffer.asUint8List();
}

Uint8List lp(List<int> bytes) => cat([u16(bytes.length), bytes]);

Uint8List lpStr(String s) => lp(utf8.encode(s));

class ByteReader {
  ByteReader(this._bytes);

  final Uint8List _bytes;
  int _pos = 0;

  int get remaining => _bytes.length - _pos;

  Uint8List take(int n) {
    if (n < 0 || n > remaining) throw const FormatException('short input');
    final out = Uint8List.sublistView(_bytes, _pos, _pos + n);
    _pos += n;
    return out;
  }

  int readU8() => take(1)[0];
  int readU16() => ByteData.sublistView(take(2)).getUint16(0);
  int readU32() => ByteData.sublistView(take(4)).getUint32(0);

  int readU64() {
    final bd = ByteData.sublistView(take(8));
    final hi = bd.getUint32(0);
    if (hi > 0x1fffff) throw const FormatException('u64 too large');
    return hi * 0x100000000 + bd.getUint32(4);
  }

  Uint8List readLp() => take(readU16());

  String readLpStr() => utf8.decode(readLp());

  Uint8List rest() => take(remaining);
}

/// Equal bytes, compared in time that depends on the length only. Secret
/// and public values both go through this.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    return lib.memcmp(n.bytes(a).cast(), n.bytes(b).cast(), a.length) == 0;
  } finally {
    n.close();
  }
}

/// Raw DEFLATE (RFC 1951), as a zlib stream without its header.
Uint8List deflateRaw(List<int> bytes) =>
    Uint8List.fromList(ZLibEncoder(raw: true).convert(bytes));

/// Collects inflated output, refusing a write that would pass [cap] before it
/// is stored. Checking after the fact lets a small stream allocate far more
/// than the cap first.
final class _CappedOutput implements ChunkedConversionSink<List<int>> {
  _CappedOutput(this._cap);

  final int _cap;
  final BytesBuilder _out = BytesBuilder(copy: false);

  @override
  void add(List<int> chunk) {
    if (_out.length + chunk.length > _cap) {
      throw const FormatException('inflated data too large');
    }
    _out.add(chunk);
  }

  @override
  void close() {}
}

/// Inflates raw DEFLATE data, refusing output beyond [cap] bytes.
/// Throws [IntegrityException] on corrupt or oversized input.
Uint8List inflateRaw(List<int> bytes, {required int cap}) {
  final out = _CappedOutput(cap);
  try {
    final input = ZLibDecoder(raw: true).startChunkedConversion(out);
    input.add(bytes);
    input.close();
  } on FormatException catch (e) {
    throw IntegrityException('bad compressed data: ${e.message}');
  } on Object {
    throw const IntegrityException('bad compressed data');
  }
  return out._out.takeBytes();
}

/// A control or bidi character: it could break a log line, or reorder what a
/// person reads.
final RegExp unshownCharacter = RegExp(
  r'[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029'
  r'\u202a-\u202e\u2066-\u2069]',
);

/// [value] as an error message shows it: each [unshownCharacter] escaped, and
/// cut at 80 characters. Names, paths and hosts another member or a route
/// wrote go through it, so they cannot forge or hide text in a message.
String shown(String value) {
  final runes = value.runes;
  final cut = runes.length > 80
      ? '${String.fromCharCodes(runes.take(80))}...'
      : value;
  return cut.replaceAllMapped(
    unshownCharacter,
    (m) => '\\u{${m[0]!.codeUnitAt(0).toRadixString(16)}}',
  );
}
