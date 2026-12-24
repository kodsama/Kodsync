import 'dart:typed_data';

import 'codec.dart';
import 'errors.dart';

/// Universal tags the CMS profiles use.
const int kTagInteger = 0x02;
const int kTagBitString = 0x03;
const int kTagOctetString = 0x04;
const int kTagOid = 0x06;
const int kTagSequence = 0x30;
const int kTagSet = 0x31;

/// Input past this size is refused before parsing starts.
const int kDerMaxInput = 16 * 1024 * 1024;

/// The deepest nesting accepted. The CMS profiles reach depth 9.
const int kDerMaxDepth = 12;

/// The most children one constructed value may hold. The largest field list the
/// CMS profiles read is eight, the KEMRecipientInfo sequence in cms.dart. The
/// cap leaves room above it and stops a wide flat list early.
const int kDerMaxChildren = 64;

/// The most values one parse may build. A CMS profile needs about 40, so the
/// cap stops a flat input from allocating millions of nodes before it fails.
const int kDerMaxNodes = 4096;

const int _maxLengthBytes = 4;
const int _maxIntBytes = 7;
const int _maxSafeInt = 1 << 53;

/// Context-specific tag [n]. Constructed for EXPLICIT tags and for IMPLICIT
/// tags over a constructed type; primitive for IMPLICIT over a primitive one.
int derContextTag(int n, {bool constructed = true}) {
  if (n < 0 || n > 30) throw ArgumentError.value(n, 'n', 'tag out of range');
  return (constructed ? 0xa0 : 0x80) | n;
}

/// One complete TLV: tag, minimal definite length, content.
Uint8List derTlv(int tag, List<int> content) => cat([
  [tag],
  _lengthOctets(content.length),
  content,
]);

Uint8List _lengthOctets(int length) {
  if (length < 0x80) return Uint8List.fromList([length]);
  final bytes = <int>[];
  for (var v = length; v > 0; v >>= 8) {
    bytes.insert(0, v & 0xff);
  }
  return Uint8List.fromList([0x80 | bytes.length, ...bytes]);
}

Uint8List derSequence(List<List<int>> items) =>
    derTlv(kTagSequence, cat(items));

/// A SET OF. The elements are sorted by encoding, as DER requires.
Uint8List derSet(List<List<int>> items) => derTlv(kTagSet, derSetBody(items));

/// The sorted content of a SET OF, for a field tagged IMPLICIT [n].
Uint8List derSetBody(List<List<int>> items) {
  final sorted = [for (final i in items) Uint8List.fromList(i)]
    ..sort(compareDerBytes);
  return cat(sorted);
}

/// Unsigned INTEGER, minimal length.
Uint8List derInt(int value) {
  if (value < 0) throw ArgumentError.value(value, 'value', 'negative');
  final bytes = <int>[];
  var v = value;
  do {
    bytes.insert(0, v & 0xff);
    v >>= 8;
  } while (v > 0);
  if (bytes[0] & 0x80 != 0) bytes.insert(0, 0);
  return derTlv(kTagInteger, bytes);
}

/// OBJECT IDENTIFIER from its dotted form, such as `1.2.840.113549.1.7.2`.
Uint8List derOid(String dotted) {
  final arcs = [
    for (final part in dotted.split('.'))
      int.tryParse(part) ?? (throw ArgumentError.value(dotted, 'dotted')),
  ];
  if (arcs.length < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39)) {
    throw ArgumentError.value(dotted, 'dotted', 'not an OID');
  }
  final body = <int>[];
  _base128(body, arcs[0] * 40 + arcs[1]);
  for (final arc in arcs.skip(2)) {
    _base128(body, arc);
  }
  return derTlv(kTagOid, body);
}

void _base128(List<int> out, int value) {
  final chunk = <int>[value & 0x7f];
  for (var v = value >> 7; v > 0; v >>= 7) {
    chunk.insert(0, 0x80 | (v & 0x7f));
  }
  out.addAll(chunk);
}

Uint8List derOctets(List<int> bytes) => derTlv(kTagOctetString, bytes);

Uint8List derExplicit(int n, List<int> inner) =>
    derTlv(derContextTag(n), inner);

Uint8List derImplicit(int n, List<int> content, {bool constructed = false}) =>
    derTlv(derContextTag(n, constructed: constructed), content);

/// Orders encodings as DER does: octet by octet, a prefix first.
int compareDerBytes(List<int> a, List<int> b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/// One parsed TLV. Constructed values hold their children, parsed in full
/// when the value is decoded.
class DerValue {
  DerValue._(this.tag, this.raw, this.content, this.children);

  final int tag;

  /// Tag, length and content octets, as they appeared in the input.
  final Uint8List raw;

  final Uint8List content;

  /// Parsed children of a constructed value; empty for a primitive one.
  final List<DerValue> children;

  /// The child at [index], which must exist.
  DerValue at(int index) => children[index];

  /// The value of an INTEGER that is non-negative and at most [_maxSafeInt].
  int asInt() {
    _expectTag(kTagInteger);
    final c = content;
    if (c[0] & 0x80 != 0) _malformed('negative integer');
    if (c.length > _maxIntBytes) _malformed('integer length');
    var v = 0;
    for (final b in c) {
      v = (v << 8) | b;
    }
    if (v > _maxSafeInt) _malformed('integer too large');
    return v;
  }

  /// The dotted form of an OBJECT IDENTIFIER.
  String asOid() {
    _expectTag(kTagOid);
    return _oidText(content);
  }

  /// The content of a primitive OCTET STRING.
  Uint8List asOctets() {
    _expectTag(kTagOctetString);
    return content;
  }

  void _expectTag(int expected) {
    if (tag != expected) _malformed('tag 0x${tag.toRadixString(16)}');
  }
}

/// Syntax of the universal primitives that carry a value: checked when the
/// value is parsed, so a malformed one never reaches a caller.
void _checkPrimitive(int tag, Uint8List content) {
  switch (tag) {
    case kTagInteger:
      if (content.isEmpty) _malformed('empty integer');
      if (content.length > 1 && content[0] == 0 && content[1] & 0x80 == 0) {
        _malformed('non-minimal integer');
      }
      if (content.length > 1 && content[0] == 0xff && content[1] & 0x80 != 0) {
        _malformed('non-minimal integer');
      }
    case kTagOid:
      _oidText(content);
    case kTagBitString:
      _bitsPayload(content);
  }
}

String _oidText(Uint8List c) {
  if (c.isEmpty || c.last & 0x80 != 0) _malformed('oid ends mid-arc');
  final arcs = <int>[];
  var v = 0;
  var start = true;
  for (final b in c) {
    if (start && b == 0x80) _malformed('non-minimal oid arc');
    start = false;
    if (v > _maxSafeInt >> 7) _malformed('oid arc too large');
    v = (v << 7) | (b & 0x7f);
    if (b & 0x80 == 0) {
      arcs.add(v);
      v = 0;
      start = true;
    }
  }
  final first = arcs[0];
  final head = first < 40
      ? [0, first]
      : first < 80
      ? [1, first - 40]
      : [2, first - 80];
  return [...head, ...arcs.skip(1)].join('.');
}

Uint8List _bitsPayload(Uint8List c) {
  if (c.isEmpty || c[0] != 0) _malformed('unused bits');
  return Uint8List.sublistView(c, 1);
}

/// Parses [input] as exactly one DER value. Refuses indefinite lengths,
/// non-minimal lengths and integers or OIDs, trailing bytes, unsorted SETs,
/// and input or nesting past the limits.
DerValue derDecode(
  List<int> input, {
  int maxLength = kDerMaxInput,
  int maxDepth = kDerMaxDepth,
}) {
  if (input.length > maxLength) _malformed('input too large');
  final buf = input is Uint8List ? input : Uint8List.fromList(input);
  final (value, end) = _readTlv(buf, 0, buf.length, 1, maxDepth, _Budget());
  if (end != buf.length) _malformed('trailing bytes');
  return value;
}

/// Refuses a SET OF whose elements are not in DER order or repeat. Used for
/// the IMPLICIT [0] signedAttrs, whose signature covers the same bytes.
void derCheckSetOrder(List<DerValue> elements) {
  for (var i = 1; i < elements.length; i++) {
    if (compareDerBytes(elements[i - 1].raw, elements[i].raw) >= 0) {
      _malformed('set not in DER order');
    }
  }
}

/// Counts the values one parse builds, across every level.
class _Budget {
  int nodes = 0;
}

(DerValue, int) _readTlv(
  Uint8List buf,
  int pos,
  int limit,
  int depth,
  int maxDepth,
  _Budget budget,
) {
  if (depth > maxDepth) _malformed('nesting too deep');
  if (++budget.nodes > kDerMaxNodes) _malformed('too many values');
  if (pos + 2 > limit) _malformed('truncated');
  final tag = buf[pos];
  final number = tag & 0x1f;
  if (number == 0x1f) _malformed('high tag number');
  if (tag == 0x00 || tag == 0x20) _malformed('end-of-contents tag');
  var p = pos + 1;
  final first = buf[p++];
  int length;
  if (first == 0x80) {
    _malformed('indefinite length');
  } else if (first < 0x80) {
    length = first;
  } else {
    final n = first & 0x7f;
    if (n > _maxLengthBytes) _malformed('length too large');
    if (p + n > limit) _malformed('truncated length');
    if (buf[p] == 0) _malformed('non-minimal length');
    length = 0;
    for (var i = 0; i < n; i++) {
      length = (length << 8) | buf[p + i];
    }
    if (length < 0x80) _malformed('non-minimal length');
    p += n;
  }
  if (length > limit - p) _malformed('length past its parent');
  final end = p + length;
  final children = tag & 0x20 != 0
      ? _readAll(buf, p, end, depth + 1, maxDepth, budget)
      : const <DerValue>[];
  final universalPrimitive = (tag & 0xe0) == 0;
  if (universalPrimitive) {
    _checkPrimitive(tag, Uint8List.sublistView(buf, p, end));
  }
  if (tag == kTagSet) derCheckSetOrder(children);
  final value = DerValue._(
    tag,
    Uint8List.sublistView(buf, pos, end),
    Uint8List.sublistView(buf, p, end),
    children,
  );
  return (value, end);
}

List<DerValue> _readAll(
  Uint8List buf,
  int start,
  int end,
  int depth,
  int maxDepth,
  _Budget budget,
) {
  final out = <DerValue>[];
  var pos = start;
  while (pos < end) {
    if (out.length == kDerMaxChildren) _malformed('too many children');
    final (child, next) = _readTlv(buf, pos, end, depth, maxDepth, budget);
    out.add(child);
    pos = next;
  }
  return out;
}

Never _malformed(String what) =>
    throw IntegrityException('malformed DER: $what');
