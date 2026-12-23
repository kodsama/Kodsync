import 'dart:typed_data';

/// Lowercase hex of [b].
String hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// The bytes of lowercase or uppercase hex [text].
Uint8List hexBytes(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);
