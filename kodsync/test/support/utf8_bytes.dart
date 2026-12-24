import 'dart:convert';
import 'dart:typed_data';

/// The UTF-8 bytes of [s], in a fresh buffer.
Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));
