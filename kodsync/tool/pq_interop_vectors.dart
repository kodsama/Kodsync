// Writes test/vectors/pq_interop_from_dart.json: fixed-seed ML-KEM-1024 and
// ML-DSA-87 outputs of the Dart package. server/tests/pq_interop.rs checks them with
// the Rust crates ml-kem and ml-dsa.
//
// Regenerate from kodsync/: dart run tool/pq_interop_vectors.dart
// Needs OpenSSL 3.5, found through KODSYNC_OPENSSL_DIR (see docs/integration.md).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';

import '../test/support/pq_kat.dart';

const _out = 'test/vectors/pq_interop_from_dart.json';

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

// Fixed, distinct bytes per salt: the vectors must regenerate byte for byte.
Uint8List _fill(int n, int salt) => Uint8List.fromList([
  for (var i = 0; i < n; i++) (salt * 31 + i * 17) & 0xff,
]);

Future<Map<String, String>> _mlKem(int salt) async {
  final seed = _fill(64, salt);
  final m = _fill(32, salt + 1);
  final ek = KemKey.fromSeed(seed).publicKey;
  final kem = katEncapsulate(ek, m);
  if (!_same(KemKey.fromSeed(seed).decapsulate(kem.ct), kem.secret)) {
    throw StateError('ML-KEM round trip failed for salt $salt');
  }
  return {
    'seed': _hex(seed),
    'ek': _hex(ek),
    'm': _hex(m),
    'ct': _hex(kem.ct),
    'ss': _hex(kem.secret),
  };
}

Future<Map<String, String>> _mlDsa(int salt, String message) async {
  final seed = _fill(32, salt);
  final msg = Uint8List.fromList(utf8.encode(message));
  final pk = SignKey.fromSeed(seed).publicKey;
  final sig = katMlDsaSign(seed, msg, rnd: Uint8List(32));
  if (!await verifySignature(pk, msg, sig)) {
    throw StateError('ML-DSA-87 verify failed for salt $salt');
  }
  return {
    'seed': _hex(seed),
    'pk': _hex(pk),
    'msg': _hex(msg),
    'sig': _hex(sig),
  };
}

bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

Future<void> main() async {
  final doc = {
    'generator': 'kodsync/tool/pq_interop_vectors.dart (OpenSSL 3.5)',
    'mlKem1024': [
      for (final s in [0x10, 0x40]) await _mlKem(s),
    ],
    'mlDsa87': [
      await _mlDsa(0x20, 'kodsync interop: ML-DSA-87, dart signs'),
      await _mlDsa(0x50, 'kodsync interop: ML-DSA-87, second message'),
    ],
  };
  File(
    _out,
  ).writeAsStringSync('${const JsonEncoder.withIndent('  ').convert(doc)}\n');
  stdout.writeln('wrote $_out');
}
