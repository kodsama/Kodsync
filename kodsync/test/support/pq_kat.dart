import 'dart:ffi';
import 'dart:typed_data';

import 'package:kodsync/src/tls/openssl.dart';

/// Hex text to bytes.
Uint8List hex(Object? s) {
  final h = s! as String;
  return Uint8List.fromList([
    for (var i = 0; i < h.length; i += 2)
      int.parse(h.substring(i, i + 2), radix: 16),
  ]);
}

/// ML-KEM-1024 encapsulation with the randomness [m] given, as the vectors
/// carry it. The product path draws [m] from the DRBG instead.
({Uint8List ct, Uint8List secret}) katEncapsulate(
  Uint8List publicKey,
  Uint8List m,
) {
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    final key = importKey(lib, n, 'ML-KEM-1024', kSelectPublic, {
      'pub': publicKey,
    });
    try {
      final ctx = lib.pkeyCtxNewFromPkey(nullptr, key, nullptr);
      try {
        if (lib.encapsulateInit(ctx, n.params({'ikme': m})) != 1) {
          throw StateError('init');
        }
        final ctLength = n.size();
        final ssLength = n.size();
        if (lib.encapsulate(ctx, nullptr, ctLength, nullptr, ssLength) != 1) {
          throw StateError('size');
        }
        final ct = n.room(ctLength.value);
        final ss = n.room(ssLength.value);
        if (lib.encapsulate(ctx, ct, ctLength, ss, ssLength) != 1) {
          throw StateError('encapsulate');
        }
        return (
          ct: n.copy(ct, ctLength.value),
          secret: n.copy(ss, ssLength.value),
        );
      } finally {
        lib.pkeyCtxFree(ctx);
      }
    } finally {
      lib.pkeyFree(key);
    }
  } finally {
    n.close();
  }
}

/// ML-KEM-1024 decapsulation from the expanded key [dk] (FIPS 203 layout,
/// 3168 bytes). The product code keeps seeds, so the NIST decapsulation
/// vectors, which carry only the expanded key, are replayed here.
Uint8List katDecapsulateExpanded(Uint8List dk, Uint8List ct) {
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    final key = importKey(lib, n, 'ML-KEM-1024', kSelectKeyPair, {
      'priv': dk,
      'pub': dk.sublist(1536, 1536 + 1568),
    });
    try {
      final ctx = lib.pkeyCtxNewFromPkey(nullptr, key, nullptr);
      try {
        if (lib.decapsulateInit(ctx, nullptr) != 1) throw StateError('init');
        final length = n.size();
        final wrapped = n.bytes(ct);
        if (lib.decapsulate(ctx, nullptr, length, wrapped, ct.length) != 1) {
          throw StateError('size');
        }
        final ss = n.room(length.value);
        if (lib.decapsulate(ctx, ss, length, wrapped, ct.length) != 1) {
          throw StateError('decapsulate');
        }
        return n.copy(ss, length.value);
      } finally {
        lib.pkeyCtxFree(ctx);
      }
    } finally {
      lib.pkeyFree(key);
    }
  } finally {
    n.close();
  }
}

/// ML-DSA-87 signing from the expanded key [sk], which the NIST vectors carry
/// in place of the seed. Hedged with [rnd] and [context], as the vectors do.
Uint8List katSignExpanded(
  Uint8List sk,
  Uint8List pk,
  Uint8List message, {
  required Uint8List rnd,
  required Uint8List context,
}) => _katSign({'priv': sk, 'pub': pk}, message, rnd, context);

/// ML-DSA-87 signing from [seed], hedged with the 32 bytes [rnd] and [context]
/// (at most 255 bytes). The product path has no such entry point: it draws the
/// hedge from the DRBG.
Uint8List katMlDsaSign(
  List<int> seed,
  List<int> message, {
  required List<int> rnd,
  List<int> context = const [],
}) {
  if (rnd.length != 32) {
    throw ArgumentError.value(rnd.length, 'rnd', 'must be 32 bytes');
  }
  if (context.length > 255) {
    throw ArgumentError.value(context.length, 'context', 'over 255 bytes');
  }
  return _katSign(
    {'seed': seed},
    message,
    Uint8List.fromList(rnd),
    Uint8List.fromList(context),
  );
}

Uint8List _katSign(
  Map<String, Object> keyValues,
  List<int> message,
  Uint8List rnd,
  Uint8List context,
) {
  final lib = OpenSsl.instance;
  final n = SecureArena(lib);
  try {
    final key = importKey(lib, n, 'ML-DSA-87', kSelectKeyPair, keyValues);
    try {
      final md = lib.mdCtxNew();
      try {
        if (lib.digestSignInitEx(
              md,
              nullptr,
              nullptr,
              nullptr,
              nullptr,
              key,
              n.params({'context-string': context, 'test-entropy': rnd}),
            ) !=
            1) {
          throw StateError('init');
        }
        final msg = n.bytes(message);
        final length = n.size();
        if (lib.digestSign(md, nullptr, length, msg.cast(), message.length) !=
            1) {
          throw StateError('size');
        }
        final sig = n.room(length.value);
        if (lib.digestSign(md, sig, length, msg.cast(), message.length) != 1) {
          throw StateError('sign');
        }
        return n.copy(sig, length.value);
      } finally {
        lib.mdCtxFree(md);
      }
    } finally {
      lib.pkeyFree(key);
    }
  } finally {
    n.close();
  }
}
