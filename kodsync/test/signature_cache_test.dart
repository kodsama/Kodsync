import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:test/test.dart';

Future<Uint8List> _signed(SignKey signer, int seed) => buildSegment(
  app: 'notes',
  poolId: 'POOLAAAAAAAAAAAAAAAAAA',
  deviceId: 'DEVAAAAAAAAAAAAAAAAAAA',
  seq: 0,
  prev: Uint8List(64),
  entries: [FeedEntry(FeedKind.seen, Uint8List(0))],
  signer: signer,
  random: Random(seed),
);

void main() {
  test('a verdict is keyed by the segment bytes, not by its name', () async {
    final signer = SignKey.fromSeed(List.filled(kSignSeedBytes, 1));
    final other = SignKey.fromSeed(List.filled(kSignSeedBytes, 2));
    final genuine = Segment.parse(await _signed(signer, 3));
    final swapped = Segment.parse(await _signed(other, 4));
    final cache = SignatureCache();

    expect(await cache.verifies(genuine, signer.publicKey), isTrue);
    // Same device and seq, so the same name, but another key's signature.
    expect(await cache.verifies(swapped, signer.publicKey), isFalse);
    expect(await cache.verifies(genuine, signer.publicKey), isTrue);
  });

  test(
    'a byte flipped in a cached segment is verified again and refused',
    () async {
      final signer = SignKey.fromSeed(List.filled(kSignSeedBytes, 1));
      final raw = await _signed(signer, 3);
      final cache = SignatureCache();
      expect(
        await cache.verifies(Segment.parse(raw), signer.publicKey),
        isTrue,
      );

      final tampered = Uint8List.fromList(raw)..[raw.length - 1] ^= 0x01;
      expect(
        await cache.verifies(Segment.parse(tampered), signer.publicKey),
        isFalse,
      );
    },
  );

  test(
    'a cached verdict holds a digest of the signer, not the signer key',
    () async {
      final signer = SignKey.fromSeed(List.filled(kSignSeedBytes, 1));
      final cache = SignatureCache();
      await cache.verifies(
        Segment.parse(await _signed(signer, 3)),
        signer.publicKey,
      );

      // A public key is 2592 bytes; the cache must not keep it in base64 per entry.
      expect(cache.keyChars, lessThan(300));
    },
  );
}
