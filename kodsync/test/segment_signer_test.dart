import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain_rules.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:test/test.dart';

import 'tls/support/tls_support.dart';

class _Device implements ChainMemberRecord {
  _Device(this.signPub, this.pastSignPubs);

  @override
  final Uint8List signPub;

  @override
  final Iterable<Uint8List> pastSignPubs;

  @override
  bool get active => true;

  @override
  Uint8List get boxPub => Uint8List(0);

  @override
  Iterable<Uint8List> get pastBoxPubs => const [];
}

SignKey _key(int seed) =>
    SignKey.fromSeed(Uint8List.fromList(List.filled(32, seed)));

Future<Segment> _signedBy(SignKey key) async => Segment.parse(
  await buildSegment(
    app: 'notes',
    poolId: 'K7M2XD4RTPV9QW3H',
    deviceId: 'BOBAAAAAAAAAAAAAAAAAAA',
    seq: 0,
    prev: Uint8List(64),
    entries: const [],
    signer: key,
    random: Random(1),
  ),
);

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  test(
    'a segment on arrival passes under a key the device held before a rekey, '
    'and not under a key it never held',
    () async {
      final old = _key(1);
      final current = _key(2);
      final device = _Device(current.publicKey, [old.publicKey]);
      expect(
        await segmentSignedByAnyKey(
          await _signedBy(old),
          device,
          SignatureCache(),
        ),
        isTrue,
      );
      expect(
        await segmentSignedByAnyKey(
          await _signedBy(_key(3)),
          device,
          SignatureCache(),
        ),
        isFalse,
      );
    },
    skip: openSslSkip,
  );
}
