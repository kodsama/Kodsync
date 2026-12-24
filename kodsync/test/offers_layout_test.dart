import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/adapter.dart' show Sensitivity;
import 'package:kodsync/src/cms.dart' show sealSym;
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart' show versioned;
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/padding.dart' show framePadded;
import 'package:test/test.dart';

void main() {
  test('an answer in the layout before the signing key was added is refused as '
      'an older Kodsync', () async {
    const app = 'notes';
    final keys = await OfferKeys.fromSecret(app, Uint8List(32));
    // The answer a 1.4 member posts: a nonce, the pool and the member, with no
    // version and no signing key.
    final oldFrame = framePadded(
      utf8.encode(
        jsonEncode({
          'nonce': b64u(Uint8List(kOfferNonceBytes)),
          'pool': 'POOLPOOLPOOLPOOL',
          'member': 'MEMBERMEMBERMEMBERMEM',
        }),
      ),
      Sensitivity.normal,
    );
    final blob = await sealSym(
      key: keys.psk,
      label: 'offer-answer',
      context: cat([
        versioned('offer-answer'),
        lpStr(app),
        lpStr(keys.offerId),
      ]),
      plain: oldFrame,
      random: Random(1),
    );
    await expectLater(
      openAnswer(keys: keys, app: app, blob: blob),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          contains('older Kodsync'),
        ),
      ),
    );
  });
}
