import 'dart:math';

import 'package:http/http.dart' as http;

import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/codes.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';

/// Posts an offer whose hello claims [deviceId] with keys that are not that
/// device's, as an impostor copying a member's id would, and returns the QR
/// text a member would scan. Approving it must fail with
/// `ImpostorOfferException`.
Future<String> postImpostorOffer({
  required Uri server,
  required http.Client client,
  required String app,
  required String deviceId,
}) async {
  final random = Random(deviceId.hashCode);
  final secret = randomBytes(random, kOfferSecretBytes);
  final keys = await OfferKeys.fromSecret(app, secret);
  final eph = KemKey.fromSeed(drawKemSeed(random));
  final hello = Hello(
    app: app,
    device: DeviceDescriptor(
      id: deviceId,
      signPub: SignKey.fromSeed(drawSignSeed(random)).publicKey,
      boxPub: KemKey.fromSeed(drawKemSeed(random)).publicKey,
      name: 'Impostor',
      platform: 'test',
      client: '$app/0',
      library: '0',
      protocolMin: kProtocolVersion,
      protocolMax: kProtocolVersion,
    ),
    ephPub: eph.publicKey,
    poolId: null,
    poolKeyword: null,
    hasData: false,
    createdAtMs: DateTime.now().millisecondsSinceEpoch,
    commit: await offerCommit(randomBytes(random, kOfferNonceBytes)),
  );
  await SyncApi(server, client: client).putOfferFile(
    keys.offerId,
    'hello',
    await sealHello(keys: keys, hello: hello, random: random),
    owner: b64u(randomBytes(random, kKeyBytes)),
  );
  return buildQrText(app: app, secret: secret, defaultServer: server);
}
