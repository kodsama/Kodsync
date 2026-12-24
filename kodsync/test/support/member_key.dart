import 'dart:convert';

import 'package:kodsync/kodsync.dart' show SecretStore;
import 'package:kodsync/src/codec.dart' show unb64u;
import 'package:kodsync/src/crypto.dart' show SignKey, kSignSeedBytes;

/// The signing key of a member a test makes up. Answers and welcomes that a
/// test seals by hand as that member are signed with it.
final SignKey offerMemberKey = SignKey.fromSeed(
  List<int>.generate(kSignSeedBytes, (i) => i + 1),
);

/// The signing key a device of [app] keeps on [secrets], for a test that seals
/// an answer or a welcome as that device.
Future<SignKey> storedSignKey(SecretStore secrets, String app) async {
  final raw = (await secrets.read('kodsync.$app.device'))!;
  final j = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
  return SignKey.fromSeed(unb64u(j['signSeed']! as String));
}
