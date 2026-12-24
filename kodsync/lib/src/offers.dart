import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'adapter.dart';
import 'chain.dart';
import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'errors.dart';
import 'members.dart';
import 'padding.dart';
import 'wrap.dart';
import 'models.dart' show PoolRoute;

/// Everything derived from one offer secret, which only the QR code carries.
class OfferKeys {
  OfferKeys._(
    this.secret,
    this.offerId,
    this.hello,
    this.psk,
    this.peerTopic,
    this.peerKey,
  );

  /// [secret] is the [kOfferSecretBytes] bytes in the QR code.
  static Future<OfferKeys> fromSecret(String app, Uint8List secret) async {
    return OfferKeys._(
      secret,
      b64u(await derive(secret, 'offer-id', [app], 16)),
      await derive(secret, 'offer-hello', [app]),
      await derive(secret, 'offer-psk', [app]),
      await derive(secret, 'peer-offer-topic', [app], 32),
      await derive(secret, 'peer-offer-blob', [app]),
    );
  }

  /// The offer secret itself. It keys the outer layer of the welcome.
  final Uint8List secret;
  final String offerId;
  final Uint8List hello;
  final Uint8List psk;

  /// The rendezvous topic a peer offer's new device posts its endpoints under.
  /// Only the secret holder derives it, and the server cannot link it to a pool.
  final Uint8List peerTopic;

  /// Seals the endpoints a peer offer posts under [peerTopic].
  final Uint8List peerKey;
}

/// The commitment to the new device's nonce, which it reveals only after the
/// welcome is opened. Fixed in the hello, so the welcome cannot be ground for
/// digits that match.
Future<Uint8List> offerCommit(List<int> nonce) async =>
    sha512(cat([versioned('offer-commit'), nonce]));

class Hello {
  const Hello({
    required this.app,
    required this.device,
    required this.ephPub,
    required this.poolId,
    required this.poolKeyword,
    required this.hasData,
    required this.createdAtMs,
    required this.commit,
  });

  factory Hello.fromJson(Map<String, Object?> j) {
    final pool = j['pool'];
    String? poolId;
    String? keyword;
    if (pool != null) {
      final m = pool as Map<String, Object?>;
      poolId = m['id']! as String;
      keyword = m['keyword']! as String;
    }
    if (j['v'] != 1) throw const FormatException('unsupported hello version');
    final eph = unb64u(j['eph']! as String);
    if (eph.length != kKemPubBytes) {
      throw const FormatException('eph has the wrong size');
    }
    final commit = unb64u(j['commit']! as String);
    if (commit.length != kHashBytes) {
      throw const FormatException('commit has the wrong size');
    }
    return Hello(
      commit: commit,
      app: j['app']! as String,
      device: DeviceDescriptor.fromJson(j['device']! as Map<String, Object?>),
      ephPub: eph,
      poolId: poolId,
      poolKeyword: keyword,
      hasData: j['hasData']! as bool,
      createdAtMs: j['createdAtMs']! as int,
    );
  }

  final String app;
  final DeviceDescriptor device;
  final Uint8List ephPub;
  final String? poolId;
  final String? poolKeyword;
  final bool hasData;
  final int createdAtMs;

  /// [offerCommit] of the nonce the new device reveals after the welcome.
  final Uint8List commit;

  Map<String, Object?> toJson() => {
    'v': 1,
    'app': app,
    'device': device.toJson(),
    'eph': b64u(ephPub),
    'commit': b64u(commit),
    'pool': poolId == null ? null : {'id': poolId, 'keyword': poolKeyword},
    'hasData': hasData,
    'createdAtMs': createdAtMs,
  };
}

Uint8List _revealAad(String app, String offerId) =>
    cat([versioned('offer-reveal'), lpStr(app), lpStr(offerId)]);

/// The new device's nonce, sealed under K_psk once the welcome is open.
Future<Uint8List> sealReveal({
  required OfferKeys keys,
  required String app,
  required Uint8List nonce,
  required Random random,
}) => sealSym(
  key: keys.psk,
  label: 'offer-reveal',
  context: _revealAad(app, keys.offerId),
  plain: nonce,
  random: random,
);

/// Opens the reveal and checks it against the commitment in the hello. A
/// nonce that does not match is an attack or a bug; the digits must not be
/// shown.
Future<Uint8List> openReveal({
  required OfferKeys keys,
  required String app,
  required Uint8List blob,
  required Uint8List commit,
}) async {
  final nonce = await openSym(
    key: keys.psk,
    label: 'offer-reveal',
    context: _revealAad(app, keys.offerId),
    sealed: blob,
  );
  if (nonce.length != kOfferNonceBytes ||
      !constantTimeEquals(await offerCommit(nonce), commit)) {
    throw const IntegrityException('the reveal does not match the commitment');
  }
  return nonce;
}

/// Length of the nonce an offer's reveal and answer carry. The new device's
/// is the one the commitment in the hello binds.
const int kOfferNonceBytes = 32;

Uint8List _answerAad(String app, String offerId) =>
    cat([versioned('offer-answer'), lpStr(app), lpStr(offerId)]);

/// The version of the answer and welcome layouts. Version 2 carries the
/// member's signing key in the answer and the member's signature in the
/// welcome. A joiner refuses any other version, so a 1.4 member's answer or
/// welcome fails with a message naming an older Kodsync, rather than opening
/// with the wrong meaning.
const int kOfferLayoutVersion = 2;

/// The member's answer: a fresh nonce, and the pool, the member and the signing
/// key the welcome will come from, sealed under K_psk. It is posted before the
/// new device reveals, so neither side can fit its value to the other's. The
/// digits cover it, so once the person confirmed them, the new device accepts
/// a welcome only from the pool, member and key the answer names.
Future<Uint8List> sealAnswer({
  required OfferKeys keys,
  required String app,
  required String poolId,
  required String memberId,
  required Uint8List signPub,
  required Random random,
}) => sealSym(
  key: keys.psk,
  label: 'offer-answer',
  context: _answerAad(app, keys.offerId),
  plain: _offerFrame({
    'v': kOfferLayoutVersion,
    'nonce': b64u(randomBytes(random, kOfferNonceBytes)),
    'pool': poolId,
    'member': memberId,
    'signPub': b64u(signPub),
  }),
  random: random,
);

/// What an opened answer binds: the pool, the member that will welcome, and the
/// signing key that member signs the welcome with.
typedef AnswerFrom = ({String poolId, String memberId, Uint8List signPub});

/// Opens the answer, which shows it was sealed by a holder of the offer
/// secret, and returns the pool, member and signing key it names. Its nonce is
/// not used here: the digits take the whole sealed answer.
Future<AnswerFrom> openAnswer({
  required OfferKeys keys,
  required String app,
  required Uint8List blob,
}) async {
  final plain = await openSym(
    key: keys.psk,
    label: 'offer-answer',
    context: _answerAad(app, keys.offerId),
    sealed: blob,
  );
  try {
    final j =
        jsonDecode(utf8.decode(unframePadded(plain))) as Map<String, Object?>;
    final nonce = unb64u(j['nonce']! as String);
    final pool = j['pool']! as String;
    final member = j['member']! as String;
    final signPub = unb64u(j['signPub']! as String);
    if (j['v'] != kOfferLayoutVersion ||
        nonce.length != kOfferNonceBytes ||
        pool.isEmpty ||
        member.isEmpty ||
        signPub.length != kSignPubBytes) {
      throw const FormatException('answer fields');
    }
    return (poolId: pool, memberId: member, signPub: signPub);
  } on Object {
    throw const IntegrityException(
      'the answer is malformed; the other device may run an older Kodsync',
    );
  }
}

Uint8List _helloAad(String app, String offerId) =>
    cat([versioned('offer-hello'), lpStr(app), lpStr(offerId)]);

/// The padded JSON frame an offer message is sealed as.
Uint8List _offerFrame(Map<String, Object?> json) =>
    framePadded(utf8.encode(jsonEncode(json)), Sensitivity.normal);

Future<Uint8List> sealHello({
  required OfferKeys keys,
  required Hello hello,
  required Random random,
}) => sealSym(
  key: keys.hello,
  label: 'offer-hello',
  context: _helloAad(hello.app, keys.offerId),
  plain: _offerFrame(hello.toJson()),
  random: random,
);

/// Throws [IntegrityException] for a wrong key or a changed byte, and
/// [FormatException] for a body that is not a hello.
Future<Hello> openHello({
  required OfferKeys keys,
  required String app,
  required Uint8List blob,
}) async {
  final plain = await openSym(
    key: keys.hello,
    label: 'offer-hello',
    context: _helloAad(app, keys.offerId),
    sealed: blob,
  );
  try {
    return Hello.fromJson(
      jsonDecode(utf8.decode(unframePadded(plain))) as Map<String, Object?>,
    );
  } on TypeError {
    throw const FormatException('malformed hello');
  }
}

class Welcome {
  const Welcome({
    required this.app,
    required this.server,
    required this.poolId,
    required this.protocol,
    required this.keyword,
    required this.currentEpoch,
    required this.epochs,
    required this.chainSeq,
    required this.chainHash,
    required this.deviceId,
    required this.invitedById,
    required this.invitedByName,
    required this.invitedAtMs,
    this.folder,
    this.peer = false,
    this.routes = const [],
  });

  /// The epoch keys by number. Each field has the size its kind of value
  /// always has, and a repeated number is refused rather than overwritten.
  static Map<int, EpochKey> _welcomeEpochs(List<Object?> list) {
    final epochs = <int, EpochKey>{};
    for (final e in list.cast<Map<String, Object?>>()) {
      final number = e['epoch']! as int;
      final key = unb64u(e['key']! as String);
      final auth = unb64u(e['auth']! as String);
      final naming = unb64u(e['naming']! as String);
      if (key.length != kKeyBytes ||
          auth.length != kAuthBytes ||
          naming.length != kKeyBytes) {
        throw const FormatException('epoch key of the wrong size');
      }
      if (epochs.containsKey(number)) {
        throw const FormatException('epoch repeated in welcome');
      }
      epochs[number] = EpochKey(
        epoch: number,
        key: key,
        auth: auth,
        naming: naming,
      );
    }
    return epochs;
  }

  factory Welcome.fromJson(Map<String, Object?> j) {
    if (j['v'] != kOfferLayoutVersion) {
      throw const FormatException('unsupported welcome version');
    }
    final pool = j['pool']! as Map<String, Object?>;
    final by = j['invitedBy']! as Map<String, Object?>;
    final chainHash = unb64u(
      (j['chain']! as Map<String, Object?>)['hash']! as String,
    );
    if (chainHash.length != kChainHashBytes) {
      throw const FormatException('chain hash has the wrong size');
    }
    return Welcome(
      app: j['app']! as String,
      server: j['server']! as String,
      poolId: pool['id']! as String,
      protocol: pool['protocol']! as int,
      keyword: pool['keyword']! as String,
      currentEpoch: pool['currentEpoch']! as int,
      epochs: _welcomeEpochs(j['epochs']! as List<Object?>),
      chainSeq: (j['chain']! as Map<String, Object?>)['seq']! as int,
      chainHash: chainHash,
      deviceId: (j['device']! as Map<String, Object?>)['id']! as String,
      invitedById: by['id']! as String,
      invitedByName: by['name']! as String,
      invitedAtMs: j['invitedAtMs']! as int,
      folder: j['folder'] as Map<String, Object?>?,
      peer: switch (j['peer']) {
        null => false,
        final bool b => b,
        _ => throw const FormatException('malformed peer flag'),
      },
      routes: switch (j['routes']) {
        null => const [],
        final List<Object?> list => [
          for (final r in list) PoolRoute.fromJson(r),
        ],
        _ => throw const FormatException('malformed routes'),
      },
    );
  }

  final String app;
  final String server;
  final String poolId;
  final int protocol;
  final String keyword;
  final int currentEpoch;

  /// Every epoch key the new device needs, each with its auth value. The
  /// joiner checks each against the rotate entry the chain holds for it.
  final Map<int, EpochKey> epochs;
  final String deviceId;
  final String invitedById;
  final String invitedByName;
  final int invitedAtMs;

  /// The chain head the welcome was issued at, the approval's own entry
  /// included. The joiner checks that the chain has this entry and that the
  /// inviter was an active member at it.
  final int chainSeq;
  final Uint8List chainHash;

  /// Where a 1.1 folder pool's sealed data lives and the credentials to reach
  /// it; a 1.2 welcome lists [routes] instead. Only the sealed welcome carries it, so the
  /// storage provider never sees it.
  final Map<String, Object?>? folder;

  /// A 1.1 peer pool: [folder] is then empty, and the new device keeps the pool
  /// in its own device folder, filled by the member over the offer session.
  final bool peer;

  /// Where the pool's files live off the device: the new device opens each
  /// route it can and syncs its replica with them.
  final List<PoolRoute> routes;

  Map<String, Object?> toJson() => {
    'v': kOfferLayoutVersion,
    'app': app,
    'server': server,
    'pool': {
      'id': poolId,
      'protocol': protocol,
      'keyword': keyword,
      'currentEpoch': currentEpoch,
    },
    'epochs': [
      for (final e in (epochs.keys.toList()..sort()))
        {
          'epoch': e,
          'key': b64u(epochs[e]!.key),
          'auth': b64u(epochs[e]!.auth),
          'naming': b64u(epochs[e]!.naming),
        },
    ],
    'chain': {'seq': chainSeq, 'hash': b64u(chainHash)},
    'device': {'id': deviceId},
    'invitedBy': {'id': invitedById, 'name': invitedByName},
    'invitedAtMs': invitedAtMs,
    if (folder != null) 'folder': folder,
    if (peer) 'peer': true,
    if (routes.isNotEmpty) 'routes': [for (final r in routes) r.toJson()],
  };
}

/// The context of the welcome's outer layer: the app and offer it belongs to.
/// A welcome moved to another offer or app does not open.
Uint8List _welcomeContext(String app, String offerId) =>
    cat([versioned('offer-welcome\n'), lpStr(app), lpStr(offerId)]);

/// The context of the signature a welcome's inner layer carries: the app and
/// offer it belongs to, over the framed welcome.
Uint8List _welcomeSigned(String app, String offerId, Uint8List frame) =>
    cat([versioned('offer-welcome-sig\n'), lpStr(app), lpStr(offerId), frame]);

/// Seals the welcome in two layers. The inner layer is P2 to [newDeviceEphPub],
/// the new device's one-time ML-KEM key, or for a device the chain already
/// admits, its registered box key; only the holder of that key opens it. Ahead
/// of the framed welcome it carries [signer]'s signature, the answering
/// member's device key, so only the member the answer names can have written
/// it. The outer layer is P3 under the offer secret, so a welcome re-sealed by
/// a party without the QR code does not open.
Future<Uint8List> sealWelcome({
  required OfferKeys keys,
  required Welcome welcome,
  required Uint8List newDeviceEphPub,
  required SignKey signer,
  required Random random,
}) async {
  final frame = _offerFrame(welcome.toJson());
  final signature = await signer.sign(
    _welcomeSigned(welcome.app, keys.offerId, frame),
  );
  final inner = await cmsSealTo(
    cat([signature, frame]),
    newDeviceEphPub,
    random,
  );
  return sealSym(
    key: keys.secret,
    label: 'welcome',
    context: _welcomeContext(welcome.app, keys.offerId),
    plain: inner,
    random: random,
  );
}

/// Opens a welcome for the device holding the one-time [ephemeral] key. Throws
/// [IntegrityException] for a wrong offer secret, a changed byte, another app,
/// another offer, a welcome addressed to another device id, or a welcome not
/// signed by [signPub], the key the answer names.
Future<Welcome> openWelcome({
  required OfferKeys keys,
  required String app,
  required String deviceId,
  required KemKey ephemeral,
  required Uint8List signPub,
  required Uint8List blob,
}) async {
  final inner = await openSym(
    key: keys.secret,
    label: 'welcome',
    context: _welcomeContext(app, keys.offerId),
    sealed: blob,
  );
  final plain = await cmsOpenWith(inner, ephemeral);
  // A plain shorter than a signature fails the check below, since no signature
  // of that length verifies.
  final cut = min(kSignatureBytes, plain.length);
  final frame = plain.sublist(cut);
  if (!await verifySignature(
    signPub,
    _welcomeSigned(app, keys.offerId, frame),
    plain.sublist(0, cut),
  )) {
    throw const IntegrityException(
      'the welcome is not signed by the member that answered',
    );
  }
  final Welcome welcome;
  try {
    welcome = Welcome.fromJson(
      jsonDecode(utf8.decode(unframePadded(frame))) as Map<String, Object?>,
    );
  } on TypeError {
    throw const IntegrityException('malformed welcome');
  } on FormatException {
    throw const IntegrityException('malformed welcome');
  }
  if (welcome.app != app) {
    throw const IntegrityException('welcome is for another app');
  }
  if (welcome.deviceId != deviceId) {
    throw const IntegrityException('welcome is for another device');
  }
  return welcome;
}

/// Six decimal digits, shown on both devices (as `123 456`) once the new
/// device has revealed its nonce, and before any key is sent. They come from
/// K_psk, the hello, the member's answer and the nonce. The hello commits to
/// the nonce before the answer exists, and the answer is fixed before the
/// nonce is revealed, so a holder of the secret who relays the offer gets one
/// try, not a search; a substituted hello or answer gives other digits.
Future<String> offerDigits({
  required OfferKeys keys,
  required Uint8List hello,
  required Uint8List answer,
  required Uint8List nonce,
}) async {
  final sas = await derive(keys.psk, 'offer-sas', [
    keys.offerId,
    await sha512(hello),
    await sha512(answer),
    nonce,
  ], 8);
  var n = BigInt.zero;
  for (final b in sas) {
    n = (n << 8) | BigInt.from(b);
  }
  final digits = (n % BigInt.from(1000000)).toString().padLeft(6, '0');
  return '${digits.substring(0, 3)} ${digits.substring(3)}';
}
