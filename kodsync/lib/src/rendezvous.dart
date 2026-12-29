import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'adapter.dart';
import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'errors.dart';
import 'offers.dart';
import 'padding.dart';
import 'pool_keys.dart';

/// Longest endpoint string, in UTF-8 bytes, and most endpoints, one presence
/// may carry.
const int kPresenceEndpointBytes = 256;
const int kPresenceEndpointsMax = 8;

/// Whether [endpoint] fits [kPresenceEndpointBytes]. Bytes, not characters: a
/// character can take up to four bytes on the wire.
bool presenceEndpointFits(String endpoint) =>
    utf8.encode(endpoint).length <= kPresenceEndpointBytes;

/// Binds an offer blob to its topic. A blob moved to another topic does not open.
Uint8List _offerAad(Uint8List topic) =>
    cat([versioned('peer-offer\n'), lp(topic)]);

/// The rendezvous topic the members of a pool with peers post under for recovery, derived
/// from the kit id. The genesis and every kit-change entry carry the kit id, so
/// members derive the topic from their chain, and a kit holder derives the same
/// topic from the words. A server that holds the pool's kit id can derive it
/// too, so it hides the pool only from servers that hold no chain of it.
Future<Uint8List> recoveryTopic({
  required Uint8List kitId,
  required String app,
  required String poolId,
}) => derive(kitId, 'recovery-topic', [app, poolId], 32);

Uint8List _recoveryAad(Uint8List topic) =>
    cat([versioned('peer-recovery\n'), lp(topic)]);

/// The sealing context of a recovery presence: the app and pool it belongs to,
/// then the topic it is posted under.
Uint8List _recoveryContext(String app, String poolId, Uint8List topic) =>
    cat([lpStr(app), lpStr(poolId), _recoveryAad(topic)]);

/// What one recovery presence opened to: the endpoints of a member and the kit
/// package it carries, which a kit holder opens with its words.
typedef RecoveryPresence = ({List<String> endpoints, Uint8List? package});

/// A member's endpoints and, when it holds one, the kit package under the
/// recovery topic, sealed under the kit id. The device id is in the body, since
/// a kit holder does not yet hold the chain that names the members.
Future<Uint8List> sealRecoveryPresence({
  required Uint8List kitId,
  required String app,
  required String poolId,
  required Uint8List topic,
  required String deviceId,
  required List<String> endpoints,
  required Random random,
  Uint8List? package,
}) => _sealJson(
  key: kitId,
  label: 'peer-recovery-presence',
  context: _recoveryContext(app, poolId, topic),
  json: {
    'device': deviceId,
    'endpoints': endpoints,
    if (package != null) 'kit': b64u(package),
  },
  random: random,
);

/// The recovery presences under [topic] that open under the kit id. Blobs that
/// do not open, or are malformed, are dropped.
Future<List<RecoveryPresence>> openRecoveryPresences({
  required Uint8List kitId,
  required String app,
  required String poolId,
  required Uint8List topic,
  required Iterable<Uint8List> presences,
}) async {
  final out = <RecoveryPresence>[];
  for (final presence in presences) {
    final json = await _openJsonOrNull(
      key: kitId,
      label: 'peer-recovery-presence',
      context: _recoveryContext(app, poolId, topic),
      sealed: presence,
    );
    final endpoints = _fittingEndpoints(json?['endpoints']);
    final kit = json?['kit'];
    if (endpoints == null || (kit != null && kit is! String)) continue;
    final Uint8List? package;
    try {
      package = kit == null ? null : unb64u(kit as String);
    } on FormatException {
      continue;
    }
    out.add((endpoints: endpoints, package: package));
  }
  return out;
}

/// The sealed endpoints a new device posts under its offer's topic. The key
/// comes from the offer secret, so only a party holding the QR code opens it.
Future<Uint8List> sealOfferBlob({
  required OfferKeys keys,
  required List<String> endpoints,
  required Random random,
}) => _sealJson(
  key: keys.peerKey,
  label: 'peer-offer',
  context: _offerAad(keys.peerTopic),
  json: {'endpoints': endpoints},
  random: random,
);

/// The endpoints of every offer blob under [keys]'s topic that opens under its
/// key. A blob sealed under another offer's key, or malformed, is dropped.
Future<List<String>> openOfferEndpoints({
  required OfferKeys keys,
  required Iterable<Uint8List> blobs,
}) async {
  final out = <String>[];
  for (final blob in blobs) {
    final json = await _openJsonOrNull(
      key: keys.peerKey,
      label: 'peer-offer',
      context: _offerAad(keys.peerTopic),
      sealed: blob,
    );
    out.addAll(_fittingEndpoints(json?['endpoints']) ?? const []);
  }
  return out;
}

/// The label a presence is sealed under, with the epoch key it names as the
/// key.
const String _presenceLabel = 'peer-presence';

/// Binds a presence to its app and pool, topic, epoch and posting device. A
/// presence moved to another topic or epoch, or claimed by another device, does
/// not open.
Uint8List _presenceContext(
  PoolKeys keys,
  Uint8List topic,
  int epoch,
  String deviceId,
) => cat([
  versioned('presence\n'),
  lpStr(keys.app),
  lpStr(keys.poolId),
  lp(topic),
  u32(epoch),
  lpStr(deviceId),
]);

/// A presence as a device posts it: the epoch number in clear, then the sealed
/// endpoints and the chain seq the device has verified. The device id is not
/// in clear. It is in the AAD, and a reader finds it among the active members.
/// A device removed by a rotation holds no later epoch key, so it cannot post
/// again.
Future<Uint8List> sealPresence({
  required PoolKeys keys,
  required Uint8List topic,
  required String deviceId,
  required List<String> endpoints,
  required int chainSeq,
  required Random random,
  Uint8List? relay,
}) async {
  final epoch = keys.currentEpoch;
  final sealed = await _sealJson(
    key: keys.key(epoch),
    label: _presenceLabel,
    context: _presenceContext(keys, topic, epoch, deviceId),
    json: {
      'endpoints': endpoints,
      'seq': chainSeq,
      // Absent when the device is not listening on the relay. Older presences
      // lack the field, and a reader takes them as having no relay token.
      if (relay != null) 'relay': b64u(relay),
    },
    random: random,
  );
  return cat([u32(epoch), sealed]);
}

/// What a presence opened to: its poster, the endpoints it names, and the
/// chain seq it was posted at.
class OpenedPresence {
  const OpenedPresence({
    required this.deviceId,
    required this.endpoints,
    required this.chainSeq,
    this.relay,
  });

  final String deviceId;
  final List<String> endpoints;
  final int chainSeq;

  /// The relay token the device listens on, when its presence names one.
  final Uint8List? relay;
}

/// Opens [presence] under the reader's current epoch key, trying each active
/// member's id in the AAD. Returns null when it does not open: a presence under
/// any other epoch, a wrong key, or a non-member. A device a rotation removed
/// holds no key of the current epoch, so its presences stop opening then. A
/// lagging member's presence under the epoch before is dropped too, until it
/// catches up. Throws [FormatException] for a body that opens but is not a
/// well-formed presence.
Future<OpenedPresence?> openPresence({
  required PoolKeys keys,
  required Uint8List topic,
  required Uint8List presence,
  required Iterable<String> activeMembers,
}) async {
  if (presence.length < 4 + kSymOverhead) return null;
  final epoch = ByteData.sublistView(presence, 0, 4).getUint32(0);
  if (epoch != keys.currentEpoch) return null;
  final sealed = Uint8List.sublistView(presence, 4);
  for (final member in activeMembers) {
    final json = await _openJson(
      key: keys.key(epoch),
      label: _presenceLabel,
      context: _presenceContext(keys, topic, epoch, member),
      sealed: sealed,
    );
    if (json == null) continue;
    final listed = json['endpoints'];
    final seq = json['seq'];
    if (listed is! List<Object?> || seq is! int) {
      throw const FormatException('presence');
    }
    if (listed.length > kPresenceEndpointsMax) {
      throw const FormatException('presence endpoints');
    }
    final endpoints = <String>[];
    for (final e in listed) {
      if (e is! String || e.isEmpty || !presenceEndpointFits(e)) {
        throw const FormatException('presence endpoints');
      }
      endpoints.add(e);
    }
    return OpenedPresence(
      deviceId: member,
      endpoints: endpoints,
      chainSeq: seq,
      relay: _relayToken(json['relay']),
    );
  }
  return null;
}

/// A presence's relay token, or null when it names none or the field is not a
/// 32-byte token. A malformed token only costs the relay route, not the presence.
Uint8List? _relayToken(Object? raw) {
  if (raw is! String) return null;
  try {
    final token = unb64u(raw);
    return token.length == 32 ? token : null;
  } on FormatException {
    return null;
  }
}

/// One presence this round did not take, and why.
class PresenceDrop {
  const PresenceDrop(this.reason);

  /// `expired`, `malformed`, `unopened`, or `server` when the
  /// rendezvous could not be reached or refused the round.
  final String reason;
}

/// What a rendezvous round learned: the observed address, the endpoints of each
/// other active member, and what was dropped. Nothing here is trusted beyond
/// the address hint it carries.
class PresenceRound {
  const PresenceRound({
    required this.observed,
    required this.peers,
    required this.dropped,
    this.relays = const {},
  });

  final String? observed;

  /// Endpoints by the posting device's id, from presences that opened.
  final Map<String, List<String>> peers;
  final List<PresenceDrop> dropped;

  /// The relay token of each peer whose presence names one, by device id.
  final Map<String, Uint8List> relays;
}

/// [json] as a padded body sealed under [key]. Every rendezvous blob is one.
Future<Uint8List> _sealJson({
  required Uint8List key,
  required String label,
  required Uint8List context,
  required Map<String, Object?> json,
  required Random random,
}) => sealSym(
  key: key,
  label: label,
  context: context,
  plain: framePadded(utf8.encode(jsonEncode(json)), Sensitivity.normal),
  random: random,
);

/// The JSON object [sealed] opens to, or null when it does not open under
/// [key]. Throws [FormatException] for a body that opens but is not an object.
Future<Map<String, Object?>?> _openJson({
  required Uint8List key,
  required String label,
  required Uint8List context,
  required Uint8List sealed,
}) async {
  final Uint8List plain;
  try {
    plain = await openSym(
      key: key,
      label: label,
      context: context,
      sealed: sealed,
    );
  } on IntegrityException {
    return null;
  }
  final json = jsonDecode(utf8.decode(unframePadded(plain)));
  if (json is! Map<String, Object?>) throw const FormatException('not a map');
  return json;
}

/// [_openJson] for a reader that drops a malformed blob like one that does not
/// open.
Future<Map<String, Object?>?> _openJsonOrNull({
  required Uint8List key,
  required String label,
  required Uint8List context,
  required Uint8List sealed,
}) async {
  try {
    return await _openJson(
      key: key,
      label: label,
      context: context,
      sealed: sealed,
    );
  } on FormatException {
    return null;
  }
}

/// The endpoints in [listed] that fit a presence, or null when it is not a
/// list or names more than [kPresenceEndpointsMax].
List<String>? _fittingEndpoints(Object? listed) {
  if (listed is! List<Object?> || listed.length > kPresenceEndpointsMax) {
    return null;
  }
  return [
    for (final e in listed)
      if (e is String && e.isNotEmpty && presenceEndpointFits(e)) e,
  ];
}
