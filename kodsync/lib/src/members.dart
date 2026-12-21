import 'dart:typed_data';

import 'codec.dart';
import 'crypto.dart';

const String kMemberCollection = '_ks.member';
const String kRecoveryCollection = '_ks.recovery';
const String kRecoveryId = 'kit';

/// The pool's routes: one record per route, the route's JSON as its body.
/// Removing a route deletes its record.
const String kRouteCollection = '_ks.route';

String _str(Map<String, Object?> j, String k) {
  final v = j[k];
  if (v is String) return v;
  throw FormatException('missing $k');
}

Uint8List _key(
  Map<String, Object?> j,
  String k,
  bool Function(List<int>) valid,
) {
  final v = unb64u(_str(j, k));
  if (!valid(v)) throw FormatException('$k has the wrong size');
  return v;
}

/// What one device says about itself: the hello's `device` object and the
/// core of a member record.
class DeviceDescriptor {
  const DeviceDescriptor({
    required this.id,
    required this.signPub,
    required this.boxPub,
    required this.name,
    required this.platform,
    required this.client,
    required this.library,
    required this.protocolMin,
    required this.protocolMax,
  });

  factory DeviceDescriptor.fromJson(Map<String, Object?> j) {
    final p = j['protocols'];
    if (p is! List || p.length != 2 || p[0] is! int || p[1] is! int) {
      throw const FormatException('bad protocols');
    }
    final id = _str(j, 'id');
    if (!isValidDeviceId(id)) throw const FormatException('bad device id');
    return DeviceDescriptor(
      id: id,
      signPub: _key(j, 'signPub', (v) => v.length == kSignPubBytes),
      boxPub: _key(j, 'boxPub', (v) => v.length == kKemPubBytes),
      name: _str(j, 'name'),
      platform: _str(j, 'platform'),
      client: _str(j, 'client'),
      library: _str(j, 'library'),
      protocolMin: p[0] as int,
      protocolMax: p[1] as int,
    );
  }

  final String id;
  final Uint8List signPub;
  final Uint8List boxPub;
  final String name;
  final String platform;
  final String client;
  final String library;
  final int protocolMin;
  final int protocolMax;

  Map<String, Object?> toJson() => {
    'id': id,
    'signPub': b64u(signPub),
    'boxPub': b64u(boxPub),
    'name': name,
    'platform': platform,
    'client': client,
    'library': library,
    'protocols': [protocolMin, protocolMax],
  };

  bool sameKeys(List<int> otherSign, List<int> otherBox) =>
      constantTimeEquals(signPub, otherSign) &&
      constantTimeEquals(boxPub, otherBox);
}

/// Whether [id] is a device id this app gives a device: 16 random bytes in
/// canonical base64url, 22 characters. The id becomes a folder name, so every
/// other spelling is refused where the device is admitted.
bool isValidDeviceId(String id) {
  if (id.length != 22) return false;
  try {
    return b64u(unb64u(id)) == id;
  } on FormatException {
    return false;
  }
}

/// The sealed `_ks.member` record: what members display about a device and the
/// protocol range it speaks. Who is a member, and with which keys, comes from
/// the verified chain. The range is here, not in the chain, because a device
/// states it when it joins and may move with its app; the owner's upgrade
/// blockers read it from the verified record.
class MemberRecord {
  const MemberRecord({
    required this.name,
    required this.platform,
    required this.client,
    required this.library,
    required this.protocolMin,
    required this.protocolMax,
  });

  factory MemberRecord.fromJson(Map<String, Object?> j) {
    final p = j['protocols'];
    if (p is! List || p.length != 2 || p[0] is! int || p[1] is! int) {
      throw const FormatException('bad protocols');
    }
    return MemberRecord(
      name: _str(j, 'name'),
      // Records written before 1.3.0 name no platform.
      platform: j['platform'] is String ? j['platform']! as String : '',
      client: _str(j, 'client'),
      library: _str(j, 'library'),
      protocolMin: p[0] as int,
      protocolMax: p[1] as int,
    );
  }

  final String name;
  final String platform;
  final String client;
  final String library;
  final int protocolMin;
  final int protocolMax;

  Map<String, Object?> toJson() => {
    'name': name,
    'platform': platform,
    'client': client,
    'library': library,
    'protocols': [protocolMin, protocolMax],
  };
}
