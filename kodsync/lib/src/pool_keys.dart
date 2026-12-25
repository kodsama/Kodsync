import 'dart:typed_data';

import 'codec.dart';
import 'codes.dart';
import 'crypto.dart';
import 'errors.dart';

/// The pool's naming key, derived once from its first epoch key. It makes
/// record ids and the keyword, and it travels in every wrap, so a device that
/// holds only recent epoch keys still names records the same way.
Future<Uint8List> poolNaming(String app, String poolId, Uint8List firstKey) =>
    derive(firstKey, 'naming', [app, poolId]);

void _wipeBelow(Map<int, Uint8List> keys, int epoch) {
  for (final entry in keys.entries) {
    if (entry.key < epoch) wipeBytes(entry.value);
  }
  keys.removeWhere((e, _) => e < epoch);
}

/// The epoch keys a device holds for one pool, and what derives from them.
/// Keys older than the record floor are dropped, so content sealed under them
/// stays closed. [naming] is kept, so ids and the keyword survive the drop.
class PoolKeys {
  /// The key arrays are copied: [dropBelow] wipes them, and a caller that
  /// still holds its own arrays must not see them zeroed.
  PoolKeys({
    required this.app,
    required this.poolId,
    required Uint8List naming,
    required Map<int, Uint8List> epochs,
    Map<int, Uint8List> auths = const {},
    Map<int, List<Uint8List>> orphans = const {},
  }) : naming = Uint8List.fromList(naming),
       epochs = _copyValues(epochs),
       auths = _copyValues(auths),
       orphans = {
         for (final e in orphans.entries)
           e.key: [for (final k in e.value) Uint8List.fromList(k)],
       };

  static Map<int, Uint8List> _copyValues(Map<int, Uint8List> m) => {
    for (final e in m.entries) e.key: Uint8List.fromList(e.value),
  };

  final String app;
  final String poolId;
  final Uint8List naming;
  final Map<int, Uint8List> epochs;

  /// The auth tag each held epoch arrived with, kept so this device can offer
  /// the epoch on in a welcome after its predecessor key is gone.
  final Map<int, Uint8List> auths;

  /// Keys of epochs the chain now binds to another key: the losers of rotations
  /// that lost their forks. An epoch can hold several, since a device can switch
  /// more than once before its content is sealed again, and each opens what was
  /// sealed under it.
  final Map<int, List<Uint8List>> orphans;

  final Map<int, Uint8List> _recordKeys = {};
  String? _keyword;

  int get currentEpoch => epochs.keys.fold<int>(0, (a, b) => a > b ? a : b);

  int get lowestEpoch =>
      epochs.keys.fold<int>(1 << 30, (a, b) => a < b ? a : b);

  Uint8List key(int epoch) {
    final k = epochs[epoch];
    if (k == null) throw IntegrityException('no key for epoch $epoch');
    return k;
  }

  Uint8List authOf(int epoch) {
    final a = auths[epoch];
    if (a == null) throw IntegrityException('no auth for epoch $epoch');
    return a;
  }

  /// The record key of orphan [index] held for [epoch].
  Future<Uint8List> orphanRecordKey(int epoch, int index) async {
    final ks = orphans[epoch];
    if (ks == null || index >= ks.length) {
      throw IntegrityException('no orphan key $index for epoch $epoch');
    }
    return derive(ks[index], 'record', [app, poolId]);
  }

  /// How many orphans [epoch] holds.
  int orphanCount(int epoch) => orphans[epoch]?.length ?? 0;

  /// Holds the key of [epoch] as one more orphan, since the chain binds that
  /// epoch to another key. Its auth and record key go with it.
  void orphanEpoch(int epoch) {
    (orphans[epoch] ??= <Uint8List>[]).add(epochs.remove(epoch)!);
    final a = auths.remove(epoch);
    if (a != null) wipeBytes(a);
    final r = _recordKeys.remove(epoch);
    if (r != null) wipeBytes(r);
  }

  /// Wipes orphan [index] of [epoch], once no record sealed under it is left.
  void dropOrphan(int epoch, int index) {
    final ks = orphans[epoch]!;
    wipeBytes(ks.removeAt(index));
    if (ks.isEmpty) orphans.remove(epoch);
  }

  /// Drops every epoch key below [epoch]. Their record keys go with them.
  void dropBelow(int epoch) {
    _wipeBelow(epochs, epoch);
    auths.removeWhere((e, _) => e < epoch);
    _wipeBelow(_recordKeys, epoch);
    for (final e in orphans.keys.toList()) {
      if (e >= epoch) continue;
      for (final k in orphans[e]!) {
        wipeBytes(k);
      }
      orphans.remove(e);
    }
  }

  /// Wipes every key this object holds. A pool's keys are dropped with it, so
  /// nothing reads them after this.
  void dispose() {
    wipeBytes(naming);
    for (final k in epochs.values) {
      wipeBytes(k);
    }
    for (final a in auths.values) {
      wipeBytes(a);
    }
    for (final k in _recordKeys.values) {
      wipeBytes(k);
    }
    for (final ks in orphans.values) {
      for (final k in ks) {
        wipeBytes(k);
      }
    }
    epochs.clear();
    auths.clear();
    _recordKeys.clear();
    orphans.clear();
  }

  Future<Uint8List> recordKey(int epoch) async =>
      _recordKeys[epoch] ??= await derive(key(epoch), 'record', [app, poolId]);

  Future<String> recordId(String collection, String localId) async {
    final mac = hmacSha512(naming, cat([lpStr(collection), lpStr(localId)]));
    return b64u(mac.sublist(0, 16));
  }

  Future<String> keyword() async => _keyword ??= keywordFromBits(
    await derive(naming, 'keyword', [app, poolId], 3),
  );

  /// The rendezvous topic of this pool's peers. It comes from the naming key,
  /// so only members name it, and the server cannot link it to the pool id.
  Future<Uint8List> rendezvousTopic() =>
      derive(naming, 'rendezvous', const [], 32);
}
