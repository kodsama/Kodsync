import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/adapter.dart' show Sensitivity;
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/padding.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:test/test.dart';

Uint8List _bytes(int fill, int n) => Uint8List.fromList(List.filled(n, fill));

Future<Uint8List> _sealRaw(
  Uint8List key,
  String label,
  List<int> context,
  List<int> body,
) => sealSym(
  key: key,
  label: label,
  context: context,
  plain: framePadded(body, Sensitivity.normal),
  random: Random(1),
);

void main() {
  group('recovery presences', () {
    final kitId = _bytes(5, 32);
    final topic = _bytes(6, 32);
    final package = _bytes(8, 40);
    final aad = cat([
      lpStr('notes'),
      lpStr('pool'),
      utf8.encode('kodsync/2/peer-recovery\n'),
      lp(topic),
    ]);

    Future<List<RecoveryPresence>> open(
      List<Uint8List> blobs, {
      Uint8List? onKit,
      Uint8List? onTopic,
    }) => openRecoveryPresences(
      kitId: onKit ?? kitId,
      app: 'notes',
      poolId: 'pool',
      topic: onTopic ?? topic,
      presences: blobs,
    );

    Future<Uint8List> seal(
      Uint8List onKit,
      String endpoint,
      int seed, {
      Uint8List? kit,
    }) => sealRecoveryPresence(
      kitId: onKit,
      app: 'notes',
      poolId: 'pool',
      topic: topic,
      deviceId: 'dev',
      endpoints: [endpoint],
      package: kit,
      random: Random(seed),
    );

    test('one that does not open is dropped, the rest are kept', () async {
      final good = await seal(kitId, '10.0.0.1:1', 2);
      final foreign = await seal(_bytes(7, 32), '10.0.0.2:2', 3);
      final opened = await open([foreign, good]);
      expect([for (final p in opened) p.endpoints.single], ['10.0.0.1:1']);
    });

    test('one whose body is not JSON is dropped', () async {
      final junk = await _sealRaw(kitId, 'peer-recovery-presence', aad, [
        0xff,
        0xfe,
        0x00,
      ]);
      final good = await seal(kitId, '10.0.0.1:1', 2);
      final opened = await open([junk, good]);
      expect([for (final p in opened) p.endpoints.single], ['10.0.0.1:1']);
    });

    test('one whose kit package is not base64 is dropped', () async {
      final junk = await _sealRaw(
        kitId,
        'peer-recovery-presence',
        aad,
        utf8.encode(
          jsonEncode({
            'device': 'dev',
            'endpoints': ['10.0.0.2:2'],
            'kit': '!!!',
          }),
        ),
      );
      final good = await seal(kitId, '10.0.0.1:1', 2);
      final opened = await open([junk, good]);
      expect([for (final p in opened) p.endpoints.single], ['10.0.0.1:1']);
    });

    test('the kit package a member carries opens with the kit id', () async {
      final good = await seal(kitId, '10.0.0.1:1', 2, kit: package);
      final opened = await open([good]);
      expect(opened.single.package, package);
    });

    test('a member without a package names none', () async {
      final good = await seal(kitId, '10.0.0.1:1', 2);
      final opened = await open([good]);
      expect(opened.single.package, isNull);
    });

    test(
      'a presence posted under the old kit id is not on the new topic',
      () async {
        final oldKit = _bytes(5, 32);
        final newKit = _bytes(9, 32);
        final oldTopic = await recoveryTopic(
          kitId: oldKit,
          app: 'notes',
          poolId: 'pool',
        );
        final newTopic = await recoveryTopic(
          kitId: newKit,
          app: 'notes',
          poolId: 'pool',
        );
        expect(newTopic, isNot(oldTopic));
        final presence = await sealRecoveryPresence(
          kitId: oldKit,
          app: 'notes',
          poolId: 'pool',
          topic: oldTopic,
          deviceId: 'dev',
          endpoints: const ['10.0.0.1:1'],
          random: Random(4),
        );
        expect(
          await open([presence], onKit: newKit, onTopic: newTopic),
          isEmpty,
        );
      },
    );
  });

  group('offer blobs', () {
    test('one whose body is not JSON is dropped', () async {
      final keys = await OfferKeys.fromSecret('notes', _bytes(3, 32));
      final aad = cat([
        utf8.encode('kodsync/2/peer-offer\n'),
        lp(keys.peerTopic),
      ]);
      final junk = await _sealRaw(keys.peerKey, 'peer-offer', aad, [
        0xff,
        0xfe,
        0x00,
      ]);
      final good = await sealOfferBlob(
        keys: keys,
        endpoints: ['10.0.0.1:1'],
        random: Random(2),
      );
      expect(await openOfferEndpoints(keys: keys, blobs: [junk, good]), [
        '10.0.0.1:1',
      ]);
    });
  });

  group('a presence relay token', () {
    final keys = PoolKeys(
      app: 'notes',
      poolId: 'pool',
      naming: _bytes(1, 64),
      epochs: {1: _bytes(2, 64)},
    );
    final topic = _bytes(4, 32);

    Future<OpenedPresence?> openWith(Object? relay) async {
      final aad = cat([
        utf8.encode('kodsync/2/presence\n'),
        lpStr('notes'),
        lpStr('pool'),
        lp(topic),
        u32(1),
        lpStr('dev'),
      ]);
      final sealed = await _sealRaw(
        keys.key(1),
        'peer-presence',
        aad,
        utf8.encode(
          jsonEncode({
            'endpoints': ['10.0.0.1:1'],
            'seq': 3,
            'relay': relay,
          }),
        ),
      );
      return openPresence(
        keys: keys,
        topic: topic,
        presence: cat([u32(1), sealed]),
        activeMembers: ['dev'],
      );
    }

    test(
      'that is not base64 costs the relay route, not the presence',
      () async {
        final opened = await openWith('!!not base64!!');
        expect(opened!.endpoints, ['10.0.0.1:1']);
        expect(opened.relay, isNull);
      },
    );

    test('that is not 32 bytes is ignored', () async {
      final opened = await openWith(b64u(_bytes(1, 16)));
      expect(opened!.relay, isNull);
    });
  });

  group('a presence moved to another slot', () {
    final keys = PoolKeys(
      app: 'notes',
      poolId: 'pool',
      naming: _bytes(1, 64),
      epochs: {1: _bytes(2, 64)},
    );
    final topic = _bytes(4, 32);
    final otherTopic = _bytes(9, 32);

    Future<Uint8List> post({Uint8List? onTopic, String by = 'dev'}) =>
        sealPresence(
          keys: keys,
          topic: onTopic ?? topic,
          deviceId: by,
          endpoints: const ['10.0.0.1:1'],
          chainSeq: 3,
          random: Random(4),
        );

    test('opens on the topic it was posted under', () async {
      final opened = await openPresence(
        keys: keys,
        topic: topic,
        presence: await post(),
        activeMembers: const ['dev'],
      );
      expect(opened!.endpoints, ['10.0.0.1:1']);
    });

    test('does not open on another topic', () async {
      final opened = await openPresence(
        keys: keys,
        topic: otherTopic,
        presence: await post(),
        activeMembers: const ['dev'],
      );
      expect(opened, isNull);
    });

    test(
      'does not open as a device other than the one that posted it',
      () async {
        final opened = await openPresence(
          keys: keys,
          topic: topic,
          presence: await post(by: 'dev'),
          activeMembers: const ['other'],
        );
        expect(opened, isNull);
      },
    );
  });
}
