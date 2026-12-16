import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/adapter.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/padding.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerTesting;

void main() {
  late FakeServer server;
  late Env env;
  late TestDevice a;
  late PoolKeys keys;
  late Uint8List topic;

  setUp(() async {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
    a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final stored = (await storedPool(a.secrets))!;
    keys = PoolKeys(
      app: 'notes',
      poolId: a.sync.pool!.poolId,
      naming: unb64u(stored['naming']! as String),
      epochs: {
        for (final e in (stored['epochs']! as Map<String, Object?>).entries)
          int.parse(e.key): unb64u(e.value! as String),
      },
    );
    topic = await keys.rendezvousTopic();
  });

  Future<void> post(Uint8List presence) =>
      SyncApi(env.server, client: env.client).putPresence(topic, presence);

  List<String> reasons(PresenceRound r) => [
    for (final d in r.dropped) d.reason,
  ];

  Future<Uint8List> sealedPresence(String json) async => cat([
    u32(1),
    await sealSym(
      key: keys.key(1),
      label: 'peer-presence',
      context: cat([
        utf8.encode('kodsync/2/presence\n'),
        lpStr('notes'),
        lpStr(keys.poolId),
        lp(topic),
        u32(1),
        lpStr(a.sync.device.id),
      ]),
      plain: framePadded(utf8.encode(json), Sensitivity.normal),
      random: Random(3),
    ),
  ]);

  test('openPresence names a wrong-typed field as a FormatException', () async {
    final presence = await sealedPresence(
      jsonEncode({'endpoints': <String>[], 'seq': 'zero'}),
    );
    await expectLater(
      openPresence(
        keys: keys,
        topic: topic,
        presence: presence,
        activeMembers: [a.sync.device.id],
      ),
      throwsFormatException,
    );
  });

  test(
    'openPresence names a non-string endpoint as a FormatException',
    () async {
      final presence = await sealedPresence(
        jsonEncode({
          'endpoints': [1],
          'seq': 0,
        }),
      );
      await expectLater(
        openPresence(
          keys: keys,
          topic: topic,
          presence: presence,
          activeMembers: [a.sync.device.id],
        ),
        throwsFormatException,
      );
    },
  );

  test('a presence whose endpoints are out of bounds is dropped', () async {
    await post(
      await sealPresence(
        keys: keys,
        topic: topic,
        deviceId: a.sync.device.id,
        endpoints: [''],
        chainSeq: 0,
        random: Random(1),
      ),
    );

    final round = await a.sync.exchangePresences(['127.0.0.1:4000']);

    expect(reasons(round), ['malformed']);
    expect(round.peers, isEmpty);
  });

  test('a presence with a field of the wrong type is dropped', () async {
    final body = utf8.encode(
      jsonEncode({'endpoints': <String>[], 'seq': 'zero'}),
    );
    final sealed = await sealSym(
      key: keys.key(1),
      label: 'peer-presence',
      context: cat([
        utf8.encode('kodsync/2/presence\n'),
        lpStr('notes'),
        lpStr(keys.poolId),
        lp(topic),
        u32(1),
        lpStr(a.sync.device.id),
      ]),
      plain: framePadded(body, Sensitivity.normal),
      random: Random(2),
    );
    await post(cat([u32(1), sealed]));

    final round = await a.sync.exchangePresences(['127.0.0.1:4000']);

    expect(reasons(round), ['malformed']);
    expect(round.peers, isEmpty);
  });
}
