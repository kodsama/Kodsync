import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerTesting;

Future<void> _yield(Duration _) => Future<void>.delayed(Duration.zero);

Uint8List _topic(int fill) => Uint8List.fromList(List<int>.filled(32, fill));

void main() {
  test('a presence endpoint is limited in UTF-8 bytes, not characters', () {
    expect(presenceEndpointFits('a' * kPresenceEndpointBytes), isTrue);
    expect(presenceEndpointFits('\u00e9' * 128), isTrue);
    expect(presenceEndpointFits('\u00e9' * 129), isFalse);
    expect(presenceEndpointFits('\u20ac' * 86), isFalse);
  });
  test(
    'the rendezvous topic is HKDF-SHA-512 under the rendezvous label, 32 bytes',
    () async {
      final keys = PoolKeys(
        app: 'notes',
        poolId: 'pool',
        naming: Uint8List.fromList(List<int>.filled(64, 7)),
        epochs: const {},
      );
      final topic = await keys.rendezvousTopic();
      expect(topic, hasLength(32));
      expect(
        topic.map((b) => b.toRadixString(16).padLeft(2, '0')).join(),
        '24772aa7c0fda09c5b86357059eacf8fdc96545e1a9c8c38047698b3e674c0db',
      );
    },
  );

  group('against the fake server', () {
    late FakeServer fake;
    late Env env;
    late TestDevice a;
    setUp(() async {
      fake = FakeServer();
      env = Env(Uri.parse('https://sync.test'), fake.client);
      a = await TestDevice.create(env, 'A', sleep: _yield);
      await a.sync.createPool();
    });

    test('each pool has its own rendezvous topic', () async {
      final b = await TestDevice.create(env, 'B', sleep: _yield);
      await b.sync.createPool();
      final topicA = await _storedTopic(a.secrets);
      final topicB = await _storedTopic(b.secrets);
      expect(topicA, hasLength(32));
      expect(topicA, isNot(equals(topicB)));
    });

    test('a presence posted to a topic is read back from it', () async {
      final api = SyncApi(Uri.parse('https://sync.test'), client: fake.client);
      final sealed = Uint8List.fromList([9, 8, 7]);
      final put = await api.putPresence(_topic(4), sealed);
      expect(put.observed, '192.0.2.1');
      final listed = await api.listPresences(_topic(4));
      expect(listed, hasLength(1));
      expect(listed.single.presence, sealed);
      expect(listed.single.expiresAt, put.expiresAt);
      expect(await api.listPresences(_topic(8)), isEmpty);
    });

    test('a presence expires after 120 seconds', () async {
      final api = SyncApi(Uri.parse('https://sync.test'), client: fake.client);
      await api.putPresence(_topic(4), Uint8List.fromList([9]));
      fake.advanceClock(const Duration(seconds: 121));
      expect(await api.listPresences(_topic(4)), isEmpty);
    });
  });

  group('presence round', () {
    late FakeServer fake;
    late Env env;
    late TestDevice a;
    late TestDevice b;
    late SyncApi api;
    setUp(() async {
      fake = FakeServer();
      env = Env(Uri.parse('https://sync.test'), fake.client);
      api = SyncApi(Uri.parse('https://sync.test'), client: fake.client);
      a = await TestDevice.create(env, 'A', sleep: _yield);
      await a.sync.createPool();
      b = await TestDevice.create(env, 'B', sleep: _yield);
      await _pair(a, b);
    });

    test('a well-formed exchange returns the peer endpoints', () async {
      await a.sync.exchangePresences(['10.0.0.1:4001']);
      final fromB = await b.sync.exchangePresences(['10.0.0.2:4001']);
      final fromA = await a.sync.exchangePresences(['10.0.0.1:4001']);
      expect(fromA.peers, {
        b.sync.device.id: ['10.0.0.2:4001'],
      });
      expect(fromB.peers, {
        a.sync.device.id: ['10.0.0.1:4001'],
      });
      expect(fromB.observed, '192.0.2.1');
      expect(fromB.dropped, isEmpty);
    });

    test('a presence sealed under a wrong epoch key is dropped', () async {
      final real = await _storedKeys(a.secrets);
      final wrong = await _storedKeys(
        a.secrets,
        epochs: {real.currentEpoch: Uint8List.fromList(List.filled(64, 3))},
      );
      await api.putPresence(
        await real.rendezvousTopic(),
        await sealPresence(
          keys: wrong,
          topic: await real.rendezvousTopic(),
          deviceId: a.sync.device.id,
          endpoints: ['6.6.6.6:1'],
          chainSeq: 0,
          random: Random(1),
        ),
      );
      await a.sync.exchangePresences(['10.0.0.1:4001']);
      final round = await b.sync.exchangePresences(['10.0.0.2:4001']);
      expect(round.peers, {
        a.sync.device.id: ['10.0.0.1:4001'],
      });
      expect(_reasons(round), ['unopened']);
    });

    test('a presence from a non-member is dropped', () async {
      final real = await _storedKeys(a.secrets);
      await api.putPresence(
        await real.rendezvousTopic(),
        await sealPresence(
          keys: real,
          topic: await real.rendezvousTopic(),
          deviceId: 'ghost-device',
          endpoints: ['6.6.6.6:1'],
          chainSeq: 0,
          random: Random(2),
        ),
      );
      final round = await b.sync.exchangePresences(['10.0.0.2:4001']);
      expect(round.peers.containsKey('ghost-device'), isFalse);
      expect(_reasons(round), ['unopened']);
    });

    test('a presence round-trips the relay token it names', () async {
      final keys = await _storedKeys(a.secrets);
      final topic = await keys.rendezvousTopic();
      final token = Uint8List.fromList(List.filled(32, 9));
      final sealed = await sealPresence(
        keys: keys,
        topic: topic,
        deviceId: a.sync.device.id,
        endpoints: ['10.0.0.1:4001'],
        chainSeq: 7,
        random: Random(4),
        relay: token,
      );
      final opened = await openPresence(
        keys: keys,
        topic: topic,
        presence: sealed,
        activeMembers: [a.sync.device.id],
      );
      expect(opened!.relay, token);
    });

    test('a presence without a relay token opens with none', () async {
      final keys = await _storedKeys(a.secrets);
      final topic = await keys.rendezvousTopic();
      final sealed = await sealPresence(
        keys: keys,
        topic: topic,
        deviceId: a.sync.device.id,
        endpoints: ['10.0.0.1:4001'],
        chainSeq: 7,
        random: Random(5),
      );
      final opened = await openPresence(
        keys: keys,
        topic: topic,
        presence: sealed,
        activeMembers: [a.sync.device.id],
      );
      expect(opened!.endpoints, ['10.0.0.1:4001']);
      expect(opened.relay, isNull);
    });

    test('a presence of a device removed by rotation is dropped', () async {
      final c = await TestDevice.create(env, 'C', sleep: _yield);
      await _pair(a, c);
      await c.sync.exchangePresences(['10.0.0.3:4001']);
      await a.sync.removeDevice(c.sync.device.id);
      expect((await _storedKeys(a.secrets)).currentEpoch, 2);
      await b.sync.sync(b.adapter);
      final round = await b.sync.exchangePresences(['10.0.0.2:4001']);
      expect(round.peers.containsKey(c.sync.device.id), isFalse);
      expect(_reasons(round), ['unopened']);
    });
  });
}

/// The pool keys of the stored pool. [epochs] replaces its epoch keys.
Future<PoolKeys> _storedKeys(
  SecretStore secrets, {
  Map<int, Uint8List>? epochs,
}) async {
  final body = (await storedPool(secrets))!;
  return PoolKeys(
    app: 'notes',
    poolId: body['poolId']! as String,
    naming: unb64u(body['naming']! as String),
    epochs:
        epochs ??
        {
          for (final e in (body['epochs']! as Map<String, Object?>).entries)
            int.parse(e.key): unb64u(e.value! as String),
        },
  );
}

/// The rendezvous topic of the stored pool, derived from its naming key.
Future<Uint8List> _storedTopic(SecretStore secrets) async =>
    (await _storedKeys(secrets)).rendezvousTopic();

/// The reasons a round dropped presences, in order.
List<String> _reasons(PresenceRound round) => [
  for (final d in round.dropped) d.reason,
];

/// Pairs [b] into [a]'s pool through the existing join flow.
Future<void> _pair(TestDevice a, TestDevice b) async {
  String? shown;
  var done = false;
  Future<bool>? added;
  await b.sync.joinPool(
    adapter: b.adapter,
    showQr: (text) {
      added = a.sync.addDevice(
        text,
        showDigits: (d) => shown = d,
        cancelled: () => done,
      );
    },
    askDigits: () async {
      while (shown == null) {
        await _yield(Duration.zero);
      }
      return shown;
    },
  );
  done = true;
  await added?.catchError((_) => false);
}
