import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:test/test.dart';

import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';

import 'support/scenarios.dart';

import 'package:kodsync/src/codes.dart';

void main() {
  group('against an in-memory server', () {
    defineScenarios(() async {
      final server = FakeServer();
      return Env(Uri.parse('https://sync.test'), server.client);
    });
  });

  test('createPool sends the entitlement minted for its pool id', () async {
    final server = FakeServer()..entitlementFor = (id) => 'token-for-$id';
    final env = Env(Uri.parse('https://sync.test'), server.client);
    final a = await TestDevice.create(env, 'A');
    await expectLater(
      a.sync.createPool(),
      throwsA(
        isA<SyncApiException>().having(
          (e) => e.code,
          'code',
          'entitlement_required',
        ),
      ),
    );
    expect(a.sync.pool, isNull);

    String? asked;
    String? origin;
    await a.sync.createPool(
      entitlement: (id, o) async {
        origin = o;
        return 'token-for-${asked = id}';
      },
    );
    expect(asked, a.sync.pool!.poolId);
    expect(origin, 'https://sync.test');
  });

  test('a stale session token is replaced once', () async {
    final server = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), server.client);
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    server.expireTokensNext = true;
    final report = await a.sync.sync(MemoryAdapter());
    expect(report.pushed, 0);
  });

  test('http is refused for non-loopback servers, allowed for loopback', () {
    Kodsync make(String url) => Kodsync(
      config: SyncConfig(
        appId: 'notes',
        server: Uri.parse(url),
        client: 'notes/1',
        platform: 'test',
        deviceName: 'x',
      ),
      secrets: MemorySecretStore(),
      state: MemorySyncStateStore(),
    );
    expect(() => make('http://sync.example.com'), throwsArgumentError);
    expect(() => SyncApi(Uri.parse('http://10.0.0.5')), throwsArgumentError);
    expect(() => SyncApi(Uri.parse('ftp://localhost')), throwsArgumentError);
    expect(make('https://sync.example.com').close, returnsNormally);
    expect(make('http://localhost:8080').close, returnsNormally);
    expect(make('http://127.0.0.1:8080').close, returnsNormally);
    expect(make('http://[::1]:8080').close, returnsNormally);
  });

  test('an invalid app id is refused', () {
    expect(
      () => Kodsync(
        config: SyncConfig(
          appId: 'Bad App',
          server: Uri.parse('https://sync.test'),
          client: 'x',
          platform: 'test',
          deviceName: 'x',
        ),
        secrets: MemorySecretStore(),
        state: MemorySyncStateStore(),
      ),
      throwsArgumentError,
    );
  });

  group('compatibility decisions', () {
    late FakeServer server;
    late Env env;
    late TestDevice a;
    var counter = 0;

    setUp(() async {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
    });

    /// Posts a hello as a foreign device would and returns the QR text.
    Future<String> offerFrom({
      int min = kProtocolVersion,
      int max = kProtocolVersion,
      String? poolId,
      String? server,
      String app = 'notes',
    }) async {
      counter++;
      final secret = Uint8List.fromList([
        for (var i = 0; i < 32; i++) i + counter,
      ]);
      final keys = await OfferKeys.fromSecret('notes', secret);
      final eph = KemKey.fromSeed(Uint8List(64)..[0] = counter);
      final hello = Hello(
        app: app,
        device: DeviceDescriptor(
          id: b64u(Uint8List(16)..[0] = counter),
          signPub: Uint8List(kSignPubBytes)..[0] = 1,
          boxPub: Uint8List(kKemPubBytes)..[0] = 1,
          name: 'Foreign',
          platform: 'test',
          client: 'notes/9.9.9',
          library: '9.9.9',
          protocolMin: min,
          protocolMax: max,
        ),
        ephPub: eph.publicKey,
        poolId: poolId,
        poolKeyword: poolId == null ? null : 'some words',
        hasData: false,
        createdAtMs: 1,
        commit: Uint8List(kHashBytes),
      );
      await SyncApi(env.server, client: env.client).putOffer(
        keys.offerId,
        app: 'notes',
        hello: await sealHello(keys: keys, hello: hello, random: Random(1)),
        owner: b64u(Uint8List(64)),
      );
      return buildQrText(
        app: 'notes',
        secret: secret,
        server: server == null ? null : Uri.parse(server),
        defaultServer: env.server,
      );
    }

    Future<Compatibility> decide(String qr) async =>
        (await a.sync.readOffer(qr)).compatibility;

    test('ok when the pool protocol is inside the device range', () async {
      expect(await decide(await offerFrom()), Compatibility.ok);
      expect(
        await decide(
          await offerFrom(min: kProtocolVersion, max: kProtocolVersion + 3),
        ),
        Compatibility.ok,
      );
    });

    test('deviceTooNew when the pool is below the device minimum', () async {
      expect(
        await decide(
          await offerFrom(min: kProtocolVersion + 1, max: kProtocolVersion + 2),
        ),
        Compatibility.deviceTooNew,
      );
    });

    test(
      'a server-reported protocol above the device maximum is not stored',
      () async {
        server.pools[a.sync.pool!.poolId]!.protocol = kProtocolVersion + 1;
        server.expireTokensNext = true;
        await a.sync.status();
        expect(
          a.sync.pool!.protocol,
          kProtocolVersion,
          reason: 'a server answer never raises the stored protocol',
        );
        expect(await decide(await offerFrom()), Compatibility.ok);
      },
    );

    test('alreadyMember when the hello names this pool', () async {
      final qr = await offerFrom(poolId: a.sync.pool!.poolId);
      expect(await decide(qr), Compatibility.alreadyMember);
    });

    test('an offer on another server is refused before any request', () async {
      final qr = await offerFrom(server: 'https://other.test');
      final requests = <Uri>[];
      server.intercept = (r) {
        requests.add(r.url);
        return null;
      };
      await expectLater(
        a.sync.readOffer(qr),
        throwsA(isA<InvalidCodeException>()),
      );
      expect(requests.where((u) => u.host == 'other.test'), isEmpty);
    });

    test('a QR for another app is an invalid code', () async {
      await expectLater(
        a.sync.readOffer(
          'kodsync:offer?v=1&app=photos&s=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
        ),
        throwsA(isA<InvalidCodeException>()),
      );
    });
  });

  test(
    'rotation stops when the server lists a device nobody admitted',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final pool = server.pools[a.sync.pool!.poolId]!;
      pool.devices['intruder'] = FakeDevice({
        'id': 'intruder',
        'signPub': b64u(Uint8List(32)),
        'boxPub': b64u(Uint8List(32)),
        'platform': 'test',
        'client': 'x/1',
        'library': '1.0.0',
        'protocolMin': 1,
        'protocolMax': 1,
      }, 'active');
      pool.rotationDue = true;
      await expectLater(
        a.sync.sync(a.adapter),
        throwsA(
          isA<UnknownDeviceException>().having(
            (e) => e.deviceIds,
            'deviceIds',
            ['intruder'],
          ),
        ),
      );
      expect(a.sync.pool!.currentEpoch, 1);
      final status = await a.sync.status();
      expect(
        status.members.singleWhere((m) => m.id == 'intruder').verified,
        isFalse,
      );
    },
  );

  group('recovery key vouching', () {
    test('rotation refuses a recovery key the server swapped in', () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.sync(a.adapter);
      final pool = server.pools[a.sync.pool!.poolId]!;
      pool.recovery = {
        'signPub': b64u(Uint8List(32)..[0] = 1),
        'boxPub': b64u(Uint8List(32)..[0] = 2),
        'kdf': 1,
      };
      await expectLater(
        a.sync.removeDevice(b.sync.device.id),
        throwsA(isA<UnknownRecoveryKeyException>()),
      );
      await expectLater(
        a.sync.sync(a.adapter),
        throwsA(isA<UnknownRecoveryKeyException>()),
      );
      expect(server.epochPosts, 0);
      expect(a.sync.pool!.currentEpoch, 1);
    });

    test('a replaced kit is vouched for and rotation still works', () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.newRecoveryKit();
      await a.sync.confirmRecoveryKit();
      await a.sync.sync(a.adapter);
      await a.sync.newRecoveryKit();
      await a.sync.confirmRecoveryKit();
      await a.sync.removeDevice(b.sync.device.id);
      expect(server.epochPosts, 1);
      expect(a.sync.pool!.currentEpoch, 2);
      final report = await a.sync.sync(a.adapter);
      expect(report.rotated, isFalse);
    });

    test('a pool without the record cannot rotate', () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.sync(a.adapter);
      await removeWithRotationRefused(server, a, b);
      final restarted = await a.restart(env);
      await dropStoredKit(restarted.secrets);
      final fresh = await restarted.restart(env);
      await expectLater(
        fresh.sync.sync(fresh.adapter),
        throwsA(isA<UnknownRecoveryKeyException>()),
      );
    });
  });
}
