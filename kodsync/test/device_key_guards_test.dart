// A server answer never swaps a device's signing key on its own: the verified
// chain decides which pair the device signs with.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// Forwards to [inner]. [before] may answer a request itself, after running
/// it on [inner] when it needs the server to act first.
class _Hook extends http.BaseClient {
  _Hook(this.inner);

  final http.Client inner;
  Future<http.Response?> Function(http.Request r)? before;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final injected = await before?.call(request as http.Request);
    final resp =
        injected ?? await http.Response.fromStream(await inner.send(request));
    return http.StreamedResponse(
      http.ByteStream.fromBytes(resp.bodyBytes),
      resp.statusCode,
      headers: resp.headers,
      request: request,
    );
  }
}

http.Response _err(int status, String code) => http.Response(
  jsonEncode({
    'error': {'code': code, 'message': code},
  }),
  status,
  headers: {'content-type': 'application/json'},
);

final _server = Uri.parse('https://kodsync.test');

void main() {
  _removalTests();
  late FakeServer fake;
  late _Hook hook;
  late Env env;

  setUp(() {
    fake = FakeServer();
    hook = _Hook(fake.client);
    env = Env(_server, hook);
  });

  /// Creates a pool on [env] and leaves a rotation pending: the server call
  /// fails, so the pending pair is saved and the old pair stays current.
  Future<({TestDevice device, String poolId, Uint8List oldSignPub})>
  pendingRotation() async {
    final device = await TestDevice.create(env, 'R');
    await device.sync.createPool();
    final poolId = device.sync.pool!.poolId;
    final oldSignPub = device.sync.device.signPub;
    hook.before = (r) async => r.url.path.endsWith('/keys') && r.method != 'GET'
        ? _err(503, 'server_busy')
        : null;
    await expectLater(
      device.sync.rotateDeviceKeys(),
      throwsA(isA<SyncApiException>()),
    );
    hook.before = null;
    expect(device.sync.device.signPub, oldSignPub);
    return (device: device, poolId: poolId, oldSignPub: oldSignPub);
  }

  test('a forged signature_invalid keeps the current signing key', () async {
    final r = await pendingRotation();
    var forged = false;
    hook.before = (req) async {
      if (!forged && req.method == 'POST' && req.url.path == '/v1/sessions') {
        forged = true;
        return _err(401, 'signature_invalid');
      }
      return null;
    };
    fake.expireTokensNext = true;
    await expectLater(
      r.device.sync.sync(r.device.adapter),
      throwsA(isA<SyncApiException>()),
    );
    expect(forged, isTrue);
    expect(r.device.sync.device.signPub, r.oldSignPub);

    hook.before = null;
    await r.device.sync.sync(r.device.adapter);
    expect(r.device.sync.device.signPub, r.oldSignPub);
    expect(
      fake.pools[r.poolId]!.devices[r.device.sync.device.id]!.status,
      'active',
    );
  });

  test('a pending pair the chain records is installed after sign-in', () async {
    final rot = await TestDevice.create(env, 'R');
    await rot.sync.createPool();
    final poolId = rot.sync.pool!.poolId;
    final oldSignPub = rot.sync.device.signPub;
    // The server takes the rekey, but the device crashes before saving the
    // new pair: the rotation fails here, and the server holds the new key.
    hook.before = (req) async {
      if (req.url.path.endsWith('/keys') && req.method != 'GET') {
        await fake.client.send(req);
        return _err(503, 'server_busy');
      }
      return null;
    };
    await expectLater(
      rot.sync.rotateDeviceKeys(),
      throwsA(isA<SyncApiException>()),
    );
    hook.before = null;
    expect(rot.sync.device.signPub, oldSignPub);

    fake.expireTokensNext = true;
    await rot.sync.sync(rot.adapter);
    expect(rot.sync.device.signPub, isNot(oldSignPub));
    expect(
      fake.pools[poolId]!.devices[rot.sync.device.id]!.json['signPub'],
      b64u(rot.sync.device.signPub),
    );
  });

  test(
    'a server that accepts a pending key the chain does not record is refused',
    () async {
      final r = await pendingRotation();
      final pending = await _pendingSignPub(r.device);
      // The server now holds the pending key, with no rekey entry behind it.
      fake.pools[r.poolId]!.devices[r.device.sync.device.id]!.json['signPub'] =
          b64u(pending);
      fake.expireTokensNext = true;
      await expectLater(
        r.device.sync.sync(r.device.adapter),
        throwsA(isA<IntegrityException>()),
      );
      expect(r.device.sync.device.signPub, r.oldSignPub);
    },
  );
}

/// The public signing key of the pending pair saved in [device]'s secrets.
Future<Uint8List> _pendingSignPub(TestDevice device) async {
  final saved = jsonDecode(
    utf8.decode((await device.secrets.read('kodsync.notes.device'))!),
  ) as Map<String, Object?>;
  final next = saved['next']! as Map<String, Object?>;
  final key = SignKey.fromSeed(unb64u(next['signSeed']! as String));
  return key.publicKey;
}

void _removalTests() {
  late FakeServer fake;
  late _Hook hook;
  late Env env;

  setUp(() {
    fake = FakeServer();
    hook = _Hook(fake.client);
    env = Env(_server, hook);
  });

  /// Makes the next pool read answer `410 device_removed` with [removal].
  void forgeRemoval(String poolId, Map<String, Object?> removal) {
    var once = true;
    hook.before = (req) async {
      if (once && req.method == 'GET' && req.url.path == '/v1/pools/$poolId') {
        once = false;
        return http.Response(
          jsonEncode({
            'error': {'code': 'device_removed', 'message': 'x', ...removal},
          }),
          410,
          headers: {'content-type': 'application/json'},
        );
      }
      return null;
    };
  }

  /// Records the chain entry of every remove call the hook sees.
  List<String> recordRemovals() {
    final seen = <String>[];
    hook.before = (req) async {
      if (req.method == 'DELETE' && req.url.path.contains('/devices/')) {
        seen.add(
          (jsonDecode(req.body) as Map<String, Object?>)['chain']! as String,
        );
      }
      return null;
    };
    return seen;
  }

  test('a real removal answer drops the pool keys', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    await a.sync.removeDevice(b.sync.device.id);
    hook.before = null;

    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<DeviceRemovedException>()),
    );
    expect(b.sync.pool, isNull);
    expect(await b.secrets.read('kodsync.notes.pool'), isNull);
  });

  test('a forged device_removed without a removal keeps the keys', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final poolId = a.sync.pool!.poolId;
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);

    forgeRemoval(poolId, const {});
    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<IntegrityException>()),
    );
    expect(b.sync.pool, isNotNull);
    expect(await b.secrets.read('kodsync.notes.pool'), isNotNull);
    expect(fake.pools[poolId]!.devices[b.sync.device.id]!.status, 'active');
  });

  test('a genuine removal of another device does not prove this one', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final poolId = a.sync.pool!.poolId;
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    final c = await TestDevice.create(env, 'C');
    await c.joinThrough(a);

    final removals = recordRemovals();
    await a.sync.removeDevice(c.sync.device.id);
    expect(removals, hasLength(1));
    forgeRemoval(poolId, {'removal': removals.single});

    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<IntegrityException>()),
    );
    expect(b.sync.pool, isNotNull);
  });

  test('a removal whose signature does not verify does not prove it', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final poolId = a.sync.pool!.poolId;
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);

    final removals = recordRemovals();
    await a.sync.removeDevice(b.sync.device.id);
    hook.before = null;
    // The server reports B active again, and its answer carries the real
    // removal with one signature byte changed.
    fake.pools[poolId]!.devices[b.sync.device.id]!.status = 'active';
    final raw = unb64u(removals.single);
    raw[raw.length - 1] ^= 1;
    forgeRemoval(poolId, {'removal': b64u(raw)});

    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<IntegrityException>()),
    );
    expect(b.sync.pool, isNotNull);
  });
}
