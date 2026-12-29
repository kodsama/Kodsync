import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart' show b64u, unb64u;
import 'package:kodsync/src/crypto.dart' show SignKey;
import 'package:kodsync/testing.dart' show FakeServer;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/scenarios.dart';

void main() {
  test('a server that refuses this library protocol at sign-in is reported '
      'as an incompatible protocol', () async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool(routes: const [PoolRoute.server()]);
    fake.intercept = (r) => r.url.path == '/v1/sessions'
        ? http.Response(
            jsonEncode({
              'error': {
                'code': 'protocol_unsupported',
                'message': 'no',
                'poolProtocol': 9,
              },
            }),
            400,
            headers: {'content-type': 'application/json'},
          )
        : null;
    // The next pool request answers token_invalid, so the device signs in again.
    fake.expireTokensNext = true;
    a.adapter.put('notes', 'n1', 'x', modifiedMs: 1);
    await expectLater(
      a.sync.sync(a.adapter),
      throwsA(
        isA<IncompatibleProtocolException>().having(
          (e) => e.poolProtocol,
          'poolProtocol',
          9,
        ),
      ),
    );
  });

  test(
    'a welcome wait ends with null when the server ended the offer',
    () async {
      final fake = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), fake.client);
      final member = await TestDevice.create(env, 'A');
      await member.sync.createPool(routes: const [PoolRoute.server()]);
      final joiner = await TestDevice.create(env, 'B');
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      final approval = await member.sync.approveOffer(
        await member.sync.readOffer(offer.qrText),
      );
      await revealOffer(member.sync, approval, joiner.sync, offer);
      // The server's clock runs ahead of this device's, so only the server
      // knows the offer is over.
      fake.advanceClock(const Duration(hours: 1));
      expect(await joiner.sync.waitForWelcome(offer), isNull);
    },
  );

  test('a server that says this device was removed, with a removal that is not '
      'a chain entry, cannot make it drop the pool', () async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool(routes: const [PoolRoute.server()]);
    fake.intercept = (r) => r.url.path.startsWith('/v1/pools/')
        ? http.Response(
            jsonEncode({
              'error': {
                'code': 'device_removed',
                'message': 'gone',
                'removal': b64u([1, 2, 3]),
              },
            }),
            403,
            headers: {'content-type': 'application/json'},
          )
        : null;
    await expectLater(
      a.sync.sync(a.adapter),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          contains('no removal in the chain proves it'),
        ),
      ),
    );
    expect(a.sync.pool, isNotNull);
  });

  test('a server relaying a removal signed by a removed device cannot make '
      'an active member drop the pool', () async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool(routes: const [PoolRoute.server()]);
    final b = await TestDevice.create(env, 'B');
    await pairDevices(a, b);
    await a.sync.removeDevice(b.sync.device.id);
    await a.sync.sync(a.adapter);

    // B kept its key after its removal.
    final stored = jsonDecode(
      utf8.decode((await b.secrets.read('kodsync.notes.device'))!),
    ) as Map;
    final forged = await buildChainEntry(
      app: 'notes',
      poolId: a.sync.pool!.poolId,
      seq: 999,
      prev: Uint8List(kChainHashBytes),
      kind: ChainKind.remove,
      actor: b.sync.device.id,
      payload: ChainPayload.remove(deviceId: a.sync.device.id),
      signer: SignKey.fromSeed(unb64u(stored['signSeed'] as String)),
      random: Random.secure(),
    );
    fake.intercept = (r) => r.url.path.startsWith('/v1/pools/')
        ? http.Response(
            jsonEncode({
              'error': {
                'code': 'device_removed',
                'message': 'gone',
                'removal': b64u(forged),
              },
            }),
            410,
            headers: {'content-type': 'application/json'},
          )
        : null;
    await expectLater(
      a.sync.sync(a.adapter),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.code,
          'code',
          'removal_unproven',
        ),
      ),
    );
    expect(a.sync.pool, isNotNull);
  });

  test('a removal by an active member is taken even at a seq this device '
      'already holds, as when its own head lost a fork', () async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool(routes: const [PoolRoute.server()]);
    final b = await TestDevice.create(env, 'B');
    await pairDevices(a, b);
    await b.sync.sync(b.adapter);

    final stored = jsonDecode(
      utf8.decode((await a.secrets.read('kodsync.notes.device'))!),
    ) as Map;
    final removal = await buildChainEntry(
      app: 'notes',
      poolId: b.sync.pool!.poolId,
      seq: 1,
      prev: Uint8List(kChainHashBytes),
      kind: ChainKind.remove,
      actor: a.sync.device.id,
      payload: ChainPayload.remove(deviceId: b.sync.device.id),
      signer: SignKey.fromSeed(unb64u(stored['signSeed'] as String)),
      random: Random.secure(),
    );
    fake.intercept = (r) => r.url.path.startsWith('/v1/pools/')
        ? http.Response(
            jsonEncode({
              'error': {
                'code': 'device_removed',
                'message': 'gone',
                'removal': b64u(removal),
              },
            }),
            410,
            headers: {'content-type': 'application/json'},
          )
        : null;
    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<DeviceRemovedException>()),
    );
    expect(b.sync.pool, isNull);
  });
}
