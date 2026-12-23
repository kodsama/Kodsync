@Tags(['e2e'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:test/test.dart';

import '../support/scenarios.dart';

/// Run with a server up behind TLS, as `tool/e2e.sh` does:
/// `KODSYNC_E2E_URL=https://localhost:8443 dart test -P e2e`
///
/// Kodsync speaks https only. With a private certificate (the e2e TLS front's,
/// or the proxy's own CA for `localhost`), also set `KODSYNC_E2E_CA` to its
/// PEM file, and `KODSYNC_E2E_GATED_CA` for the gated server.
void main() {
  final url = Platform.environment['KODSYNC_E2E_URL'];
  List<String>? anchorsOf(String name) {
    final path = Platform.environment[name];
    return path == null ? null : [File(path).readAsStringSync()];
  }

  Env env(
    String server, {
    String ca = 'KODSYNC_E2E_CA',
    bool realClock = false,
  }) => Env(Uri.parse(server), null, realClock, null, anchorsOf(ca));
  group(
    'against a real server',
    () => defineScenarios(() async => env(url!, realClock: true)),
    skip: url == null ? 'KODSYNC_E2E_URL is not set' : false,
  );

  // tool/e2e.sh starts this server with `photos=` the public key of these seeds.
  final gated = Platform.environment['KODSYNC_E2E_GATED_URL'];
  group('against a server gating pool creation', () {
    Future<String> mint(
      String app,
      String poolId,
      String aud, {
      int ttl = 600,
    }) async {
      final key = SignKey.fromSeed(List.filled(32, 0x2c));
      final exp = DateTime.now().millisecondsSinceEpoch ~/ 1000 + ttl;
      final payload = utf8.encode(
        jsonEncode({'app': app, 'aud': aud, 'poolId': poolId, 'exp': exp}),
      );
      final token = await cmsSign(
        [...utf8.encode('kodsync/2/entitlement\n'), ...payload],
        key,
        Random.secure(),
      );
      return b64u(token);
    }

    final refused = throwsA(
      isA<SyncApiException>().having(
        (e) => e.code,
        'code',
        'entitlement_required',
      ),
    );

    test('a token minted outside the server opens creation once', () async {
      final gatedEnv = env(gated!, ca: 'KODSYNC_E2E_GATED_CA');
      final a = await TestDevice.create(gatedEnv, 'A', app: 'photos');
      await expectLater(a.sync.createPool(), refused);
      await expectLater(
        a.sync.createPool(
          entitlement: (id, origin) => mint('photos', id, origin, ttl: -1),
        ),
        refused,
      );
      await expectLater(
        a.sync.createPool(
          entitlement: (id, origin) =>
              mint('photos', id, 'https://elsewhere.example.com'),
        ),
        refused,
      );
      await a.sync.createPool(
        entitlement: (id, origin) => mint('photos', id, origin),
      );
      expect(a.sync.pool, isNotNull);
    });

    test('an app without a configured key cannot create pools', () async {
      final gatedEnv = env(gated!, ca: 'KODSYNC_E2E_GATED_CA');
      final f = await TestDevice.create(gatedEnv, 'F', app: 'notes');
      await expectLater(
        f.sync.createPool(
          entitlement: (id, origin) => mint('notes', id, origin),
        ),
        refused,
      );
    });
  }, skip: gated == null ? 'KODSYNC_E2E_GATED_URL is not set' : false);
}
