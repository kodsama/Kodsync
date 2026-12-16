@Tags(['e2e'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:test/test.dart';

import '../support/scenarios.dart';

/// Run with a server up:
/// `KODSYNC_E2E_URL=http://127.0.0.1:8080 dart test -P e2e`
///
/// Behind TLS with a private CA (the proxy's own CA for `localhost`), also set
/// `KODSYNC_E2E_CA` to the CA certificate's PEM file.
void main() {
  final url = Platform.environment['KODSYNC_E2E_URL'];
  final ca = Platform.environment['KODSYNC_E2E_CA'];
  http.Client? client() => ca == null
      ? null
      : IOClient(
          HttpClient(context: SecurityContext()..setTrustedCertificates(ca)),
        );
  group(
    'against a real server',
    () => defineScenarios(() async => Env(Uri.parse(url!), client(), true)),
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
      final env = Env(Uri.parse(gated!));
      final a = await TestDevice.create(env, 'A', app: 'photos');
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
      final env = Env(Uri.parse(gated!));
      final f = await TestDevice.create(env, 'F', app: 'notes');
      await expectLater(
        f.sync.createPool(
          entitlement: (id, origin) => mint('notes', id, origin),
        ),
        refused,
      );
    });
  }, skip: gated == null ? 'KODSYNC_E2E_GATED_URL is not set' : false);
}
