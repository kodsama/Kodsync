import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/admit.dart';

void main() {
  late FakeServer server;
  late Env env;
  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  test(
    'a join whose ack fails still completes and the next sync posts the ack',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final poolId = a.sync.pool!.poolId;
      final b = await TestDevice.create(env, 'B');
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final preview = await a.sync.readOffer(offer.qrText);
      final approval = await a.sync.approveOffer(preview);
      final (welcome, digits) = await admitOffer(
        a.sync,
        approval,
        b.sync,
        offer,
      );

      server.intercept = (r) => r.url.path.contains('/ack')
          ? http.Response(
              jsonEncode({
                'error': {'code': 'internal', 'message': 'x'},
              }),
              500,
              headers: {'content-type': 'application/json'},
            )
          : null;
      await b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter);
      server.intercept = null;

      expect(b.sync.pool, isNotNull);
      await b.sync.sync(b.adapter);
      expect(server.pools[poolId]!.devices[b.sync.device.id]!.acked, 1);
    },
  );
}
