import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:test/test.dart';

final _server = Uri.parse('https://kodsync.test');

final _bytes = Uint8List(4);

/// Each route the client builds a model from, labelled with the route the
/// model step names in its error.
final _routes = <({String route, Future<Object?> Function(SyncApi api) call})>[
  (route: 'GET /v1/meta', call: (a) => a.meta()),
  (route: 'POST /v1/challenges', call: (a) => a.challenge()),
  (
    route: 'POST /v1/sessions',
    call: (a) => a.createSession(
      poolId: 'p',
      deviceId: 'd',
      challenge: 'c',
      signature: _bytes,
      client: 'cli',
      library: 'lib',
      protocolMin: 1,
      protocolMax: 1,
    ),
  ),
  (
    route: 'POST /v1/feed-pools',
    call: (a) => a.createFeedPool(
      poolId: 'p',
      app: 'a',
      protocol: 1,
      device: DeviceIn(
        id: 'd',
        signPub: _bytes,
        boxPub: _bytes,
        platform: 'test',
        client: 'cli',
        library: 'lib',
        protocolMin: 1,
        protocolMax: 1,
      ),
      chain: _bytes,
      challenge: 'c',
      signature: _bytes,
    ),
  ),
  (
    route: 'GET /v1/pools/{poolId}/files',
    call: (a) => a.listFiles('p', 'feeds', 't'),
  ),
];

final _bodies = <String, List<int>>{
  'an empty object': utf8.encode('{}'),
  'a non-object': utf8.encode('[1,2]'),
  'text that is not JSON': utf8.encode('not json'),
  'bytes that are not UTF-8': [0xff, 0xfe],
};

void main() {
  group('a malformed answer (CLI-14)', () {
    for (final route in _routes) {
      for (final body in _bodies.entries) {
        test(
          '${route.route} with ${body.key} throws malformed_response',
          () async {
            final fake = FakeServer()
              ..intercept = (_) => http.Response.bytes(
                body.value,
                200,
                headers: {'content-type': 'application/json'},
              );
            final api = SyncApi(_server, client: fake.client);
            await expectLater(
              route.call(api),
              throwsA(
                isA<SyncApiException>()
                    .having((e) => e.code, 'code', 'malformed_response')
                    .having((e) => e.status, 'status', 200)
                    .having((e) => e.details['route'], 'route', route.route),
              ),
            );
          },
        );
      }
    }
  });
}
