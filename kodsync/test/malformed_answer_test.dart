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
  (route: 'GET /v1/pools/{poolId}', call: (a) => a.poolInfo('p', 't')),
  (route: 'GET /v1/pools/{poolId}/chain/head', call: (a) => a.chainHead('p')),
  (route: 'GET /v1/pools/{poolId}/chain', call: (a) => a.chain('p', 't')),
  (
    route: 'GET /v1/pools/{poolId}/records',
    call: (a) => a.pullRecords('p', 't', after: 0),
  ),
  (
    route: 'POST /v1/pools/{poolId}/records',
    call: (a) => a.pushRecords('p', 't', protocol: 1, records: const []),
  ),
  (
    route: 'GET /v1/pools/{poolId}/epoch-acks',
    call: (a) => a.epochAcks('p', 't'),
  ),
  (
    route: 'GET /v1/pools/{poolId}/wraps',
    call: (a) => a.wraps('p', 't', after: 0),
  ),
  (
    route: 'POST /v1/pools/{poolId}/epochs',
    call: (a) => a.postEpoch(
      'p',
      't',
      epoch: 1,
      wraps: const [],
      recoveryBoxPub: _bytes,
      chain: _bytes,
    ),
  ),
  (
    route: 'PUT /v1/offers/{offerId}',
    call: (a) => a.putOffer('o', app: 'a', hello: _bytes, owner: 'x'),
  ),
  (route: 'GET /v1/offers/{offerId}', call: (a) => a.getOffer('o')),
  (
    route: 'GET /v1/offers/{offerId}/welcome',
    call: (a) => a.getWelcome('o', 'x'),
  ),
  (
    route: 'GET /v1/pools/{poolId}/blobs/{blobId}',
    call: (a) => a.blobChunks('p', 't', blobId: 'b'),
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
