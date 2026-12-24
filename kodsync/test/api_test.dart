import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

http.Response _json(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json'},
);

void main() {
  final server = Uri.parse('https://sync.example.com');

  test('a throttled answer exposes its retry-after seconds', () async {
    final api = SyncApi(
      server,
      client: MockClient(
        (_) async => http.Response(
          jsonEncode({
            'error': {'code': 'rate_limited', 'message': 'slow down'},
          }),
          429,
          headers: {'retry-after': '30'},
        ),
      ),
    );
    await expectLater(
      api.meta(),
      throwsA(
        isA<SyncApiException>()
            .having((e) => e.status, 'status', 429)
            .having((e) => e.code, 'code', 'rate_limited')
            .having((e) => e.details['retryAfter'], 'retryAfter', 30),
      ),
    );
  });

  test('a server given with a trailing slash does not double it', () async {
    Uri? seen;
    final api = SyncApi(
      Uri.parse('https://sync.example.com/'),
      client: MockClient((r) async {
        seen = r.url;
        return _json({
          'server': 'x',
          'api': 1,
          'protocol': {'min': 1, 'max': 1, 'recommended': 1},
        });
      }),
    );
    await api.meta();
    expect(seen!.path, '/v1/meta');
  });

  test(
    'a pool or offer id with a slash stays one segment of the path',
    () async {
      final sent = <String>[];
      final api = SyncApi(
        server,
        client: MockClient((r) async {
          sent.add(r.url.toString());
          return http.Response('', 200, headers: {'x-kodsync-written-ms': '1'});
        }),
      );
      await api.getFile('p/q', 'feeds/dev/a/b.seg', 't');
      await api.getOfferFile('x/y', 'hello');
      expect(sent, [
        'https://sync.example.com/v1/pools/p%2Fq/files/feeds/dev/a/b.seg',
        'https://sync.example.com/v1/offers/x%2Fy/hello',
      ]);
    },
  );

  test(
    'a dot or empty segment is refused before any request is sent',
    () async {
      var calls = 0;
      final api = SyncApi(
        server,
        client: MockClient((_) async {
          calls++;
          return http.Response('', 200);
        }),
      );
      for (final path in ['feeds/dev/..', 'feeds/./x', 'feeds//x', '']) {
        await expectLater(
          api.deleteFile('pool', path, 't'),
          throwsA(isA<KodsyncException>()),
          reason: path,
        );
      }
      await expectLater(
        api.deleteOffer('..', 'owner'),
        throwsA(isA<KodsyncException>()),
      );
      expect(calls, 0);
    },
  );

  test('a written time must be digits: a sign is refused', () async {
    for (final written in ['-5', '+5', '5x', '']) {
      final api = SyncApi(
        server,
        client: MockClient(
          (_) async => http.Response(
            '',
            200,
            headers: {'x-kodsync-written-ms': written},
          ),
        ),
      );
      await expectLater(
        api.getFile('pool', 'feeds/dev/0.seg', 't'),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'malformed_answer',
          ),
        ),
        reason: written,
      );
    }
  });

  test('close releases a client the api created, not one it was given', () {
    SyncApi(server).close();
    final given = _TrackingClient();
    SyncApi(server, client: given).close();
    expect(given.closed, isFalse);
  });
}

class _TrackingClient extends http.BaseClient {
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      throw UnimplementedError();

  @override
  void close() => closed = true;
}
