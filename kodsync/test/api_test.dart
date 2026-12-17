import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/errors.dart';
import 'package:test/test.dart';

http.Response _json(Object body, [int status = 200]) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json'},
);

const _notice = {
  'code': 'protocol_deprecated',
  'protocol': 1,
  'message': 'Protocol 1 ends soon.',
  'sunset': '2027-01-01',
};

void main() {
  final server = Uri.parse('https://sync.example.com');

  test('meta carries the server notices', () async {
    final api = SyncApi(
      server,
      client: MockClient(
        (_) async => _json({
          'server': 'x',
          'api': 1,
          'protocol': {'min': 1, 'max': 2, 'recommended': 2},
          'notices': [_notice],
        }),
      ),
    );
    final meta = await api.meta();
    expect(meta.notices, hasLength(1));
    expect(meta.notices.single.code, 'protocol_deprecated');
    expect(meta.notices.single.protocol, 1);
    expect(meta.notices.single.message, 'Protocol 1 ends soon.');
    expect(meta.notices.single.sunset, '2027-01-01');
  });

  test('pool info carries the server notices', () async {
    final key = b64u(Uint8List(32));
    final api = SyncApi(
      server,
      client: MockClient(
        (_) async => _json({
          'poolId': 'P',
          'app': 'notes',
          'protocol': 1,
          'currentEpoch': 1,
          'recordFloor': 1,
          'recordHead': 0,
          'rotationDue': false,
          'recordCount': 0,
          'bytes': 0,
          'recovery': {'signPub': key, 'boxPub': key, 'kdf': 1},
          'ownerId': 'o',
          'devices': <Object>[],
          'limits': {
            'poolBytes': 1,
            'poolRecords': 1,
            'poolDevices': 1,
            'recordBytes': 1,
            'batchRecords': 1,
          },
          'notices': [_notice],
        }),
      ),
    );
    final info = await api.poolInfo('P', 'token');
    expect(info.notices.map((n) => n.code), ['protocol_deprecated']);
    expect(info.notices.single.sunset, '2027-01-01');
  });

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
