import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/folder_store.dart' show kMaxFileBytes;
import 'package:test/test.dart';

final _server = Uri.parse('https://kodsync.test');

http.Response _json(Object body, int status) => http.Response(
  jsonEncode(body),
  status,
  headers: {'content-type': 'application/json'},
);

void main() {
  test('an answer longer than the cap is refused while it arrives', () async {
    var sent = 0;
    final client = _StreamingClient(() async* {
      for (var i = 0; i <= kMaxAnswerBytes ~/ 1048576; i++) {
        sent++;
        yield Uint8List(1048576);
      }
    });
    await expectLater(
      SyncApi(_server, client: client).meta(),
      throwsA(
        isA<SyncApiException>()
            .having((e) => e.code, 'code', 'malformed_response')
            .having((e) => e.status, 'status', 200),
      ),
    );
    expect(sent, kMaxAnswerBytes ~/ 1048576 + 1);
  });

  test('a server message keeps no bidi control or C1 character', () async {
    final api = SyncApi(
      _server,
      client: MockClient(
        (_) async => _json({
          'error': {'code': 'x', 'message': 'a\u202eb\u0085c\u2066d'},
        }, 500),
      ),
    );
    await expectLater(
      api.meta(),
      throwsA(
        isA<SyncApiException>().having((e) => e.message, 'message', 'a b c d'),
      ),
    );
  });

  test(
    'a server message cut at the text cap leaves no lone surrogate',
    () async {
      final text = '${'a' * (kMaxServerText - 1)}\u{1F600}';
      final api = SyncApi(
        _server,
        client: MockClient(
          (_) async => _json({
            'error': {'code': 'x', 'message': text},
          }, 500),
        ),
      );
      await expectLater(
        api.meta(),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.message,
            'message',
            '${'a' * (kMaxServerText - 1)}...',
          ),
        ),
      );
    },
  );

  test('a file over the 8 MiB file cap is refused while it arrives', () async {
    final api = SyncApi(
      _server,
      client: MockClient(
        (_) async => http.Response.bytes(
          Uint8List(kMaxFileBytes + 1),
          200,
          headers: {'x-kodsync-written-ms': '1'},
        ),
      ),
    );
    await expectLater(
      api.getFile('pool', 'feeds/dev/0.seg', 't'),
      throwsA(
        isA<SyncApiException>().having(
          (e) => e.code,
          'code',
          'malformed_response',
        ),
      ),
    );
  });

  test('a server error code and message are cut to the text cap', () async {
    final long = 'x' * (kMaxServerText + 50);
    final api = SyncApi(
      _server,
      client: MockClient(
        (_) async => _json({
          'error': {'code': long, 'message': 'a\u0001b$long'},
        }, 500),
      ),
    );
    await expectLater(
      api.meta(),
      throwsA(
        isA<SyncApiException>()
            .having((e) => e.code, 'code', '${'x' * kMaxServerText}...')
            .having(
              (e) => e.message,
              'message',
              startsWith('a b${'x' * (kMaxServerText - 3)}...'),
            ),
      ),
    );
  });

  test('a kit answer that is not canonical base64 is malformed', () async {
    final api = SyncApi(
      _server,
      client: MockClient((_) async => _json({'package': 'a=='}, 200)),
    );
    await expectLater(
      api.getKit(Uint8List(4)),
      throwsA(
        isA<SyncApiException>()
            .having((e) => e.code, 'code', 'malformed_response')
            .having((e) => e.details['route'], 'route', 'GET /v1/kits/{kitId}'),
      ),
    );
  });

  test('a kit answer without a package is malformed', () async {
    final api = SyncApi(
      _server,
      client: MockClient((_) async => _json(<String, Object?>{}, 200)),
    );
    await expectLater(
      api.getKit(Uint8List(4)),
      throwsA(
        isA<SyncApiException>().having(
          (e) => e.code,
          'code',
          'malformed_response',
        ),
      ),
    );
  });

  test('folder routes are equal when their descriptors match deeply', () {
    FolderPoolRoute route(List<Object?> list) =>
        FolderPoolRoute({'kind': 'dir', 'paths': list});
    expect(route(['a', 'b']), route(['a', 'b']));
    expect(route(['a', 'b']), isNot(route(['a', 'c'])));
    expect(route(['a', 'b']), isNot(route(['a'])));
    expect(route(['a', 'b']).hashCode, route(['a', 'b']).hashCode);
  });

  test('errors print their status, code and message', () {
    expect(
      const SyncApiException(409, 'pool_exists', 'taken').toString(),
      'SyncApiException(409 pool_exists): taken',
    );
    expect(
      const PoolChange(PoolChangeKind.membership).toString(),
      'PoolChange(membership)',
    );
  });
}

class _StreamingClient extends http.BaseClient {
  _StreamingClient(this._chunks);

  final Stream<List<int>> Function() _chunks;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async =>
      http.StreamedResponse(_chunks(), 200, request: request);
}
