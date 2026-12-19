import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/server_store.dart';
import 'package:test/test.dart';

final _server = Uri.parse('https://kodsync.test');

void main() {
  ServerStore store(
    Future<http.Response> Function(http.Request) handler, {
    Future<String> Function()? session,
  }) => ServerStore(
    SyncApi(_server, client: MockClient(handler)),
    'pool',
    session ?? () async => 'token',
  );

  test('a network failure leaves the route unavailable', () async {
    final s = store((_) async => throw const SocketException('down'));
    await expectLater(
      s.list('feeds'),
      throwsA(
        isA<RouteUnavailableException>().having(
          (e) => e.message,
          'message',
          contains('could not be reached'),
        ),
      ),
    );
  });

  test('a server refusal with a server-side status is not a file refusal', () {
    final s = store((_) async => http.Response('', 503));
    expect(s.list('feeds'), throwsA(isA<RouteUnavailableException>()));
  });

  test('a typed library error from the session passes through', () async {
    final s = store(
      (_) async => http.Response('', 200),
      session: () async => throw const IntegrityException('bad'),
    );
    await expectLater(s.list('feeds'), throwsA(isA<IntegrityException>()));
  });

  test('offer files never reach the pool routes of the server', () async {
    var calls = 0;
    final s = store((_) async {
      calls++;
      return http.Response('', 500);
    });
    expect(await s.list('offers'), isEmpty);
    await s.delete('offers/abc.answer');
    expect(calls, 0);
  });

  group('ServerMailbox', () {
    final mailbox = ServerMailbox(
      SyncApi(
        _server,
        client: MockClient((_) async => throw StateError('no request')),
      ),
    );

    test('lists nothing and has no modification time', () async {
      expect(await mailbox.list('offers'), isEmpty);
      expect(await mailbox.modifiedMs('offers/abc.hello'), isNull);
    });

    for (final path in ['feeds/abc.hello', 'x', 'offers/nodot', 'offers/.a']) {
      test('refuses $path as an offer file', () {
        expect(() => mailbox.read(path), throwsA(isA<ArgumentError>()));
        expect(
          () => mailbox.writeOnce(path, Uint8List(1)),
          throwsA(isA<ArgumentError>()),
        );
      });
    }
  });
}
