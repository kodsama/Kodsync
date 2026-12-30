import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/api.dart';
import 'package:kodsync/src/codec.dart' show b64u;
import 'package:kodsync/src/folder_store.dart'
    show FolderLimitException, kMaxListingEntries;
import 'package:kodsync/src/server_store.dart';
import 'package:test/test.dart';

final _server = Uri.parse('https://kodsync.test');

http.Response _listing(List<String> names) => http.Response(
  jsonEncode({'names': names}),
  200,
  headers: {'content-type': 'application/json'},
);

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

  test(
    'a path that could leave the pool folder never reaches the server',
    () async {
      var calls = 0;
      final s = store((_) async {
        calls++;
        return http.Response('', 200);
      });
      await expectLater(s.read('feeds/../x'), throwsA(isA<KodsyncException>()));
      await expectLater(
        s.writeOnce('feeds/./x', Uint8List(1)),
        throwsA(isA<KodsyncException>()),
      );
      await expectLater(s.delete('../x'), throwsA(isA<KodsyncException>()));
      await expectLater(s.modifiedMs('a//b'), throwsA(isA<KodsyncException>()));
      await expectLater(s.list('feeds/..'), throwsA(isA<KodsyncException>()));
      expect(calls, 0);
    },
  );

  test('a listing the server refuses as too large refuses that feed alone, '
      'not the route', () async {
    final s = store(
      (_) async => http.Response(
        jsonEncode({
          'error': {'code': 'listing_too_large', 'message': 'big'},
        }),
        413,
        headers: {'content-type': 'application/json'},
      ),
    );
    await expectLater(
      s.list('feeds/AAAAAAAAAAAAAAAAAAAAAA'),
      throwsA(isA<FolderLimitException>()),
    );
  });

  group('a route that cannot be reached', () {
    for (final error in [
      const PeerUnreachableException('no address for kodsync.test'),
      const TlsFailure('the handshake was refused'),
      const SocketException('connection refused'),
    ]) {
      test(
        '$error leaves the route unavailable, with it as the cause',
        () async {
          final s = store((_) async => throw error);
          await expectLater(
            s.list('feeds'),
            throwsA(
              isA<RouteUnavailableException>().having(
                (e) => e.cause,
                'cause',
                same(error),
              ),
            ),
          );
        },
      );
    }

    test('a transport failure while signing in is the route\'s too', () async {
      final s = store(
        (_) async => http.Response('', 200),
        session: () async =>
            throw const PeerUnreachableException('no address for kodsync.test'),
      );
      await expectLater(
        s.list('feeds'),
        throwsA(isA<RouteUnavailableException>()),
      );
    });

    test('a transport failure of a mailbox file is the route\'s too', () async {
      final mailbox = ServerMailbox(
        SyncApi(
          _server,
          client: MockClient(
            (_) async => throw const PeerUnreachableException('no address'),
          ),
        ),
      );
      await expectLater(
        mailbox.read('offers/abc.hello'),
        throwsA(isA<RouteUnavailableException>()),
      );
    });
  });

  test('a refusal of one file stays a SyncApiException', () async {
    final s = store(
      (_) async => http.Response(
        jsonEncode({
          'error': {'code': 'not_permitted', 'message': 'not your feed'},
        }),
        403,
      ),
    );
    await expectLater(
      s.writeOnce('feeds/dev/0.seg', Uint8List(1)),
      throwsA(
        isA<SyncApiException>().having((e) => e.code, 'code', 'not_permitted'),
      ),
    );
  });

  test('a listing keeps only names a folder can hold', () async {
    final s = store(
      (_) async => _listing(['ok', '..', '.', 'a/b', 'bad\nname']),
    );
    expect(await s.list('feeds'), ['ok']);
  });

  test('a listing over the entry cap is refused', () async {
    final names = [for (var i = 0; i <= kMaxListingEntries; i++) 'n$i'];
    final s = store((_) async => _listing(names));
    await expectLater(s.list('feeds'), throwsA(isA<FolderLimitException>()));
  });

  group('a device the server says was removed', () {
    Future<http.Response> removed(Object? removal) async => http.Response(
      jsonEncode({
        'error': {
          'code': 'device_removed',
          'message': 'This device was removed.',
          'removal': ?removal,
        },
      }),
      410,
    );

    test('claims the removal it carries', () async {
      final entry = Uint8List.fromList([1, 2, 3]);
      final s = store((_) => removed(b64u(entry)));
      await expectLater(
        s.list('feeds'),
        throwsA(isA<RemovalClaim>().having((e) => e.entry, 'entry', entry)),
      );
    });

    for (final removal in ['not base64url!', 42, null]) {
      test('a removal of $removal is claimed with no entry, and is never a '
          'raw decode error', () async {
        final s = store((_) => removed(removal));
        await expectLater(
          s.list('feeds'),
          throwsA(isA<RemovalClaim>().having((e) => e.entry, 'entry', isNull)),
        );
      });
    }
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
