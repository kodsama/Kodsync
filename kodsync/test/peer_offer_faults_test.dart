import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart'
    show decodePeerVector, kInboundQueueMax, kOfferRepostEvery;
import 'package:kodsync/src/codec.dart' show b64u;
import 'package:kodsync/src/folder_pairing.dart' show helloPath, kInviteWindow;
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/tls/tls_session.dart'
    show TlsSession, pinFingerprint, sendOfferProof;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart' show TestClock;
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart' show channelOf;
import 'support/memory_feed_archive.dart';
import 'support/pool_layout.dart';

import 'package:kodsync/src/codes.dart';

DirectoryStore _store() {
  final dir = Directory.systemTemp.createTempSync('kodsync-offer-faults-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return DirectoryStore(dir.path);
}

FolderMode _folder(FolderStore store) =>
    FolderMode(store: store, archive: MemoryFeedArchive());

/// Runs [body] with the repost timer of an open offer shortened to ten
/// milliseconds, so a test sees several reposts without waiting a minute.
Future<T> _fastReposts<T>(Future<T> Function() body) => runZoned(
  body,
  zoneSpecification: ZoneSpecification(
    createTimer: (self, parent, zone, duration, f) => parent.createTimer(
      zone,
      duration == kOfferRepostEvery
          ? const Duration(milliseconds: 10)
          : duration,
      f,
    ),
  ),
);

void main() {
  late FakeServer fake;
  late Env env;
  late TestDevice a;
  late DirectoryStore storeA;

  setUp(() async {
    fake = FakeServer();
    env = Env(Uri.parse('https://sync.test'), fake.client);
    storeA = _store();
    a = await TestDevice.create(env, 'A', deviceFolder: _folder(storeA));
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
  });

  test('a seen vector that is not UTF-8 is a PeerException', () {
    expect(
      () => decodePeerVector(Uint8List.fromList([0xff, 0xfe])),
      throwsA(isA<PeerException>()),
    );
  });

  group('a new device offer', () {
    test(
      'whose rendezvous post fails still joins over the QR addresses',
      () async {
        final b = await TestDevice.create(
          env,
          'B',
          deviceFolder: _folder(_store()),
          peerHosts: ['127.0.0.1'],
        );
        var posts = 0;
        fake.intercept = (r) {
          if (r.method == 'PUT' && r.url.path.startsWith('/v1/rendezvous/')) {
            posts++;
            return http.Response('', 500);
          }
          return null;
        };
        await pairDevices(a, b);
        expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
        expect(posts, greaterThan(0));
      },
    );

    test('is re-posted while it is open', () async {
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _folder(_store()),
        peerHosts: ['127.0.0.1'],
      );
      final posts = <String>[];
      fake.intercept = (r) {
        if (r.method == 'PUT' && r.url.path.startsWith('/v1/rendezvous/')) {
          posts.add(r.url.path);
        }
        return null;
      };
      await _fastReposts(() async {
        final qr = Completer<String>();
        final shown = Completer<String>();
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: (text) => qr.complete(text),
          confirmDigits: (_) => true,
        );
        final text = await qr.future;
        final keys = await OfferKeys.fromSecret(
          'notes',
          parseQrText(text, expectedApp: 'notes').secret,
        );
        final topicPath = '/v1/rendezvous/${b64u(keys.peerTopic)}';
        final until = DateTime.now().add(const Duration(seconds: 20));
        while (posts.where((p) => p == topicPath).length < 2) {
          expect(
            DateTime.now().isBefore(until),
            isTrue,
            reason: 'the offer was not re-posted',
          );
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(
          await a.sync.addDevice(
            text,
            confirmDigits: (d) {
              shown.complete(d);
              return true;
            },
          ),
          isTrue,
        );
        expect(await joiner, isNotNull);
      });
    });

    test('keeps re-posting while the server cannot be reached', () async {
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _folder(_store()),
        peerHosts: ['127.0.0.1'],
      );
      var posts = 0;
      fake.intercept = (r) {
        if (r.method == 'PUT' && r.url.path.startsWith('/v1/rendezvous/')) {
          posts++;
          throw const PeerUnreachableException('no answer from the server');
        }
        return null;
      };
      await _fastReposts(() async {
        final qr = Completer<String>();
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: (text) => qr.complete(text),
          confirmDigits: (_) => true,
        );
        final text = await qr.future;
        final until = DateTime.now().add(const Duration(seconds: 20));
        while (posts < 3) {
          expect(
            DateTime.now().isBefore(until),
            isTrue,
            reason: 'an unreachable server stopped the reposts',
          );
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        expect(
          await a.sync.addDevice(text, confirmDigits: (_) => true),
          isTrue,
        );
        expect(await joiner, isNotNull);
      });
    });

    test('stops re-posting once its invite window has passed', () async {
      final clock = TestClock();
      final b = await TestDevice.create(
        env,
        'B',
        clock: clock.call,
        deviceFolder: _folder(_store()),
        peerHosts: ['127.0.0.1'],
      );
      var posts = 0;
      fake.intercept = (r) {
        if (r.method == 'PUT' && r.url.path.startsWith('/v1/rendezvous/')) {
          posts++;
        }
        return null;
      };
      await _fastReposts(() async {
        final qr = Completer<String>();
        final joiner = b.sync.joinPool(
          adapter: b.adapter,
          showQr: (text) => qr.complete(text),
          confirmDigits: (_) => true,
        );
        await qr.future;
        clock.ms += kInviteWindow.inMilliseconds + 1000;
        expect(await joiner, isNull);
        await Future<void>.delayed(const Duration(milliseconds: 100));
        final settled = posts;
        await Future<void>.delayed(const Duration(milliseconds: 200));
        expect(posts, settled);
        expect(settled, lessThanOrEqualTo(2));
      });
    });

    test('a connection that arrives after the invite window is closed, and '
        'the offer ends', () async {
      final clock = TestClock();
      // The joiner's poll parks on this gate once it has checked the clock, so
      // the offer cannot expire before the stray connection is handled.
      final gate = Completer<void>();
      final parked = Completer<void>();
      final b = await TestDevice.create(
        env,
        'B',
        clock: clock.call,
        sleep: (_) {
          if (!parked.isCompleted) parked.complete();
          return gate.future;
        },
        deviceFolder: _folder(_store()),
        peerHosts: ['127.0.0.1'],
      );
      final qr = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
      );
      final endpoint = parseQrText(
        await qr.future,
        expectedApp: 'notes',
      ).endpoints.single;
      await parked.future;
      clock.ms += kInviteWindow.inMilliseconds + 1000;
      final stray = await Socket.connect(
        '127.0.0.1',
        int.parse(endpoint.split(':').last),
      );
      await expectLater(stray.drain<void>(), completes);
      gate.complete();
      expect(await joiner, isNull);
    });

    test('an offer handshake beyond the queue cap is closed at once', () async {
      var cancel = false;
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _folder(_store()),
        peerHosts: ['127.0.0.1'],
      );
      final qr = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
        cancelled: () => cancel,
      );
      final endpoint = parseQrText(
        await qr.future,
        expectedApp: 'notes',
      ).endpoints.single;
      final port = int.parse(endpoint.split(':').last);
      // Silent sockets hold their handshakes open, so each one counts against
      // the queue until it is closed.
      final silent = [
        for (var i = 0; i < kInboundQueueMax; i++)
          await Socket.connect('127.0.0.1', port),
      ];
      addTearDown(() {
        for (final s in silent) {
          s.destroy();
        }
      });
      final extra = await Socket.connect('127.0.0.1', port);
      await expectLater(extra.drain<void>(), completes);
      cancel = true;
      expect(await joiner, isNull);
    });

    test('an offer handshake that completes after the offer is admitted is '
        'closed, not served', () async {
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: _folder(_store()),
        peerHosts: ['127.0.0.1'],
      );
      final qr = Completer<String>();
      final shown = Completer<String>();
      final joiner = b.sync.joinPool(
        adapter: b.adapter,
        showQr: (text) => qr.complete(text),
        confirmDigits: (_) => true,
      );
      final text = await qr.future;
      final parsed = parseQrText(text, expectedApp: 'notes');
      final port = int.parse(parsed.endpoints.single.split(':').last);
      final keys = await OfferKeys.fromSecret('notes', parsed.secret);
      // The TLS handshake finishes first; the offer proof waits until the first
      // session is admitted, so this handshake is still open when it is.
      final second = await Socket.connect('127.0.0.1', port);
      addTearDown(second.destroy);
      final tls = await TlsSession.connectPinned(
        channelOf(second),
        pin: pinFingerprint(parsed.fingerprint!),
        timeout: const Duration(seconds: 5),
      );
      expect(
        await a.sync.addDevice(
          text,
          confirmDigits: (d) {
            shown.complete(d);
            return true;
          },
        ),
        isTrue,
      );
      expect(await joiner, isNotNull);
      await sendOfferProof(tls, keys.secret);
      await expectLater(
        tls.read(1, const Duration(seconds: 5)),
        throwsA(isA<PeerException>()),
      );
    });
  });

  test('a member whose folder holds other bytes at the hello path closes '
      'the offer session', () async {
    final b = await TestDevice.create(
      env,
      'B',
      deviceFolder: _folder(_store()),
      peerHosts: ['127.0.0.1'],
    );
    final qr = Completer<String>();
    var cancel = false;
    final joiner = b.sync.joinPool(
      adapter: b.adapter,
      showQr: (text) => qr.complete(text),
      confirmDigits: (_) => true,
      cancelled: () => cancel,
    );
    final text = await qr.future;
    final keys = await OfferKeys.fromSecret(
      'notes',
      parseQrText(text, expectedApp: 'notes').secret,
    );
    await storeA.writeOnce(
      poolPath(a.sync.pool!.poolId, helloPath(keys.offerId)),
      Uint8List.fromList(utf8.encode('other bytes')),
    );
    await expectLater(
      a.sync.addDevice(text, confirmDigits: (_) => true),
      throwsA(isA<KodsyncException>()),
    );
    cancel = true;
    expect(await joiner, isNull);
  });
}
