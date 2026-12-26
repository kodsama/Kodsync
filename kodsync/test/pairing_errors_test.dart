import 'dart:async';
import 'dart:typed_data';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show kOfferRepostEvery;
import 'package:kodsync/src/tls/identity.dart' show TlsIdentity;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';
import 'support/admit.dart';

OfferPreview _with(OfferPreview p, Compatibility c) => OfferPreview(
  hello: p.hello,
  helloBlob: p.helloBlob,
  keys: p.keys,
  currentPoolKeyword: p.currentPoolKeyword,
  currentPoolIsThisPool: p.currentPoolIsThisPool,
  compatibility: c,
);

http.Response _err(
  int status,
  String code, [
  Map<String, Object?> extra = const {},
]) => http.Response(
  '{"error":{"code":"$code","message":"$code"${extra.entries.map((e) => ',"${e.key}":${e.value}').join()}}}',
  status,
  headers: {'content-type': 'application/json'},
);

void main() {
  late FakeServer server;
  late Env env;
  late TestDevice a;
  late TestDevice b;
  late OfferPreview preview;
  late JoinOffer offer;

  setUp(() async {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
    a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    b = await TestDevice.create(env, 'B');
    offer = await b.sync.openOffer(adapter: b.adapter);
    preview = await a.sync.readOffer(offer.qrText);
  });

  group('approveOffer refuses before touching the server', () {
    Future<void> refused(Compatibility c, Matcher m) async {
      await expectLater(a.sync.approveOffer(_with(preview, c)), throwsA(m));
      expect(server.offers[offer.offerId]!.files['welcome'], isNull);
    }

    test(
      'alreadyMember',
      () => refused(Compatibility.alreadyMember, isA<AlreadyInPoolException>()),
    );
    test(
      'deviceTooOld',
      () => refused(
        Compatibility.deviceTooOld,
        isA<IncompatibleProtocolException>(),
      ),
    );
    test(
      'deviceTooNew',
      () => refused(
        Compatibility.deviceTooNew,
        isA<IncompatibleProtocolException>(),
      ),
    );
    test(
      'differentServer',
      () => refused(Compatibility.differentServer, isA<InvalidCodeException>()),
    );
    test(
      'appMismatch',
      () => refused(Compatibility.appMismatch, isA<InvalidCodeException>()),
    );
  });

  test('cancelling a direct offer stops its repost wait, so no timer '
      'outlives the offer screen', () async {
    final dir = Directory.systemTemp.createTempSync('kodsync-pair-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final joiner = await TestDevice.create(
      env,
      'J',
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
      peerHosts: const ['127.0.0.1'],
    );
    final reposts = <Timer>[];
    await runZoned(
      () async {
        final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
        // The first post runs apart from openOffer; let it reach the wait.
        while (reposts.isEmpty) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        await joiner.sync.cancelOffer(offer);
      },
      zoneSpecification: ZoneSpecification(
        createTimer: (self, parent, zone, duration, f) {
          final timer = parent.createTimer(zone, duration, f);
          if (duration == kOfferRepostEvery) reposts.add(timer);
          return timer;
        },
      ),
    );
    await Future<void>.delayed(Duration.zero);
    expect(reposts.where((t) => t.isActive), isEmpty);
  });

  test('a server that fails to list the new device\'s addresses leaves the '
      'member with the unreachable device, not a server error', () async {
    final dir = Directory.systemTemp.createTempSync('kodsync-pair-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final joiner = await TestDevice.create(
      env,
      'J',
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
      peerHosts: const ['127.0.0.1'],
    );
    final peerOffer = await joiner.sync.openOffer(adapter: joiner.adapter);
    // Point the QR's endpoint at a port nothing listens on, so the dial fails
    // and the posted addresses are the only route left.
    final endpoint = RegExp('e=[^&]+').firstMatch(peerOffer.qrText)!.group(0)!;
    final unreachable = peerOffer.qrText.replaceFirst(
      endpoint,
      'e=127.0.0.1%3A1',
    );
    server.intercept = (r) =>
        r.method == 'GET' && r.url.path.startsWith('/v1/rendezvous/')
        ? _err(500, 'internal')
        : null;
    final memberDir = Directory.systemTemp.createTempSync('kodsync-pair-');
    addTearDown(() => memberDir.deleteSync(recursive: true));
    final member = await TestDevice.create(
      env,
      'M',
      deviceFolder: FolderMode(
        store: DirectoryStore(memberDir.path),
        archive: MemoryFeedArchive(),
      ),
    );
    await member.sync.createPool(routes: const [PoolRoute.peers()]);
    // The rendezvous only helps find the device; the person needs to hear
    // that the device is out of reach, whatever the server said.
    await expectLater(
      member.sync.readOffer(unreachable),
      throwsA(isA<DeviceUnreachableException>()),
    );
    await joiner.sync.cancelOffer(peerOffer);
  });

  test('ending a peer offer frees its TLS identity', () async {
    final dir = Directory.systemTemp.createTempSync('kodsync-pair-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final joiner = await TestDevice.create(
      env,
      'J',
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
      peerHosts: const ['127.0.0.1'],
    );
    final before = TlsIdentity.openCount;
    final cancelled = await joiner.sync.openOffer(adapter: joiner.adapter);
    expect(TlsIdentity.openCount, before + 1);
    await joiner.sync.cancelOffer(cancelled);
    expect(TlsIdentity.openCount, before);
    await joiner.sync.openOffer(adapter: joiner.adapter);
    await joiner.sync.close();
    expect(TlsIdentity.openCount, before);
  });

  test('approving the same preview again is a retry; a fresh read finds the '
      'offer taken', () async {
    await a.sync.approveOffer(preview);
    await a.sync.approveOffer(preview);
    await expectLater(
      a.sync.readOffer(offer.qrText),
      throwsA(isA<OfferTakenException>()),
    );
  });

  test('approving a cancelled offer reports it expired', () async {
    await b.sync.cancelOffer(offer);
    await expectLater(
      a.sync.approveOffer(preview),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test('an active device that lost its keys is welcomed again, naming the '
      'chain head, with no new admission', () async {
    final member = await TestDevice.create(env, 'M');
    final o = await member.sync.openOffer(adapter: member.adapter);
    final p = await a.sync.readOffer(o.qrText);
    final approval = await a.sync.approveOffer(p);
    final (welcome, digits) = await admitOffer(
      a.sync,
      approval,
      member.sync,
      o,
    );
    await member.sync.acceptWelcome(
      welcome!,
      digits: digits,
      adapter: member.adapter,
    );
    final again = await member.sync.openOffer(adapter: member.adapter);
    final p2 = await a.sync.readOffer(again.qrText);
    final approval2 = await a.sync.approveOffer(_with(p2, Compatibility.ok));
    final (rewelcome, _) = await admitOffer(
      a.sync,
      approval2,
      member.sync,
      again,
    );
    expect(rewelcome, isNotNull);
    expect(rewelcome!.welcome.chainSeq, welcome.welcome.chainSeq);
    expect(rewelcome.welcome.chainHash, welcome.welcome.chainHash);
    expect((await a.sync.status()).members, hasLength(2));
  });

  group('readOffer', () {
    test('a hello sealed for another offer is an invalid code', () async {
      final other = await TestDevice.create(env, 'C');
      final o2 = await other.sync.openOffer(adapter: other.adapter);
      server.offers[offer.offerId]!.files['hello'] =
          server.offers[o2.offerId]!.files['hello']!;
      await expectLater(
        a.sync.readOffer(offer.qrText),
        throwsA(isA<InvalidCodeException>()),
      );
    });

    test('a malformed hello is an invalid code', () async {
      server.offers[offer.offerId]!.files['hello'] = Uint8List(3);
      await expectLater(
        a.sync.readOffer(offer.qrText),
        throwsA(isA<InvalidCodeException>()),
      );
    });
  });

  test(
    'waitForWelcome returns null when the server dropped the offer',
    () async {
      server.offers.remove(offer.offerId);
      expect(await b.sync.waitForWelcome(offer), isNull);
    },
  );

  test('confirmationDigits reports expiry when the offer is gone', () async {
    final approval = await a.sync.approveOffer(preview);
    server.offers.remove(offer.offerId);
    await expectLater(
      a.sync.confirmationDigits(approval),
      throwsA(isA<OfferExpiredException>()),
    );
  });
}
