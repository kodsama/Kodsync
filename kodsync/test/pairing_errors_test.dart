import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';
import 'support/admit.dart';

OfferPreview _with(OfferPreview p, Compatibility c) => OfferPreview(
  hello: p.hello,
  helloBlob: p.helloBlob,
  keys: p.keys,
  offerServer: p.offerServer,
  folder: false,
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

bool _isPostWelcome(http.Request r) =>
    r.method == 'PUT' &&
    RegExp(r'^/v1/pools/[^/]+/offers/[^/]+$').hasMatch(r.url.path);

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
      expect(server.offers[offer.offerId]!.welcome, isNull);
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
    await member.sync.createPool(mode: PoolMode.peer);
    // The rendezvous only helps find the device; the person needs to hear
    // that the device is out of reach, whatever the server said.
    await expectLater(
      member.sync.readOffer(unreachable),
      throwsA(isA<DeviceUnreachableException>()),
    );
    await joiner.sync.cancelOffer(peerOffer);
  });

  group('admitDevice maps server codes', () {
    /// Answers the offer and lets the new device reveal, so the digits exist
    /// and the welcome may be posted.
    Future<OfferApproval> confirmed() async {
      final approval = await a.sync.approveOffer(preview);
      var revealed = false;
      final waiting = b.sync.waitForWelcome(
        offer,
        cancelled: () => revealed,
        onDigits: (_) => revealed = true,
      );
      await a.sync.confirmationDigits(approval);
      await waiting;
      return approval;
    }

    Future<void> mapped(
      String code,
      Matcher m, [
      Map<String, Object?> extra = const {},
    ]) async {
      final approval = await confirmed();
      server.intercept = (r) =>
          _isPostWelcome(r) ? _err(409, code, extra) : null;
      await expectLater(a.sync.admitDevice(approval), throwsA(m));
      expect(server.offers[offer.offerId]!.welcome, isNull);
    }

    test(
      'offer_taken',
      () => mapped('offer_taken', isA<OfferTakenException>()),
    );
    test(
      'offer_gone',
      () => mapped('offer_gone', isA<OfferExpiredException>()),
    );
    test(
      'protocol_mismatch carries the pool protocol',
      () => mapped(
        'protocol_mismatch',
        isA<IncompatibleProtocolException>().having(
          (e) => e.poolProtocol,
          'poolProtocol',
          7,
        ),
        {'poolProtocol': 7},
      ),
    );
    test(
      'other codes pass through',
      () => mapped('boom', isA<SyncApiException>()),
    );

    test('one epoch_conflict is retried and then succeeds', () async {
      var posts = 0;
      final approval = await confirmed();
      server.intercept = (r) {
        if (!_isPostWelcome(r)) return null;
        return ++posts == 1
            ? _err(409, 'epoch_conflict', {'currentEpoch': 1})
            : null;
      };
      await a.sync.admitDevice(approval);
      expect(posts, 2);
      expect(server.offers[offer.offerId]!.welcome, isNotNull);
    });

    test('a second epoch_conflict is surfaced', () async {
      final approval = await confirmed();
      server.intercept = (r) => _isPostWelcome(r)
          ? _err(409, 'epoch_conflict', {'currentEpoch': 1})
          : null;
      await expectLater(
        a.sync.admitDevice(approval),
        throwsA(
          isA<SyncApiException>().having(
            (e) => e.code,
            'code',
            'epoch_conflict',
          ),
        ),
      );
    });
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

  test(
    'an active device re-offering is refused as already in the pool',
    () async {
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
      await expectLater(
        a.sync.approveOffer(_with(p, Compatibility.ok)),
        throwsA(isA<AlreadyInPoolException>()),
      );
    },
  );

  group('readOffer', () {
    test('a hello sealed for another offer is an invalid code', () async {
      final other = await TestDevice.create(env, 'C');
      final o2 = await other.sync.openOffer(adapter: other.adapter);
      final old = server.offers[offer.offerId]!;
      server.offers[offer.offerId] = FakeOffer(
        old.app,
        server.offers[o2.offerId]!.hello,
        old.owner,
      );
      await expectLater(
        a.sync.readOffer(offer.qrText),
        throwsA(isA<InvalidCodeException>()),
      );
    });

    test('a malformed hello is an invalid code', () async {
      final old = server.offers[offer.offerId]!;
      server.offers[offer.offerId] = FakeOffer(old.app, 'AAAA', old.owner);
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

  test('waitForJoin is false for a device the pool does not list', () async {
    expect(await a.sync.waitForJoin(preview), isFalse);
  });
}
