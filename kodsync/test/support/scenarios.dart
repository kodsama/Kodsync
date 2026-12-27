import 'dart:async';
import 'dart:math';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/config.dart' show kRequestTimeout;
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/peer_socket_io.dart' show PeerListener;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import '../tls/support/tls_support.dart';
import 'admit.dart';
import 'memory_feed_archive.dart';

/// Recovers into a pool as an app does: the device opens the attempt, then
/// completes it once the fake server's clock has passed the recovery wait.
Future<PoolMembership> recoverPool(
  Kodsync sync, {
  required String poolId,
  required String words,
  required SyncAdapter adapter,
}) async {
  await sync.recover(poolId: poolId, words: words);
  return sync.completeRecovery(poolId: poolId, words: words, adapter: adapter);
}

class Env {
  Env(
    this.server, [
    this.client,
    this.realClock = false,
    this.advance,
    this.anchors,
  ]);

  final Uri server;
  final http.Client? client;

  /// Trust anchors for a local https server, such as a [TlsFront]'s.
  final List<String>? anchors;

  /// A real server stamps files with its own clock, so a recovery started in
  /// a test cannot pass the 72 hour wait; only the fake server's clock can.
  final bool realClock;

  /// Moves the fake server's clock, where the test has one.
  final void Function(Duration by)? advance;
}

/// Recovers as a device that lost the others does, once the wait passed on
/// the fake server's clock, or, on a [Env.realClock] server, checks that the
/// device refuses to finish before the wait and returns null.
Future<PoolMembership?> recoverOrRefuse(
  Env env,
  Kodsync sync, {
  required String poolId,
  required String words,
  required SyncAdapter adapter,
}) async {
  await sync.recover(poolId: poolId, words: words);
  if (!env.realClock) {
    // The wait is read on the server's clock, as the server stamps files.
    env.advance?.call(const Duration(hours: 73));
    return sync.completeRecovery(
      poolId: poolId,
      words: words,
      adapter: adapter,
    );
  }
  await expectLater(
    sync.completeRecovery(poolId: poolId, words: words, adapter: adapter),
    throwsA(
      isA<KodsyncException>().having(
        (e) => e.message,
        'message',
        contains('recovery wait has not passed'),
      ),
    ),
  );
  return null;
}

/// Waits no time but yields to the event loop, so a polling device never
/// starves the sockets and timers of the other device in the test.
Future<void> _noSleep(Duration _) => Future<void>.delayed(Duration.zero);

/// The pool body the app stored, read through the slot pointer as the app
/// reads it.
Future<Map<String, Object?>?> storedPool(SecretStore secrets) async {
  final pointer = await secrets.read('kodsync.notes.pool');
  if (pointer == null) return null;
  final slot = (jsonDecode(utf8.decode(pointer)) as Map)['slot'] as String;
  final body = await secrets.read('kodsync.notes.pool.$slot');
  return jsonDecode(utf8.decode(body!)) as Map<String, Object?>;
}

/// Removes the recovery kit from the stored pool body, as if it were lost.
Future<void> dropStoredKit(SecretStore secrets) async {
  final pointer = await secrets.read('kodsync.notes.pool');
  final slot = (jsonDecode(utf8.decode(pointer!)) as Map)['slot'] as String;
  final body = await storedPool(secrets);
  body!.remove('recovery');
  await secrets.write(
    'kodsync.notes.pool.$slot',
    Uint8List.fromList(utf8.encode(jsonEncode(body))),
  );
}

class TestDevice {
  TestDevice._(
    this.sync,
    this.adapter,
    this.secrets,
    this.deviceFolder,
    this.peerHosts,
  );

  final Kodsync sync;

  /// The addresses this device listens on, kept across a restart. Non-empty
  /// only for a device whose peers run on loopback in a test.
  final List<String> peerHosts;
  final MemoryAdapter adapter;
  final SecretStore secrets;

  /// The device's replica, kept across a restart.
  final FolderMode deviceFolder;

  static Future<TestDevice> create(
    Env env,
    String name, {
    String app = 'notes',
    Future<void> Function(Duration) sleep = _noSleep,
    DateTime Function()? clock,
    SecretStore? secrets,
    Random? random,
    FolderMode? deviceFolder,
    OpenFolder? openFolder,
    List<Map<String, Object?>> joinFolders = const [],
    List<String> peerHosts = const [],
    bool loopbackPeers = true,
    Future<PeerListener> Function(String? host, int port)? listen,
    Future<void> Function()? offerAdmitted,
    LocalDiscovery? localDiscovery,
    Duration requestTimeout = kRequestTimeout,
  }) async {
    final store = secrets ?? MemorySecretStore();
    // Every pool keeps a replica on the device.
    final replica =
        deviceFolder ??
        FolderMode(store: MemoryFolderStore(), archive: MemoryFeedArchive());
    final sync = Kodsync(
      config: SyncConfig(
        appId: app,
        server: env.server,
        client: '$app/2.3.1',
        platform: 'test',
        deviceName: name,
        openSslLibssl: openSslLibPath('ssl'),
        openSslLibcrypto: openSslLibPath('crypto'),
        trustAnchorsPem: env.anchors,
        requestTimeout: requestTimeout,
      ),
      secrets: store,
      httpClient: env.client,
      sleep: sleep,
      clock: clock,
      random: random,
      deviceFolder: replica,
      openFolder: openFolder,
      joinFolders: joinFolders,
      localDiscovery: localDiscovery,
      // No address by default, so a hosted test opens no listener; a direct
      // join names loopback.
      // Production names no test hosts, so a member's loopback endpoints are
      // refused; a test that wants them passes loopbackPeers.
      peerHosts: loopbackPeers ? () async => peerHosts : null,
      listen: listen,
      offerAdmitted: offerAdmitted,
    );
    await sync.open();
    final d = TestDevice._(sync, MemoryAdapter(), store, replica, peerHosts);
    d.adapter.deviceId = sync.device.id;
    return d;
  }

  /// A fresh app instance on the same storage, as after a restart.
  Future<TestDevice> restart(Env env) async {
    final again = Kodsync(
      config: SyncConfig(
        appId: 'notes',
        server: env.server,
        client: 'notes/2.3.1',
        platform: 'test',
        deviceName: 'restarted',
        trustAnchorsPem: env.anchors,
      ),
      secrets: secrets,
      httpClient: env.client,
      sleep: (_) async {},
      deviceFolder: deviceFolder,
      peerHosts: () async => peerHosts,
    );
    await again.open();
    final d = TestDevice._(again, adapter, secrets, deviceFolder, peerHosts);
    return d;
  }

  /// Runs the whole offer dance: [member] approves this device's offer.
  Future<IncomingWelcome> joinThrough(
    TestDevice member, {
    bool deleteOldPoolIfLast = false,
  }) async {
    final offer = await sync.openOffer(adapter: adapter);
    final preview = await member.sync.readOffer(offer.qrText);
    expect(preview.compatibility, Compatibility.ok);
    final approval = await member.sync.approveOffer(preview);
    final (welcome, digits) = await admitOffer(
      member.sync,
      approval,
      sync,
      offer,
    );
    expect(welcome, isNotNull);
    await sync.acceptWelcome(
      welcome!,
      digits: digits,
      adapter: adapter,
      deleteOldPoolIfLast: deleteOldPoolIfLast,
    );
    expect(await member.sync.waitForJoin(preview), isTrue);
    return welcome;
  }
}

/// The scenarios shared by the offline tests (against a fake server) and the
/// e2e tests (against the real one).
void defineScenarios(Future<Env> Function() makeEnv) {
  late Env env;
  setUp(() async => env = await makeEnv());

  test('serverMeta reads the server before any pool exists', () async {
    final a = await TestDevice.create(env, 'A');
    final meta = await a.sync.serverMeta(env.server);
    expect(meta.server, 'kodsync');
    expect(meta.protocolMin, lessThanOrEqualTo(kProtocolVersion));
    expect(meta.protocolMax, greaterThanOrEqualTo(kProtocolVersion));
    expect(a.sync.pool, isNull);
  });

  test('a device is in no pool until it creates one', () async {
    final a = await TestDevice.create(env, 'A');
    expect(a.sync.pool, isNull);
    expect(a.sync.device.id, hasLength(22));
    final kit = await a.sync.createPool();
    expect(kit.words, hasLength(24));
    expect(kit.poolId, matches(RegExp(r'^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$')));
    expect(kit.keyword.split(' '), hasLength(2));
    expect(a.sync.pool!.keyword, kit.keyword);
    await expectLater(
      a.sync.createPool(),
      throwsA(isA<AlreadyInPoolException>()),
    );
    final restarted = await a.restart(env);
    expect(restarted.sync.pool!.poolId, a.sync.pool!.poolId);
    expect(restarted.sync.device.id, a.sync.device.id);
    final status = await a.sync.status();
    expect(status.members.single.verified, isTrue);
    expect(status.members.single.isThisDevice, isTrue);
    expect(status.members.single.name, 'A');
  });

  test(
    'B with its own pool joins A by offer, A data arrives, B data is wiped',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      a.adapter
        ..put('notes', 'n1', 'alpha', modifiedMs: 1000)
        ..put('notes', 'n2', 'beta', modifiedMs: 1000);
      final report = await a.sync.sync(a.adapter);
      expect(report.pushed, 2);

      final b = await TestDevice.create(env, 'B');
      await b.sync.createPool();
      final oldKeyword = b.sync.pool!.keyword;
      b.adapter.put('notes', 'mine', 'b data', modifiedMs: 5);
      await b.sync.sync(b.adapter);

      final offer = await b.sync.openOffer(adapter: b.adapter);
      expect(offer.qrText, startsWith('kodsync:offer?v=3&app=notes&s='));
      final preview = await a.sync.readOffer(offer.qrText);
      expect(preview.name, 'B');
      expect(preview.platform, 'test');
      expect(preview.hasData, isTrue);
      expect(preview.currentPoolKeyword, oldKeyword);
      expect(preview.currentPoolIsThisPool, isFalse);
      expect(preview.compatibility, Compatibility.ok);
      final approval = await a.sync.approveOffer(preview);

      final (welcome, digits) = await admitOffer(
        a.sync,
        approval,
        b.sync,
        offer,
      );
      expect(welcome!.keyword, a.sync.pool!.keyword);
      expect(welcome.replacesPoolKeyword, oldKeyword);
      expect(welcome.invitedByName, 'A');
      expect(welcome.compatibility, Compatibility.ok);
      expect(welcome.digits, digits);
      await b.sync.acceptWelcome(
        welcome,
        digits: digits,
        adapter: b.adapter,
        deleteOldPoolIfLast: true,
      );
      expect(await a.sync.waitForJoin(preview), isTrue);

      expect(b.sync.pool!.keyword, a.sync.pool!.keyword);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
      expect(b.adapter.wipes, 1);
      expect(b.adapter.text('notes', 'mine'), isNull);
      expect(b.adapter.text('notes', 'n1'), 'alpha');
      expect(b.adapter.text('notes', 'n2'), 'beta');

      await a.sync.sync(a.adapter);
      final status = await a.sync.status();
      expect(status.members, hasLength(2));
      expect(status.members.every((m) => m.verified), isTrue);
      expect(status.members.map((m) => m.name), containsAll(['A', 'B']));
    },
  );

  test('a typed offer code is refused: only the QR code joins', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final preview = await a.sync.readOffer(offer.qrText);
    expect(preview.deviceId, b.sync.device.id);
    expect(preview.currentPoolKeyword, isNull);
    expect(preview.hasData, isFalse);
    await expectLater(
      a.sync.readOffer('ABCDE-FGHJK-MNPQR-STVWX'),
      throwsA(isA<InvalidCodeException>()),
    );
    await b.sync.cancelOffer(offer);
    await expectLater(
      a.sync.readOffer(offer.qrText),
      throwsA(isA<OfferExpiredException>()),
    );
    await expectLater(
      a.sync.readOffer('not a code'),
      throwsA(isA<InvalidCodeException>()),
    );
  });

  test(
    'a welcome is refused unless the digits match what was confirmed',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final (welcome, digits) = await admitOffer(
        a.sync,
        approval,
        b.sync,
        offer,
      );
      expect(welcome!.digits, digits);
      expect(digits, matches(RegExp(r'^[0-9]{3} [0-9]{3}$')));
      await expectLater(
        b.sync.acceptWelcome(welcome, digits: '000 000', adapter: b.adapter),
        throwsA(isA<DigitsMismatchException>()),
      );
      expect(b.sync.pool, isNull);
    },
  );

  test('a second try at an offer is refused after a digit mismatch', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final approval = await a.sync.approveOffer(
      await a.sync.readOffer(offer.qrText),
    );
    final (welcome, digits) = await admitOffer(a.sync, approval, b.sync, offer);
    await expectLater(
      b.sync.acceptWelcome(welcome!, digits: '000 000', adapter: b.adapter),
      throwsA(isA<DigitsMismatchException>()),
    );
    await expectLater(
      b.sync.acceptWelcome(welcome, digits: digits, adapter: b.adapter),
      throwsA(isA<DigitsMismatchException>()),
      reason: 'six digits give about 20 bits, so one guess per offer',
    );
    expect(b.sync.pool, isNull);
  });

  test('an offer for a device already in the pool is reported', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final preview = await a.sync.readOffer(offer.qrText);
    expect(preview.compatibility, Compatibility.alreadyMember);
    expect(preview.currentPoolIsThisPool, isTrue);
    await expectLater(
      a.sync.approveOffer(preview),
      throwsA(isA<AlreadyInPoolException>()),
    );
  });

  test('a device replaces its keys and the pool carries on', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    final before = a.sync.device.signPub;

    await a.sync.rotateDeviceKeys();
    expect(a.sync.device.signPub, isNot(before));

    // The rekey leaves the pool due, and the first active member to sync with
    // the kit rotates it, so the old key reads nothing written after the switch.
    final rb = await b.sync.sync(b.adapter);
    final ra = await a.sync.sync(a.adapter);
    expect(
      rb.rotated || ra.rotated,
      isTrue,
      reason: 'one member rotates the due pool',
    );
    expect(a.sync.pool!.currentEpoch, 2);
    expect(b.sync.pool!.currentEpoch, 2);
    await b.sync.sync(b.adapter);
    expect((await b.sync.status()).members.every((m) => m.verified), isTrue);

    a.adapter.put('notes', 'k', 'after the switch', modifiedMs: 5);
    await a.sync.sync(a.adapter);
    await b.sync.sync(b.adapter);
    expect(b.adapter.text('notes', 'k'), 'after the switch');
  });

  test('a member makes a new recovery kit live, and the old words stop '
      'working', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    final old = (await a.sync.newRecoveryKit()).wordsText;
    await a.sync.confirmRecoveryKit();
    final fresh = await b.sync.newRecoveryKit();
    await b.sync.confirmRecoveryKit();
    expect(await b.sync.checkRecoveryWords(fresh.wordsText), isTrue);
    expect(await b.sync.checkRecoveryWords(old), isFalse);
  });

  test(
    'a crash after the server took new keys is settled at sign-in',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      const key = 'kodsync.notes.device';
      final before =
          jsonDecode(utf8.decode((await a.secrets.read(key))!)) as Map;
      await a.sync.rotateDeviceKeys();
      final after =
          jsonDecode(utf8.decode((await a.secrets.read(key))!)) as Map;
      // Storage as if the app died after the server switched, before it did.
      await a.secrets.write(
        key,
        utf8.encode(
          jsonEncode({
            ...before,
            'next': {
              'signSeed': after['signSeed'],
              'kemSeed': after['kemSeed'],
            },
          }),
        ),
      );
      final again = await a.restart(env);
      again.adapter.put('notes', 'n', 'still syncing', modifiedMs: 1);
      expect((await again.sync.sync(again.adapter)).pushed, 1);
      final stored =
          jsonDecode(utf8.decode((await a.secrets.read(key))!)) as Map;
      expect(stored['signSeed'], after['signSeed']);
      expect(stored.containsKey('next'), isFalse);
    },
  );

  test('edits on both devices conflict and last writer wins', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'start', modifiedMs: 1000);
    await a.sync.sync(a.adapter);
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    expect(b.adapter.text('notes', 'n1'), 'start');

    a.adapter.put('notes', 'n1', 'from A', modifiedMs: 2000);
    b.adapter.put('notes', 'n1', 'from B', modifiedMs: 3000);
    expect((await a.sync.sync(a.adapter)).pushed, 1);
    final rb = await b.sync.sync(b.adapter);
    expect(rb.conflicts, 1);
    expect(rb.pushed, 1);
    expect(b.adapter.text('notes', 'n1'), 'from B');
    final ra = await a.sync.sync(a.adapter);
    expect(ra.pulled, 1);
    expect(a.adapter.text('notes', 'n1'), 'from B');

    // The older edit loses and the remote value replaces it.
    a.adapter.put('notes', 'n1', 'old A', modifiedMs: 100);
    b.adapter.put('notes', 'n1', 'new B', modifiedMs: 4000);
    await b.sync.sync(b.adapter);
    final lose = await a.sync.sync(a.adapter);
    expect(lose.conflicts, 1);
    expect(a.adapter.text('notes', 'n1'), 'new B');
    expect((await a.adapter.pendingChanges(limit: 10)), isEmpty);
  });

  test('a merged resolution is stored and pushed', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'start', modifiedMs: 1000);
    await a.sync.sync(a.adapter);
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    b.adapter.resolver = (l, r) => Merged(
      Uint8List.fromList(
        '${String.fromCharCodes(l.body!)}+${String.fromCharCodes(r.body!)}'
            .codeUnits,
      ),
    );
    a.adapter.put('notes', 'n1', 'A', modifiedMs: 2000);
    b.adapter.put('notes', 'n1', 'B', modifiedMs: 3000);
    await a.sync.sync(a.adapter);
    await b.sync.sync(b.adapter);
    expect(b.adapter.text('notes', 'n1'), 'B+A');
    await a.sync.sync(a.adapter);
    expect(a.adapter.text('notes', 'n1'), 'B+A');
  });

  test('deletes travel as tombstones', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'x', modifiedMs: 1);
    await a.sync.sync(a.adapter);
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    expect(b.adapter.text('notes', 'n1'), 'x');
    a.adapter.remove('notes', 'n1', modifiedMs: 2);
    await a.sync.sync(a.adapter);
    await b.sync.sync(b.adapter);
    expect(b.adapter.text('notes', 'n1'), isNull);
    expect(b.adapter.rows, isEmpty);
  });

  test('removing B rotates the key at once; B learns it left', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'before', modifiedMs: 1);
    await a.sync.sync(a.adapter);
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    await a.sync.sync(a.adapter);
    expect(a.sync.pool!.currentEpoch, 1);

    final wipesBefore = b.adapter.wipes;
    await a.sync.removeDevice(b.sync.device.id);
    final status = await a.sync.status();
    expect(status.rotationDue, isFalse, reason: 'the removal rotated');
    expect(status.members.where((m) => m.status != 'removed'), hasLength(1));
    expect(a.sync.pool!.currentEpoch, 2);

    final report = await a.sync.sync(a.adapter);
    expect(report.rotated, isFalse);
    a.adapter.put('notes', 'n2', 'after', modifiedMs: 9);
    await a.sync.sync(a.adapter);

    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<DeviceRemovedException>()),
    );
    expect(b.sync.pool, isNull);
    expect(await b.secrets.read('kodsync.notes.pool'), isNull);
    expect(b.adapter.wipes, wipesBefore);
    await expectLater(
      b.sync.sync(b.adapter),
      throwsA(isA<NotInPoolException>()),
    );
  });

  test(
    'a second member joins after a rotation and reads both epochs',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      a.adapter.put('notes', 'n1', 'epoch one', modifiedMs: 1);
      await a.sync.sync(a.adapter);
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.removeDevice(b.sync.device.id);
      await a.sync.sync(a.adapter);
      a.adapter.put('notes', 'n2', 'epoch two', modifiedMs: 2);
      await a.sync.sync(a.adapter);
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      expect(c.sync.pool!.currentEpoch, 2);
      expect(c.adapter.text('notes', 'n1'), 'epoch one');
      expect(c.adapter.text('notes', 'n2'), 'epoch two');
    },
  );

  test('recovery words restore everything on a fresh device', () async {
    final a = await TestDevice.create(env, 'A');
    final kit = await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'one', modifiedMs: 1);
    await a.sync.sync(a.adapter);
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    await a.sync.removeDevice(b.sync.device.id);
    await a.sync.sync(a.adapter);
    a.adapter.put('notes', 'n2', 'two', modifiedMs: 2);
    await a.sync.sync(a.adapter);

    final c = await TestDevice.create(env, 'C');
    c.adapter.put('notes', 'stale', 'local', modifiedMs: 1);
    await expectLater(
      recoverPool(
        c.sync,
        poolId: kit.poolId,
        words: '${List.filled(23, 'abandon').join(' ')} art',
        adapter: c.adapter,
      ),
      throwsA(isA<InvalidCodeException>()),
    );
    final membership = await recoverOrRefuse(
      env,
      c.sync,
      poolId: kit.poolId.toLowerCase(),
      words: kit.wordsText.toUpperCase(),
      adapter: c.adapter,
    );
    if (membership == null) return;
    expect(membership.keyword, kit.keyword);
    expect(membership.currentEpoch, 2);
    await c.sync.sync(c.adapter);
    expect(c.adapter.text('notes', 'n1'), 'one');
    expect(c.adapter.text('notes', 'n2'), 'two');
    expect(c.adapter.text('notes', 'stale'), isNull);
    final status = await c.sync.status();
    expect(
      status.members
          .where((m) => m.status != 'removed')
          .every((m) => m.verified),
      isTrue,
    );
  });

  test('a new recovery kit replaces the old one', () async {
    final a = await TestDevice.create(env, 'A');
    final first = await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'one', modifiedMs: 1);
    await a.sync.sync(a.adapter);
    final second = await a.sync.newRecoveryKit();
    await a.sync.confirmRecoveryKit();
    expect(second.wordsText, isNot(first.wordsText));
    expect(second.keyword, first.keyword);
    final c = await TestDevice.create(env, 'C');
    await expectLater(
      recoverPool(
        c.sync,
        poolId: first.poolId,
        words: first.wordsText,
        adapter: c.adapter,
      ),
      throwsA(isA<WrongRecoveryWordsException>()),
    );
    final membership = await recoverOrRefuse(
      env,
      c.sync,
      poolId: second.poolId,
      words: second.wordsText,
      adapter: c.adapter,
    );
    if (membership == null) return;
    await c.sync.sync(c.adapter);
    expect(c.adapter.text('notes', 'n1'), 'one');
  });

  test('an offer answered twice raises OfferTakenException', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final first = await a.sync.readOffer(offer.qrText);
    final second = await a.sync.readOffer(offer.qrText);
    final approval = await a.sync.approveOffer(first);
    await expectLater(
      a.sync.approveOffer(second),
      throwsA(isA<OfferTakenException>()),
    );
    await expectLater(
      a.sync.readOffer(offer.qrText),
      throwsA(isA<OfferTakenException>()),
    );
    // The device is still a valid member: the failed approval did not erase it.
    final (welcome, digits) = await admitOffer(a.sync, approval, b.sync, offer);
    await b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter);
    await b.sync.sync(b.adapter);
    expect((await b.sync.status()).members.every((m) => m.verified), isTrue);
  });

  test('waitForWelcome returns null when cancelled', () async {
    final b = await TestDevice.create(env, 'B');
    final offer = await b.sync.openOffer(adapter: b.adapter);
    var polls = 0;
    final r = await b.sync.waitForWelcome(offer, cancelled: () => ++polls > 3);
    expect(r, isNull);
  });

  test('leaving a pool wipes local data and tombstones the member', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    a.adapter.put('notes', 'n1', 'x', modifiedMs: 1);
    await a.sync.sync(a.adapter);
    await b.sync.sync(b.adapter);
    await b.sync.leavePool(adapter: b.adapter);
    expect(b.sync.pool, isNull);
    expect(b.adapter.rows, isEmpty);
    final status = await a.sync.status();
    expect(status.members.where((m) => m.status != 'removed'), hasLength(1));
    expect(status.rotationDue, isTrue);
    expect((await a.sync.sync(a.adapter)).rotated, isTrue);
  });

  test('deleting the pool forgets it but keeps local data', () async {
    final a = await TestDevice.create(env, 'A');
    final kit = await a.sync.createPool();
    a.adapter.put('notes', 'n1', 'x', modifiedMs: 1);
    await a.sync.sync(a.adapter);
    await a.sync.deletePool();
    expect(a.sync.pool, isNull);
    expect(a.adapter.text('notes', 'n1'), 'x');
    final c = await TestDevice.create(env, 'C');
    await expectLater(
      recoverPool(
        c.sync,
        poolId: kit.poolId,
        words: kit.wordsText,
        adapter: c.adapter,
      ),
      // The delete keeps the chain it extends, kit package included, but a
      // deleted pool stores nothing new, so the recovery's start is refused.
      throwsA(
        isA<RouteUnavailableException>().having(
          (e) => e.code,
          'code',
          'pool_deleted',
        ),
      ),
    );
  });

  test('large pushes and pulls page through 200 and 500 records', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    for (var i = 0; i < 450; i++) {
      a.adapter.put('rows', 'r$i', 'value $i', modifiedMs: i + 1);
    }
    final report = await a.sync.sync(a.adapter);
    expect(report.pushed, 450);
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    expect(b.adapter.live, hasLength(450));
  });

  test(
    'a member that did not create the pool makes a kit and deletes it',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);

      await b.sync.newRecoveryKit();
      await b.sync.confirmRecoveryKit();
      await b.sync.deletePool();
      expect(b.sync.pool, isNull);
    },
  );

  test('the creator leaves while others remain, and the last device may leave '
      'alone', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);

    final aId = a.sync.device.id;
    await a.sync.leavePool(adapter: a.adapter);
    expect(a.sync.pool, isNull);
    await b.sync.sync(b.adapter);
    final left = (await b.sync.status()).members.singleWhere(
      (m) => m.id == aId,
    );
    expect(left.status, 'removed');

    final c = await TestDevice.create(env, 'C');
    await c.sync.createPool();
    await c.sync.leavePool(adapter: c.adapter);
    expect(c.sync.pool, isNull);
  });

  // Every device verifies every entry it reads, and each post-quantum signature
  // takes tens of milliseconds to check, so this runs longer than the default.
  test(
    'a chain longer than one page still takes a write',
    timeout: const Timeout(Duration(minutes: 12)),
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      // Genesis, two adds and 50 kit replacements: 53 entries, more than one page
      // holds. The devices take turns, so no single one makes them all.
      var maker = a;
      var other = b;
      for (var i = 0; i < 50; i++) {
        await maker.sync.newRecoveryKit();
        await maker.sync.confirmRecoveryKit();
        (maker, other) = (other, maker);
      }
      await other.sync.removeDevice(c.sync.device.id);
      final members = (await other.sync.status()).members;
      expect(
        members.singleWhere((m) => m.id == c.sync.device.id).status,
        'removed',
      );
    },
  );

  test('a blob round-trips as bytes and as a stream, then deletes', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final data = Uint8List.fromList([
      for (var i = 0; i < kBlobChunkBytes + 1000; i++) (i * 31) & 0xff,
    ]);
    final ref = await a.sync.putBlob(data);
    expect(ref.chunks, 2);
    expect(ref.length, data.length);
    expect(await a.sync.getBlob(ref), data);

    // The reference travels inside a record body as JSON.
    final carried = BlobRef.fromJson(
      jsonDecode(jsonEncode(ref.toJson())) as Map<String, Object?>,
    );
    expect(await a.sync.getBlob(carried), data);

    final streamed = await a.sync.putBlobStream(
      Stream.fromIterable([data.sublist(0, 999), data.sublist(999)]),
      length: data.length,
    );
    expect(await a.sync.getBlob(streamed), data);
    expect(await a.sync.getBlob(streamed), data);

    await a.sync.deleteBlob(ref);
    await expectLater(a.sync.getBlob(ref), throwsA(isA<IntegrityException>()));
  });

  test('a blob of another pool reads as missing here', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final ref = await a.sync.putBlob(Uint8List.fromList([1, 2, 3]));
    final b = await TestDevice.create(env, 'B');
    await b.sync.createPool();
    await expectLater(b.sync.getBlob(ref), throwsA(isA<IntegrityException>()));
  });
}

/// Pairs [b] into [a]'s pool over the QR text and the digits, as a join
/// that never names a mode: [b] offers on every route it has.
Future<void> pairDevices(TestDevice a, TestDevice b) async {
  final qr = Completer<String>();
  final shown = Completer<String>();
  final joined = b.sync.joinPool(
    adapter: b.adapter,
    showQr: (text) => qr.complete(text),
    confirmDigits: (_) => true,
  );
  final added = qr.future.then(
    (text) => a.sync.addDevice(
      text,
      confirmDigits: (d) {
        shown.complete(d);
        return true;
      },
    ),
  );
  expect(await added, isTrue);
  expect(await joined, isNotNull);
}
