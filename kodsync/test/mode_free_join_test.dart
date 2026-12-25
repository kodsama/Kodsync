import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/crypto.dart' show kAuthBytes, kKeyBytes;
import 'package:kodsync/src/folder_pairing.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/wrap.dart' show EpochKey;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/member_key.dart';

import 'support/admit.dart';
import 'support/folder_group.dart'
    show folderDescriptor, openTestFolder, storedPoolJson, writeStoredPoolJson;
import 'support/memory_feed_archive.dart';
import 'tls/support/tls_support.dart' show openSslLibPath;

/// Polling loops yield so the two devices and their sockets interleave.
Future<void> _yield(Duration _) => Future<void>.delayed(Duration.zero);

DirectoryStore _store() {
  final dir = Directory.systemTemp.createTempSync('kodsync-any-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return DirectoryStore(dir.path);
}

http.Response _err(int status, String code) => http.Response(
  '{"error":{"code":"$code","message":"$code"}}',
  status,
  headers: {'content-type': 'application/json'},
);

/// One app instance with every kind of storage an app can give, so it can be
/// in any pool. Nothing about a pool's mode is passed when it joins.
class _Device {
  _Device._(this.sync, this.adapter, this.secrets);

  final Kodsync sync;
  final MemoryAdapter adapter;
  final SecretStore secrets;

  static Future<_Device> create(
    FakeServer fake,
    String name, {
    bool deviceFolder = true,
    FolderStore? deviceStore,
    bool openFolder = true,
    bool directJoin = true,
    List<String> peerHosts = const ['127.0.0.1'],
    List<Map<String, Object?>> joinFolders = const [],
    SecretStore? secrets,
  }) async {
    final store = secrets ?? MemorySecretStore();
    final sync = Kodsync(
      config: SyncConfig(
        appId: 'notes',
        server: Uri.parse('https://sync.test'),
        client: 'notes/1',
        platform: 'test',
        deviceName: name,
        openSslLibssl: openSslLibPath('ssl'),
        openSslLibcrypto: openSslLibPath('crypto'),
      ),
      secrets: store,
      httpClient: fake.client,
      sleep: _yield,
      deviceFolder: deviceFolder
          ? FolderMode(
              store: deviceStore ?? _store(),
              archive: MemoryFeedArchive(),
            )
          : null,
      openFolder: openFolder ? openTestFolder(MemoryFeedArchive()) : null,
      joinFolders: joinFolders,
      directJoin: directJoin,
      peerHosts: () async => peerHosts,
    );
    await sync.open();
    final adapter = MemoryAdapter()..deviceId = sync.device.id;
    return _Device._(sync, adapter, store);
  }
}

/// [joiner] runs the whole join with no mode named; [member] adds it.
Future<(PoolMembership?, bool)> _join(_Device member, _Device joiner) async {
  final qr = Completer<String>();
  final joined = joiner.sync.joinPool(
    adapter: joiner.adapter,
    showQr: qr.complete,
    confirmDigits: (_) => true,
    confirmReplace: (_) => true,
  );
  final added = member.sync.addDevice(
    await qr.future,
    confirmDigits: (_) => true,
  );
  return (await joined, await added);
}

void main() {
  late FakeServer fake;

  setUp(() => fake = FakeServer());

  Future<_Device> poolOf(_Kind kind) async {
    final member = await _Device.create(fake, 'member');
    await member.sync.createPool(
      routes: [
        switch (kind) {
          _Kind.server => const PoolRoute.server(),
          _Kind.folder => PoolRoute.folder(
            folderDescriptor(MemoryFolderStore()),
          ),
          _Kind.peers => const PoolRoute.peers(),
        },
      ],
    );
    return member;
  }

  group('one join call for any pool', () {
    for (final mode in _Kind.values) {
      test(
        'a new device joins a ${mode.name} pool without naming it',
        () async {
          final member = await poolOf(mode);
          final joiner = await _Device.create(fake, 'joiner');
          final (membership, added) = await _join(member, joiner);
          expect(added, isTrue);
          expect(membership!.routes.kind, mode);
          expect(membership.poolId, member.sync.pool!.poolId);
          // The joined device reads the pool where the pool keeps it: the
          // server, the shared folder it opened from the welcome, or the copy
          // the member sent into its device folder.
          final members = (await joiner.sync.status()).members.where(
            (m) => m.status == 'active',
          );
          expect(members, hasLength(2));
        },
      );
    }

    test('a folder pool reopens its folder from the stored descriptor on '
        'each start, and says so when it cannot', () async {
      final member = await poolOf(_Kind.folder);
      final again = await _Device.create(
        fake,
        'member',
        secrets: member.secrets,
      );
      expect(again.sync.pool!.routes.kind, _Kind.folder);
      expect((await again.sync.status()).members, hasLength(1));
      await expectLater(
        _Device.create(
          fake,
          'member',
          secrets: member.secrets,
          openFolder: false,
        ),
        throwsA(isA<FolderRequiredException>()),
      );
    });
  });

  group('the first answer fixes the route', () {
    test('a hosted answer closes the direct listener', () async {
      final hosted = await poolOf(_Kind.server);
      final peerMember = await poolOf(_Kind.peers);
      final joiner = await _Device.create(fake, 'joiner');
      final qr = Completer<String>();
      final joined = joiner.sync.joinPool(
        adapter: joiner.adapter,
        showQr: qr.complete,
        confirmDigits: (_) => true,
      );
      final text = await qr.future;
      expect(OfferCode.parse(text, expectedApp: 'notes').direct, isTrue);
      expect(
        await hosted.sync.addDevice(text, confirmDigits: (_) => true),
        isTrue,
      );
      expect((await joined)!.routes.kind, _Kind.server);
      await expectLater(
        peerMember.sync.readOffer(text),
        throwsA(isA<DeviceUnreachableException>()),
      );
    });

    test('a direct answer withdraws the offer from the server', () async {
      final member = await poolOf(_Kind.peers);
      final joiner = await _Device.create(fake, 'joiner');
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      expect(offer.server, Uri.parse('https://sync.test'));
      expect(fake.offers.keys, contains(offer.offerId));
      final preview = await member.sync.readOffer(offer.qrText);
      final approval = await member.sync.approveOffer(preview);
      var revealed = false;
      await joiner.sync.waitForWelcome(
        offer,
        cancelled: () => revealed,
        onDigits: (_) => revealed = true,
      );
      expect(fake.offers.keys, isNot(contains(offer.offerId)));
      expect(offer.server, isNull);
      await member.sync.confirmationDigits(approval);
      await member.sync.admitDevice(approval);
      final welcome = await joiner.sync.waitForWelcome(offer);
      await joiner.sync.acceptWelcome(
        welcome!,
        digits: welcome.digits,
        adapter: joiner.adapter,
      );
      expect(joiner.sync.pool!.routes.kind, _Kind.peers);
    });
  });

  group('a route that fails leaves the others', () {
    test('a server that is down still lets a peer pool add a device', () async {
      final member = await poolOf(_Kind.peers);
      fake.intercept = (r) => throw http.ClientException('server down', r.url);
      final joiner = await _Device.create(fake, 'joiner');
      final (membership, added) = await _join(member, joiner);
      expect(added, isTrue);
      expect(membership!.routes.kind, _Kind.peers);
    });

    test('a server that runs no rendezvous still lets a peer pool add a '
        'device, and is asked once', () async {
      final member = await poolOf(_Kind.peers);
      var posts = 0;
      fake.intercept = (r) {
        if (!r.url.path.startsWith('/v1/rendezvous/')) return null;
        if (r.method == 'PUT') posts++;
        return _err(404, 'not_found');
      };
      final joiner = await _Device.create(fake, 'joiner');
      final (membership, added) = await _join(member, joiner);
      expect(added, isTrue);
      expect(membership!.routes.kind, _Kind.peers);
      // The offer is posted once and not again after the refusal; the new
      // member's first sync posts its own presence once.
      expect(posts, lessThanOrEqualTo(2));
    });

    test(
      'with no route at all the offer fails with the server error',
      () async {
        fake.intercept = (r) =>
            throw http.ClientException('server down', r.url);
        final joiner = await _Device.create(
          fake,
          'joiner',
          peerHosts: const [],
        );
        await expectLater(
          joiner.sync.openOffer(adapter: joiner.adapter),
          throwsA(isA<RouteUnavailableException>()),
        );
      },
    );

    test('a peer pool member reading a code with no address hears that the '
        'device is out of reach', () async {
      final member = await poolOf(_Kind.peers);
      final joiner = await _Device.create(fake, 'joiner', peerHosts: const []);
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      expect(
        OfferCode.parse(offer.qrText, expectedApp: 'notes').direct,
        isFalse,
      );
      await expectLater(
        member.sync.readOffer(offer.qrText),
        throwsA(isA<DeviceUnreachableException>()),
      );
    });
  });

  group('the welcome', () {
    for (final mode in _Kind.values) {
      test('names a ${mode.name} pool before it is accepted', () async {
        final member = await poolOf(mode);
        final joiner = await _Device.create(fake, 'joiner');
        final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
        final approval = await member.sync.approveOffer(
          await member.sync.readOffer(offer.qrText),
        );
        final (welcome, _) = await admitOffer(
          member.sync,
          approval,
          joiner.sync,
          offer,
        );
        expect(welcome!.routes.kind, mode);
      });
    }
  });

  group('an offer only on the server', () {
    late _Device joiner;
    late JoinOffer offer;
    setUp(() async {
      joiner = await _Device.create(fake, 'joiner', peerHosts: const []);
      offer = await joiner.sync.openOffer(adapter: joiner.adapter);
    });

    test('that the server refuses to withdraw fails the cancel', () async {
      fake.intercept = (r) =>
          r.method == 'DELETE' ? _err(500, 'internal') : null;
      await expectLater(
        joiner.sync.cancelOffer(offer),
        throwsA(isA<RouteUnavailableException>()),
      );
    });

    test('that the server dropped ends the wait with no welcome', () async {
      fake.offers.remove(offer.offerId);
      expect(await joiner.sync.waitForWelcome(offer), isNull);
    });

    test('whose server fails every read fails the wait', () async {
      fake.intercept = (r) => r.method == 'GET' ? _err(500, 'internal') : null;
      await expectLater(
        joiner.sync.waitForWelcome(offer),
        throwsA(isA<RouteUnavailableException>()),
      );
    });
  });

  test('a member dials every address of the code at once and keeps the '
      'first that answers', () async {
    final member = await poolOf(_Kind.peers);
    final joiner = await _Device.create(
      fake,
      'joiner',
      peerHosts: const ['127.0.0.1', '127.0.0.1'],
    );
    final (membership, added) = await _join(member, joiner);
    expect(added, isTrue);
    expect(membership!.routes.kind, _Kind.peers);
  });

  test('serving peers with no host listens on the addresses the device '
      'found', () async {
    final member = await poolOf(_Kind.peers);
    final server = await member.sync.servePeers(adapter: member.adapter);
    addTearDown(server.close);
    expect(server.endpoint, startsWith('127.0.0.1:'));
  });

  group('one device folder and one archive for every pool', () {
    test(
      'a device that moves from one peer pool to another joins it',
      () async {
        final first = await poolOf(_Kind.peers);
        final second = await poolOf(_Kind.peers);
        final joiner = await _Device.create(fake, 'joiner');
        await _join(first, joiner);
        joiner.adapter.put('notes', 'n1', 'first pool', modifiedMs: 1);
        // Leaving the first pool takes one of its members, so one is up.
        final serving = await first.sync.servePeers(
          adapter: first.adapter,
          host: '127.0.0.1',
        );
        addTearDown(serving.close);
        await first.sync.sync(first.adapter);
        await joiner.sync.sync(joiner.adapter);
        final (membership, added) = await _join(second, joiner);
        expect(added, isTrue);
        expect(membership!.poolId, second.sync.pool!.poolId);
        joiner.adapter.put('notes', 'n2', 'second pool', modifiedMs: 2);
        await joiner.sync.sync(joiner.adapter);
        expect((await joiner.sync.status()).members, hasLength(2));
      },
    );

    test('a pool a 1.0 device made keeps its files where they are', () async {
      final store = MemoryFolderStore();
      final member = await _Device.create(fake, 'member', deviceStore: store);
      await member.sync.createPool(routes: const [PoolRoute.peers()]);
      final poolId = member.sync.pool!.poolId;
      // The 1.0 layout: the pool's files at the root, and no scope flag.
      final prefix = 'pools/$poolId/';
      for (final path in store.files.keys.toList()) {
        store.files[path.substring(prefix.length)] = store.files.remove(path)!;
      }
      final record = await storedPoolJson(member.secrets);
      expect(record.remove('scoped'), isTrue);
      await writeStoredPoolJson(member.secrets, record);

      final again = await _Device.create(
        fake,
        'member',
        secrets: member.secrets,
        deviceStore: store,
      );
      expect((await again.sync.status()).members, hasLength(1));
      again.adapter.put('notes', 'n1', 'kept', modifiedMs: 1);
      await again.sync.sync(again.adapter);
      expect(store.files.keys.where((p) => p.startsWith('pools/')), isEmpty);
      expect(await storedPoolJson(again.secrets), isNot(contains('scoped')));
    });
  });

  group('storage the app did not give', () {
    test('an app that turns direct joins off opens no listener and puts no '
        'address in the code', () async {
      final member = await poolOf(_Kind.server);
      final joiner = await _Device.create(
        fake,
        'joiner',
        openFolder: false,
        directJoin: false,
      );
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      expect(
        OfferCode.parse(offer.qrText, expectedApp: 'notes').direct,
        isFalse,
      );
      final approval = await member.sync.approveOffer(
        await member.sync.readOffer(offer.qrText),
      );
      final (welcome, _) = await admitOffer(
        member.sync,
        approval,
        joiner.sync,
        offer,
      );
      await joiner.sync.acceptWelcome(
        welcome!,
        digits: welcome.digits,
        adapter: joiner.adapter,
      );
      expect(joiner.sync.pool!.routes.kind, _Kind.server);
    });

    test(
      'a device with no device folder refuses a peer pool, and says why',
      () async {
        final member = await poolOf(_Kind.peers);
        final joiner = await _Device.create(
          fake,
          'joiner',
          deviceFolder: false,
        );
        final qr = Completer<String>();
        final joined = joiner.sync.joinPool(
          adapter: joiner.adapter,
          showQr: qr.complete,
          confirmDigits: (_) => true,
        );
        final added = member.sync
            .addDevice(await qr.future, confirmDigits: (_) => true)
            .then((_) {}, onError: (Object _) {});
        await expectLater(joined, throwsA(isA<FolderRequiredException>()));
        await added;
        expect(joiner.sync.pool, isNull);
      },
    );

    test('a device that cannot open shared folders refuses a folder pool, '
        'and says why', () async {
      final member = await poolOf(_Kind.folder);
      final joiner = await _Device.create(fake, 'joiner', openFolder: false);
      final qr = Completer<String>();
      final joined = joiner.sync.joinPool(
        adapter: joiner.adapter,
        showQr: qr.complete,
        confirmDigits: (_) => true,
      );
      var refused = false;
      final added = member.sync
          .addDevice(
            await qr.future,
            confirmDigits: (_) => true,
            cancelled: () => refused,
          )
          .then((_) {}, onError: (Object _) {});
      await expectLater(joined, throwsA(isA<FolderRequiredException>()));
      refused = true;
      await added;
      expect(joiner.sync.pool, isNull);
    });

    test('a pool needs the storage of its mode to be created', () async {
      final bare = await _Device.create(
        fake,
        'bare',
        deviceFolder: false,
        openFolder: false,
      );
      await expectLater(
        bare.sync.createPool(routes: const [PoolRoute.peers()]),
        throwsA(isA<FolderRequiredException>()),
      );
      await expectLater(
        bare.sync.createPool(
          routes: [PoolRoute.folder(folderDescriptor(MemoryFolderStore()))],
        ),
        throwsA(isA<FolderRequiredException>()),
      );
      await expectLater(
        bare.sync.createPool(),
        throwsA(isA<FolderRequiredException>()),
      );
      expect(bare.sync.pool, isNull);
    });
  });

  test(
    'a welcome in a shared folder that claims a hosted pool is refused',
    () async {
      final shared = MemoryFolderStore();
      final joiner = await _Device.create(
        fake,
        'joiner',
        peerHosts: const [],
        joinFolders: [folderDescriptor(shared)],
      );
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      // Someone holding the QR and the folder answers and sends a welcome for
      // a server pool, which a folder never carries.
      final random = Random(7);
      final hello = await openHello(
        keys: offer.keys,
        app: 'notes',
        blob: offer.helloBlob,
      );
      await publishFolderAnswer(
        folder: shared,
        keys: offer.keys,
        answer: await sealAnswer(
          signPub: offerMemberKey.publicKey,
          keys: offer.keys,
          app: 'notes',
          poolId: 'POOLPOOLPOOLPOOL',
          memberId: 'intruder',
          random: random,
        ),
      );
      Uint8List bytes(int n, int v) => Uint8List.fromList(List.filled(n, v));
      final welcome = Welcome(
        app: 'notes',
        server: 'https://sync.test',
        poolId: 'POOLPOOLPOOLPOOL',
        protocol: kProtocolVersion,
        keyword: 'any word',
        currentEpoch: 1,
        epochs: {
          1: EpochKey(
            epoch: 1,
            key: bytes(kKeyBytes, 1),
            auth: bytes(kAuthBytes, 2),
            naming: bytes(kKeyBytes, 3),
          ),
        },
        chainSeq: 1,
        chainHash: bytes(64, 4),
        deviceId: joiner.sync.device.id,
        invitedById: 'intruder',
        invitedByName: 'Intruder',
        invitedAtMs: 0,
      );
      var revealed = false;
      await joiner.sync.waitForWelcome(
        offer,
        cancelled: () => revealed,
        onDigits: (_) => revealed = true,
      );
      await writeFolderWelcome(
        folder: shared,
        keys: offer.keys,
        welcome: await sealWelcome(
          signer: offerMemberKey,
          keys: offer.keys,
          welcome: welcome,
          newDeviceEphPub: hello.ephPub,
          random: random,
        ),
      );
      await expectLater(
        joiner.sync.waitForWelcome(offer),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('another kind of pool'),
          ),
        ),
      );
    },
  );
}

/// What a test pool keeps its files on: a server, a shared folder, or its
/// members alone.
enum _Kind { server, folder, peers }

extension on List<PoolRoute> {
  _Kind get kind => switch (single) {
    ServerPoolRoute() => _Kind.server,
    FolderPoolRoute() => _Kind.folder,
    PeersPoolRoute() => _Kind.peers,
  };
}
