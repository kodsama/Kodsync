// Regressions for the review and audit findings. Each test fails without its
// fix.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/config.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/kit.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';

import 'support/impostor_offer.dart';
import 'support/kit_support.dart';
import 'support/scenarios.dart';

import 'package:kodsync/src/codes.dart';

import 'support/admit.dart';

http.Response apiError(int status, String code, [Map<String, Object?>? x]) =>
    http.Response(
      jsonEncode({
        'error': {'code': code, 'message': code, ...?x},
      }),
      status,
      headers: {'content-type': 'application/json'},
    );

/// Fails the first request matching [method] and [suffix] with [reply].
http.Response? Function(http.Request) failOnce(
  String method,
  String suffix,
  http.Response reply,
) {
  var done = false;
  return (r) {
    if (done || r.method != method || !r.url.path.endsWith(suffix)) {
      return null;
    }
    done = true;
    return reply;
  };
}

String incompressible(int length) {
  final rnd = Random(7);
  return String.fromCharCodes(List.generate(length, (_) => rnd.nextInt(256)));
}

/// Throws on the first wipe, as a crash in the middle of a join would.
class CrashingWipe implements SyncAdapter {
  CrashingWipe(this.inner);

  final MemoryAdapter inner;

  @override
  Future<void> wipe() => throw StateError('crash');

  @override
  Future<List<OutgoingChange>> pendingChanges({required int limit}) =>
      inner.pendingChanges(limit: limit);

  @override
  Future<void> markPushed(List<OutgoingChange> changes) =>
      inner.markPushed(changes);

  @override
  Future<void> applyRemote(List<IncomingChange> changes) =>
      inner.applyRemote(changes);

  @override
  Future<ConflictChoice> resolve(OutgoingChange l, IncomingChange r) =>
      inner.resolve(l, r);

  @override
  Future<bool> hasPendingChange(String collection, String id) =>
      inner.hasPendingChange(collection, id);

  @override
  Future<bool> hasData() => inner.hasData();
}

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  Future<(TestDevice, TestDevice)> pair() async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    return (a, b);
  }

  FakePool poolOf(TestDevice d) => server.pools[d.sync.pool!.poolId]!;

  group('recovery kit', () {
    test('createPool returns the kit when the follow-up writes fail', () async {
      final a = await TestDevice.create(env, 'A');
      server.intercept = failOnce(
        'POST',
        '/records',
        apiError(500, 'internal'),
      );
      final kit = await a.sync.createPool();
      expect(kit.words, hasLength(24));
      expect(poolOf(a).records, isEmpty);

      server.intercept = null;
      await a.sync.sync(a.adapter);
      // Own member record and the kit's record, written by the sync.
      expect(poolOf(a).records, hasLength(2));
    });

    test('a new kit whose record failed is vouched after a sync', () async {
      final (a, b) = await pair();
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      server.intercept = failOnce(
        'POST',
        '/records',
        apiError(500, 'internal'),
      );
      final kit = await a.sync.newRecoveryKit();
      expect(kit.words, hasLength(24));
      await a.sync.confirmRecoveryKit();
      server.intercept = null;
      await a.sync.sync(a.adapter);

      await a.sync.removeDevice(c.sync.device.id);
      expect(a.sync.pool!.currentEpoch, 2);
      final report = await b.sync.sync(b.adapter);
      expect(report.rotated, isFalse);
    });

    test(
      'recover refuses a first epoch key the kit did not vouch for',
      () async {
        final a = await TestDevice.create(env, 'A');
        final kit = await a.sync.createPool();
        final pool = poolOf(a);
        // The server knows the kit's public box key and seals a key of its
        // own. Give it the symmetric wrap key too (a member could leak it),
        // so only the kit's epoch-1 auth stands in the way.
        final material = await kitMaterial(
          kit.words,
          await packageOfWords(server, pool.id, kit.words),
        );
        final wrapKey = material.wrapKey;
        final forged = await wrapEpochKey(
          app: 'notes',
          poolId: pool.id,
          recipient: kRecoveryRecipient,
          recipientPub: unb64u(pool.recovery['boxPub']! as String),
          chain: wrapKey,
          epochKey: EpochKey(
            naming: Uint8List(64),
            epoch: 1,
            key: Uint8List(kKeyBytes)..[0] = 9,
            auth: Uint8List(kAuthBytes),
          ),
          random: Random(3),
        );
        pool.wraps
          ..removeWhere((w) => w.recipient == kRecoveryRecipient)
          ..add((recipient: kRecoveryRecipient, epoch: 1, blob: b64u(forged)));

        final c = await TestDevice.create(env, 'C');
        await expectLater(
          recoverPool(
            c.sync,
            poolId: kit.poolId,
            words: kit.words.join(' '),
            adapter: c.adapter,
          ),
          throwsA(isA<IntegrityException>()),
        );
        expect(c.sync.pool, isNull);
      },
    );
  });

  group('records', () {
    test('high padding never passes the server limit', () async {
      expect(paddedLength(140000, Sensitivity.high), kPlainMaxBytes);
      expect(paddedLength(70000, Sensitivity.high), 131072);
      final keys = PoolKeys(
        naming: Uint8List(64),
        app: 'notes',
        poolId: 'ABCDEFGHJKMNPQRS',
        epochs: {1: Uint8List(32)},
      );
      final data = await sealRecordData(
        keys: keys,
        collection: 'c',
        localId: 'x',
        body: Uint8List.fromList(incompressible(140000).codeUnits),
        modifiedMs: 1,
        schema: 1,
        writerDeviceId: 'd',
        writerHead: ChainHead(0, Uint8List(kChainHashBytes)),
        random: Random(1),
        sensitivity: Sensitivity.high,
      );
      expect(data.length, lessThanOrEqualTo(kRecordMaxBytes));
    });

    test('an oversized row is reported and the others still sync', () async {
      final (a, b) = await pair();
      a.adapter
        ..put('notes', 'big', incompressible(300000), modifiedMs: 10)
        ..put('notes', 'small', 'hi', modifiedMs: 11);
      final report = await a.sync.sync(a.adapter);
      expect(report.oversized, [(collection: 'notes', id: 'big')]);
      expect(report.pushed, 1);
      await b.sync.sync(b.adapter);
      expect(b.adapter.text('notes', 'small'), 'hi');
    });

    test('an edit made during a sync is not overwritten by the pull', () async {
      final (a, b) = await pair();
      a.adapter.put('notes', 'x', 'v1', modifiedMs: 1000);
      await a.sync.sync(a.adapter);
      await b.sync.sync(b.adapter);
      a.adapter.put('notes', 'x', 'a-v2', modifiedMs: 2000);
      await a.sync.sync(a.adapter);

      b.adapter
        ..put('notes', 'y', 'other', modifiedMs: 1500)
        ..onMarkPushed = () {
          b.adapter
            ..onMarkPushed = null
            ..put('notes', 'x', 'b-v3', modifiedMs: 3000);
        };
      await b.sync.sync(b.adapter);
      expect(b.adapter.text('notes', 'x'), 'b-v3');
      await a.sync.sync(a.adapter);
      expect(a.adapter.text('notes', 'x'), 'b-v3');
    });

    test('a conflict whose resolve failed is resolved again', () async {
      final (a, b) = await pair();
      a.adapter.put('notes', 'x', 'v1', modifiedMs: 1000);
      await a.sync.sync(a.adapter);
      await b.sync.sync(b.adapter);
      a.adapter.put('notes', 'x', 'a-v2', modifiedMs: 2000);
      await a.sync.sync(a.adapter);

      b.adapter
        ..put('notes', 'x', 'b-v3', modifiedMs: 1500)
        ..resolver = (_, _) => throw StateError('app bug');
      await expectLater(b.sync.sync(b.adapter), throwsStateError);
      var resolved = 0;
      b.adapter.resolver = (l, r) {
        resolved++;
        return lastWriterWins(l, r, localDeviceId: b.sync.device.id);
      };
      await b.sync.sync(b.adapter);
      expect(resolved, 1);
      expect(b.adapter.text('notes', 'x'), 'a-v2');
    });

    test('a record nobody can open is skipped, not fatal', () async {
      final (a, b) = await pair();
      final pool = poolOf(a);
      pool.records['junkjunkjunkjunkjunkjA'] = FakeRec(
        1,
        ++pool.seq,
        false,
        b64u(Uint8List(100)..[0] = 1),
      );
      a.adapter.put('notes', 'after', 'ok', modifiedMs: 5);
      await a.sync.sync(a.adapter);
      final report = await b.sync.sync(b.adapter);
      expect(report.unreadable, 1);
      expect(b.adapter.text('notes', 'after'), 'ok');
    });
  });

  group('membership', () {
    test('an unvouched device pauses sync even with no rotation due', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      poolOf(a).devices['intruder'] = FakeDevice({
        'id': 'intruder',
        'signPub': b64u(Uint8List(32)),
        'boxPub': b64u(Uint8List(32)),
        'platform': 'test',
        'client': 'x/1',
        'library': '1.0.0',
        'protocolMin': kProtocolVersion,
        'protocolMax': kProtocolVersion,
      }, 'active');
      a.adapter.put('notes', 'x', 'secret', modifiedMs: 1);
      await expectLater(
        a.sync.sync(a.adapter),
        throwsA(isA<UnknownDeviceException>()),
      );
      expect(poolOf(a).records.length, lessThan(3), reason: 'nothing pushed');
    });

    // Joins [joiner] to [member]'s pool with a welcome this test seals itself,
    // in place of the one the member sealed. The joiner accepts it with the
    // digits the welcome itself shows: digits are not under test here.
    Future<void> joinWithWelcome(
      TestDevice member,
      TestDevice joiner,
      Welcome Function(FakeChainEntry head, Welcome real) build,
    ) async {
      final offer = await joiner.sync.openOffer(adapter: joiner.adapter);
      final preview = await member.sync.readOffer(offer.qrText);
      final approval = await member.sync.approveOffer(preview);
      await revealOffer(member.sync, approval, joiner.sync, offer);
      await member.sync.admitDevice(approval);
      final real = await openWelcome(
        keys: offer.keys,
        app: poolOf(member).app,
        deviceId: joiner.sync.device.id,
        ephemeral: offer.ephemeral,
        blob: unb64u(server.offers[offer.offerId]!.welcome!),
      );
      final head = poolOf(member).chain.last;
      server.offers[offer.offerId]!.welcome = b64u(
        await sealWelcome(
          keys: offer.keys,
          welcome: build(head, real),
          newDeviceEphPub: offer.ephemeral.publicKey,
          random: Random(3),
        ),
      );
      // Refused when the welcome is read, or, if it passes that, when the
      // chain it names is checked on accept.
      Future<void> join() async {
        final welcome = await joiner.sync.waitForWelcome(offer);
        await joiner.sync.acceptWelcome(
          welcome!,
          digits: welcome.digits,
          adapter: joiner.adapter,
        );
      }

      await expectLater(
        join(),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains(
              RegExp(
                'names another chain entry|was not a member|'
                'does not come from the member that answered',
              ),
            ),
          ),
        ),
      );
    }

    Welcome welcomeWith(
      Welcome real, {
      required int chainSeq,
      required Uint8List chainHash,
      required String invitedById,
    }) => Welcome(
      app: real.app,
      server: real.server,
      poolId: real.poolId,
      protocol: real.protocol,
      keyword: real.keyword,
      currentEpoch: real.currentEpoch,
      epochs: real.epochs,
      deviceId: real.deviceId,
      invitedById: invitedById,
      invitedByName: real.invitedByName,
      invitedAtMs: real.invitedAtMs,
      chainSeq: chainSeq,
      chainHash: chainHash,
    );

    test(
      'a welcome whose chain head hash is not the chain\'s is refused',
      () async {
        final (a, _) = await pair();
        final c = await TestDevice.create(env, 'C');
        await joinWithWelcome(
          a,
          c,
          (head, real) => welcomeWith(
            real,
            chainSeq: head.seq,
            chainHash: Uint8List(64),
            invitedById: a.sync.device.id,
          ),
        );
      },
    );

    test(
      'a welcome from an inviter that was not a member at its head is refused',
      () async {
        final (a, _) = await pair();
        final c = await TestDevice.create(env, 'C');
        await joinWithWelcome(
          a,
          c,
          (head, real) => welcomeWith(
            real,
            chainSeq: head.seq,
            chainHash: head.hash,
            invitedById: 'stranger0000000000000',
          ),
        );
      },
    );

    test('recover refuses a kit the chain does not hold', () async {
      final (a, b) = await pair();
      final c = await TestDevice.create(env, 'C');
      final pool = poolOf(a);
      final entropy = Uint8List.fromList(List.generate(32, (i) => i * 7 + 1));
      final words = await encodeBip39(entropy);
      // A kit whose package the server holds, though the chain never recorded it.
      final package = await sealKitPackage(
        entropy: entropy,
        signSeed: drawSignSeed(Random(21)),
        kemSeed: drawKemSeed(Random(22)),
        random: Random(23),
      );
      final material = await kitMaterial(words, package);
      server.pools[pool.id]!.kits[b64u(material.kitId)] = package;
      final sign = material.sign;
      final box = material.box;
      // The server now names a kit whose words the chain never recorded.
      pool.recovery = {
        ...pool.recovery,
        'signPub': b64u(sign.publicKey),
        'boxPub': b64u(box.publicKey),
      };
      await expectLater(
        recoverPool(
          c.sync,
          poolId: formatPoolId(pool.id),
          words: words.join(' '),
          adapter: c.adapter,
        ),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains(RegExp('another recovery kit|signature does not verify')),
          ),
        ),
      );
      expect(b.sync.pool, isNotNull);
    });

    test(
      'a server chain that rolls back the verified head is refused',
      () async {
        final (a, b) = await pair();
        server.intercept = (r) {
          if (r.method != 'GET' || !r.url.path.endsWith('/chain')) return null;
          return http.Response(
            jsonEncode({
              'entries': <Object?>[],
              'head': {'seq': 0, 'hash': b64u(Uint8List(64))},
              'more': false,
            }),
            200,
            headers: {'content-type': 'application/json'},
          );
        };
        await expectLater(
          b.sync.sync(b.adapter),
          throwsA(isA<IntegrityException>()),
        );
        server.intercept = null;
        await a.sync.sync(a.adapter);
      },
    );

    test('a hello claiming a member id with other keys is refused', () async {
      final (a, b) = await pair();
      final secret = Uint8List.fromList([for (var i = 0; i < 32; i++) i + 5]);
      final keys = await OfferKeys.fromSecret('notes', secret);
      final eph = KemKey.fromSeed(Uint8List(64)..[0] = 5);
      final hello = Hello(
        app: 'notes',
        device: DeviceDescriptor(
          id: b.sync.device.id,
          signPub: Uint8List(kSignPubBytes),
          boxPub: Uint8List(kKemPubBytes),
          name: 'Spoof',
          platform: 'test',
          client: 'notes/1',
          library: '1.0.0',
          protocolMin: kProtocolVersion,
          protocolMax: kProtocolVersion,
        ),
        ephPub: eph.publicKey,
        poolId: null,
        poolKeyword: null,
        hasData: false,
        createdAtMs: 1,
        commit: Uint8List(kHashBytes),
      );
      await SyncApi(env.server, client: env.client).putOffer(
        keys.offerId,
        app: 'notes',
        hello: await sealHello(keys: keys, hello: hello, random: Random(1)),
        owner: b64u(Uint8List(64)),
      );
      final preview = await a.sync.readOffer(
        buildQrText(app: 'notes', secret: secret, defaultServer: env.server),
      );
      await expectLater(
        a.sync.approveOffer(preview),
        throwsA(isA<ImpostorOfferException>()),
      );
      expect((await a.sync.status()).members.every((m) => m.verified), isTrue);
    });

    test('the testing helper posts an offer approval refuses', () async {
      final (a, b) = await pair();
      final qr = await postImpostorOffer(
        server: env.server,
        client: env.client!,
        app: 'notes',
        deviceId: b.sync.device.id,
      );
      await expectLater(
        a.sync.approveOffer(await a.sync.readOffer(qr)),
        throwsA(isA<ImpostorOfferException>()),
      );
    });

    test('a member behind on epochs welcomes with the current key', () async {
      final (a, b) = await pair();
      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(b);
      await a.sync.removeDevice(c.sync.device.id);
      await b.sync.sync(b.adapter);
      expect(poolOf(b).epoch, 2);
      b.adapter.put('notes', 'n', 'epoch two', modifiedMs: 9);
      await b.sync.sync(b.adapter);

      final d = await TestDevice.create(env, 'D');
      await d.joinThrough(a);
      await d.sync.sync(d.adapter);
      expect(d.adapter.text('notes', 'n'), 'epoch two');
    });

    test('a welcome refused for its epoch is sealed again once', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      final offer = await b.sync.openOffer(adapter: b.adapter);
      final preview = await a.sync.readOffer(offer.qrText);
      server.intercept = failOnce(
        'PUT',
        '/offers/${preview.keys.offerId}',
        apiError(409, 'epoch_conflict', {'currentEpoch': 1}),
      );
      final approval = await a.sync.approveOffer(preview);
      final (welcome, _) = await admitOffer(a.sync, approval, b.sync, offer);
      expect(welcome, isNotNull);
    });

    test(
      'a rotation refused for a changed kit waits for the next sync',
      () async {
        final (a, b) = await pair();
        server.intercept = failOnce(
          'POST',
          '/epochs',
          apiError(409, 'recovery_changed'),
        );
        await expectLater(
          a.sync.removeDevice(b.sync.device.id),
          throwsA(isA<KodsyncException>()),
        );
        expect((await a.sync.sync(a.adapter)).rotated, isTrue);
      },
    );

    test('a server reporting an older protocol is not followed', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      poolOf(a).protocol = 0;
      await expectLater(
        a.sync.sync(a.adapter),
        throwsA(isA<IntegrityException>()),
      );
      expect(a.sync.pool!.protocol, kProtocolVersion);
    });

    test('a crash between join and wipe finishes the wipe first', () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      b.adapter.put('old', 'r', 'from another life', modifiedMs: 1);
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
      await expectLater(
        b.sync.acceptWelcome(
          welcome!,
          digits: digits,
          adapter: CrashingWipe(b.adapter),
        ),
        throwsStateError,
      );

      final again = await b.restart(env);
      expect(again.sync.pool?.poolId, a.sync.pool!.poolId);
      await again.sync.sync(again.adapter);
      expect(again.adapter.wipes, 1);
      await a.sync.sync(a.adapter);
      expect(a.adapter.text('old', 'r'), isNull);
    });
  });

  group('transport and inputs', () {
    test('a server URL with a path is refused', () {
      expect(
        () => checkServer(Uri.parse('https://sync.test/kodsync')),
        throwsArgumentError,
      );
      checkServer(Uri.parse('https://sync.test/'));
    });

    test('a server URL with credentials is refused', () {
      expect(
        () => checkServer(Uri.parse('https://user:pw@sync.test')),
        throwsArgumentError,
      );
    });

    test('loopback is a real IPv4 address, not any 127.x.y.z spelling', () {
      expect(
        () => checkServer(Uri.parse('http://127.0.0.256:8080')),
        throwsArgumentError,
      );
      checkServer(Uri.parse('http://127.0.0.1:8080'));
    });

    test('a protocol refusal on createPool is a typed exception', () async {
      final a = await TestDevice.create(env, 'A');
      server.intercept = failOnce(
        'POST',
        '/v1/pools',
        apiError(426, 'protocol_unsupported', {'poolProtocol': 1}),
      );
      await expectLater(
        a.sync.createPool(),
        throwsA(isA<IncompatibleProtocolException>()),
      );
    });

    test('requests never follow redirects', () async {
      bool? follows;
      final api = SyncApi(
        Uri.parse('https://sync.test'),
        client: MockClient.streaming((request, _) async {
          follows = request.followRedirects;
          return http.StreamedResponse(
            Stream.value(utf8.encode('{"challenge":"c","expiresAt":1}')),
            201,
            headers: {'content-type': 'application/json'},
          );
        }),
      );
      await api.challenge();
      expect(follows, isFalse);
    });
  });

  group('audit a8b', () {
    // CLI-13: the welcome names the protocol the member verified, not the one
    // the server reports at approval time.
  });
}
