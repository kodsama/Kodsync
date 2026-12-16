import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/padding.dart';
import 'package:kodsync/testing.dart';
import 'package:kodsync/src/api.dart';
import 'package:test/test.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/scenarios.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/codes.dart';

/// Rewrites the pool body the app stored, as a tampered or older store would
/// hold it.
Future<void> _editStoredPool(
  SecretStore secrets,
  void Function(Map<String, Object?> body) edit,
) async {
  final pointer = await secrets.read('kodsync.notes.pool');
  final slot = (jsonDecode(utf8.decode(pointer!)) as Map)['slot'] as String;
  final body = (await storedPool(secrets))!;
  edit(body);
  await secrets.write(
    'kodsync.notes.pool.$slot',
    Uint8List.fromList(utf8.encode(jsonEncode(body))),
  );
}

Future<Kodsync> _restart(TestDevice d, Env env) async {
  final again = Kodsync(
    config: SyncConfig(
      appId: 'notes',
      server: env.server,
      client: 'notes/2.3.1',
      platform: 'test',
      deviceName: 'restarted',
    ),
    secrets: d.secrets,
    state: d.state,
    httpClient: env.client,
    sleep: (_) async {},
  );
  await again.open();
  return again;
}

http.Response _error(int status, String code) => http.Response(
  jsonEncode({
    'error': {'code': code, 'message': code},
  }),
  status,
  headers: {'content-type': 'application/json'},
);

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

  test(
    'a stored pool without a chain reads the chain from the server',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      a.adapter.put('notes', 'n1', 'alpha', modifiedMs: 1000);
      await a.sync.sync(a.adapter);
      await _editStoredPool(a.secrets, (b) => b.remove('chain'));

      final again = await _restart(a, env);
      expect(again.pool!.poolId, a.sync.pool!.poolId);
      final report = await again.sync(a.adapter);
      expect(report.pushed, 0);
      expect((await again.status()).members.single.verified, isTrue);
    },
  );

  test('an epoch key the chain never bound is refused for a kit', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    await a.sync.newRecoveryKit();
    final random = Random(3);
    await _editStoredPool(a.secrets, (b) {
      (b['epochs']! as Map<String, Object?>)['2'] = b64u(
        randomBytes(random, 32),
      );
      (b['auths']! as Map<String, Object?>)['2'] = b64u(
        randomBytes(random, 32),
      );
    });
    final again = await _restart(a, env);
    final before = server.pools[a.sync.pool!.poolId]!.chain.length;

    await expectLater(
      again.confirmRecoveryKit(),
      throwsA(
        isA<IntegrityException>().having(
          (e) => e.message,
          'message',
          contains('no rotate entry for epoch 2'),
        ),
      ),
    );
    expect(server.pools[a.sync.pool!.poolId]!.chain, hasLength(before));
  });

  test(
    'an epoch key that does not match its rotate entry is refused',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await a.sync.newRecoveryKit();
      await a.sync.confirmRecoveryKit();
      await a.sync.removeDevice(b.sync.device.id);
      await a.sync.sync(a.adapter);
      expect(server.pools[a.sync.pool!.poolId]!.epoch, 2);
      await a.sync.newRecoveryKit();
      final random = Random(4);
      await _editStoredPool(a.secrets, (body) {
        (body['auths']! as Map<String, Object?>)['2'] = b64u(
          randomBytes(random, 32),
        );
      });
      final again = await _restart(a, env);
      final before = server.pools[a.sync.pool!.poolId]!.chain.length;

      await expectLater(
        again.confirmRecoveryKit(),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            contains('epoch 2 does not match its rotate entry'),
          ),
        ),
      );
      expect(server.pools[a.sync.pool!.poolId]!.chain, hasLength(before));
    },
  );

  test(
    'a chain conflict on a write is read again and the write retried',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      await a.sync.newRecoveryKit();
      var puts = 0;
      server.intercept = (r) {
        if (r.method == 'PUT' && r.url.path.endsWith('/recovery')) {
          puts++;
          if (puts == 1) return _error(409, 'chain_conflict');
        }
        return null;
      };
      await a.sync.confirmRecoveryKit();
      expect(puts, 2);
      expect(server.pools[a.sync.pool!.poolId]!.chain.last.seq, 1);
    },
  );

  test('a hello that opens but is not a hello is an invalid code', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final secret = Uint8List.fromList([for (var i = 0; i < 32; i++) i + 7]);
    final keys = await OfferKeys.fromSecret('notes', secret);
    final blob = await sealSym(
      key: keys.hello,
      label: 'offer-hello',
      plain: framePadded(utf8.encode('[1]'), Sensitivity.normal),
      context: cat([
        utf8.encode('kodsync/2/offer-hello'),
        lpStr('notes'),
        lpStr(keys.offerId),
      ]),
      random: Random(1),
    );
    await SyncApi(env.server, client: env.client).putOffer(
      keys.offerId,
      app: 'notes',
      hello: blob,
      owner: b64u(Uint8List(64)),
    );
    final qr = buildQrText(
      app: 'notes',
      secret: secret,
      server: null,
      defaultServer: env.server,
    );

    await expectLater(
      a.sync.readOffer(qr),
      throwsA(isA<InvalidCodeException>()),
    );
  });

  test('a kit another member replaced voids this device unsent kit', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    await b.joinThrough(a);
    bool refuseRecords = true;
    server.intercept = (r) =>
        refuseRecords && r.method == 'POST' && r.url.path.endsWith('/records')
        ? _error(500, 'boom')
        : null;
    await a.sync.newRecoveryKit();
    await a.sync.confirmRecoveryKit();
    expect((await storedPool(a.secrets))!['recoveryUnsent'], isTrue);
    await a.sync.transferOwnership(b.sync.device.id);
    await b.sync.sync(b.adapter);
    await b.sync.newRecoveryKit();
    await b.sync.confirmRecoveryKit();
    refuseRecords = false;

    await a.sync.sync(a.adapter);
    expect((await storedPool(a.secrets))!['recoveryUnsent'], isNull);
  });

  test(
    'an epoch conflict on rotation leaves it due for the next sync',
    () async {
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      await a.sync.newRecoveryKit();
      await a.sync.confirmRecoveryKit();
      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await removeWithRotationRefused(server, a, b);
      final pool = server.pools[a.sync.pool!.poolId]!;
      expect(pool.epoch, 1);

      server.intercept = (r) =>
          r.url.path.endsWith('/epochs') ? _error(409, 'epoch_conflict') : null;
      await a.sync.sync(a.adapter);
      expect(pool.epoch, 1);

      server.intercept = null;
      await a.sync.sync(a.adapter);
      expect(pool.epoch, 2);
    },
  );

  test('an approval stands when the joiner name cannot be recorded', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final b = await TestDevice.create(env, 'B');
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final preview = await a.sync.readOffer(offer.qrText);
    server.intercept = (r) =>
        r.method == 'POST' && r.url.path.endsWith('/records')
        ? _error(500, 'boom')
        : null;

    final approval = await a.sync.approveOffer(preview);

    server.intercept = null;
    final welcome = await b.sync.waitForWelcome(offer);
    await b.sync.acceptWelcome(
      welcome!,
      digits: await a.sync.confirmationDigits(approval),
      adapter: b.adapter,
    );
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    await a.sync.sync(a.adapter);
    final status = await a.sync.status();
    expect(status.members.map((m) => m.name), containsAll(['A', 'B']));
  });

  test(
    'a peer recovery with its folder but no member to reach fails',
    () async {
      final a = await TestDevice.create(env, 'A');
      final kit = await a.sync.createPool();
      final b = await TestDevice.create(env, 'B');
      final words = kit.words.join(' ');
      FolderMode folder() =>
          FolderMode(store: MemoryFolderStore(), archive: MemoryFeedArchive());

      await expectLater(
        b.sync.recover(
          poolId: kit.poolId,
          words: words,
          folder: folder(),
          peer: true,
        ),
        throwsA(isA<KodsyncException>()),
      );
      await expectLater(
        b.sync.completeRecovery(
          poolId: kit.poolId,
          words: words,
          adapter: b.adapter,
          folder: folder(),
          peer: true,
        ),
        throwsA(isA<KodsyncException>()),
      );
      expect(b.sync.pool, isNull);
    },
  );

  test('the change stream ends with an error once the pool is left', () async {
    final a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
    final changes = a.sync.changes();
    await a.sync.leavePool(adapter: a.adapter);

    await expectLater(
      changes,
      emitsInOrder([emitsError(isA<NotInPoolException>()), emitsDone]),
    );
  });
}
