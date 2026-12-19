import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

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

void main() {
  late FakeServer server;
  late Env env;

  setUp(() {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
  });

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
    await SyncApi(
      env.server,
      client: env.client,
    ).putOfferFile(keys.offerId, 'hello', blob, owner: b64u(Uint8List(64)));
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

  test(
    'a peer recovery with its folder but no member to reach fails',
    () async {
      final a = await TestDevice.create(env, 'A');
      final kit = await a.sync.createPool();
      final b = await TestDevice.create(
        env,
        'B',
        deviceFolder: FolderMode(
          store: MemoryFolderStore(),
          archive: MemoryFeedArchive(),
        ),
      );
      final words = kit.words.join(' ');

      await expectLater(
        b.sync.recover(
          poolId: kit.poolId,
          words: words,
          route: const PoolRoute.peers(),
        ),
        throwsA(isA<KodsyncException>()),
      );
      await expectLater(
        b.sync.completeRecovery(
          poolId: kit.poolId,
          words: words,
          adapter: b.adapter,
          route: const PoolRoute.peers(),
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
      emitsInOrder([
        mayEmit(isA<PoolChange>()),
        emitsError(isA<NotInPoolException>()),
        emitsDone,
      ]),
    );
  });
}
