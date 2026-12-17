import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart'
    show MemoryAdapter, MemorySecretStore, MemorySyncStateStore;
import 'package:test/test.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';

Kodsync _device(String name, int seed) => Kodsync(
  config: SyncConfig(
    appId: 'notes',
    server: Uri.parse('https://sync.test'),
    client: 'notes/1',
    platform: 'test',
    deviceName: name,
  ),
  secrets: MemorySecretStore(),
  state: MemorySyncStateStore(),
  random: Random(seed),
  sleep: (_) async {},
);

void main() {
  late MemoryFolderStore folder;
  late Kodsync a;
  late Kodsync b;

  FolderMode mode() => FolderMode(store: folder, archive: MemoryFeedArchive());
  Iterable<String> offerFiles() =>
      folder.files.keys.where((p) => p.startsWith('offers/'));

  setUp(() async {
    folder = MemoryFolderStore();
    a = _device('A', 1);
    await a.open();
    await a.createPool(mode: PoolMode.folder, folder: mode());
    b = _device('B', 2);
    await b.open();
  });

  test('cancelOffer deletes the offer files from the folder', () async {
    final offer = await b.openOffer(adapter: MemoryAdapter(), folder: mode());
    expect(offerFiles(), isNotEmpty);

    await b.cancelOffer(offer);

    expect(offerFiles(), isEmpty);
    await expectLater(
      a.readOffer(offer.qrText),
      throwsA(isA<OfferExpiredException>()),
    );
  });

  test('joinPool cancelled while waiting clears the folder offer', () async {
    final joined = await b.joinPool(
      adapter: MemoryAdapter(),
      folder: mode(),
      showQr: (_) => expect(offerFiles(), isNotEmpty),
      confirmDigits: (_) => fail('no member answered, so no digits are shown'),
      cancelled: () => true,
    );
    expect(joined, isNull);
    expect(offerFiles(), isEmpty);
    expect(b.pool, isNull);
  });

  group('waitForJoin in a folder', () {
    late OfferPreview preview;
    setUp(() async {
      final offer = await b.openOffer(adapter: MemoryAdapter(), folder: mode());
      preview = await a.readOffer(offer.qrText);
    });

    test('stops when cancelled', () async {
      expect(await a.waitForJoin(preview, cancelled: () => true), isFalse);
    });

    test(
      'keeps polling until cancelled while the device is not admitted',
      () async {
        var calls = 0;
        // The loop checks the window against the real clock; a cancel after
        // a few polls proves it kept polling a device the chain does not list.
        final joined = await a.waitForJoin(
          preview,
          cancelled: () => ++calls > 3,
        );
        expect(joined, isFalse);
        expect(calls, 4);
      },
    );
  });
}
