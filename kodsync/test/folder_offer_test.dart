import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart'
    show MemoryAdapter, MemorySecretStore, MemorySyncStateStore;
import 'package:test/test.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'support/memory_feed_archive.dart';
import 'support/admit.dart';

const _app = 'notes';
const _secret = 'hunter2-folder-secret';

Kodsync _device(String name, int seed) => Kodsync(
  config: SyncConfig(
    appId: _app,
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

/// Member A creates a folder pool; device B pairs through the same folder.
Future<({Kodsync a, Kodsync b, MemoryFolderStore folder})> _paired({
  Map<String, Object?>? descriptor,
}) async {
  final folder = MemoryFolderStore();
  final a = _device('A', 1);
  await a.open();
  await a.createPool(
    mode: PoolMode.folder,
    folder: FolderMode(
      store: folder,
      archive: MemoryFeedArchive(),
      descriptor: descriptor,
    ),
  );
  final b = _device('B', 2);
  await b.open();
  return (a: a, b: b, folder: folder);
}

void main() {
  group('pairing a device through a folder', () {
    test('the new device joins once the digits match', () async {
      final (:a, :b, :folder) = await _paired();
      final offer = await b.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      expect(offer.server, isNull);
      expect(offer.owner, isNull);

      final preview = await a.readOffer(offer.qrText);
      expect(preview.folder, isTrue);
      expect(preview.compatibility, Compatibility.ok);

      final approval = await a.approveOffer(preview);
      final (incoming, digits) = await admitOffer(a, approval, b, offer);
      expect(incoming, isNotNull);
      expect(digits, incoming!.digits);

      await b.acceptWelcome(
        incoming,
        digits: incoming.digits,
        adapter: MemoryAdapter(),
      );
      expect(b.pool?.poolId, a.pool?.poolId);
      expect(await a.waitForJoin(preview), isTrue);
    });

    test(
      'an offer past its window is refused, and its opener clears it',
      () async {
        final paired = await _paired();
        var behind = const Duration(minutes: 16);
        final stale = Kodsync(
          config: SyncConfig(
            appId: _app,
            server: Uri.parse('https://sync.test'),
            client: 'notes/1',
            platform: 'test',
            deviceName: 'B',
          ),
          secrets: MemorySecretStore(),
          state: MemorySyncStateStore(),
          random: Random(2),
          sleep: (_) async {},
          clock: () => DateTime.now().subtract(behind),
        );
        await stale.open();
        final offer = await stale.openOffer(
          adapter: MemoryAdapter(),
          folder: FolderMode(
            store: paired.folder,
            archive: MemoryFeedArchive(),
          ),
        );
        await expectLater(
          paired.a.readOffer(offer.qrText),
          throwsA(isA<OfferExpiredException>()),
        );
        // The opener's own window ends too; it then clears the offer.
        behind = Duration.zero;
        expect(await stale.waitForWelcome(offer), isNull);
        expect(
          paired.folder.files.keys.where((p) => p.startsWith('offers/')),
          isEmpty,
        );
      },
    );

    test('a member whose new device never reveals gives up at the invite '
        'window', () async {
      final folder = MemoryFolderStore();
      var now = DateTime.now().toUtc();
      var sleeps = 0;
      final a = Kodsync(
        config: SyncConfig(
          appId: _app,
          server: Uri.parse('https://sync.test'),
          client: 'notes/1',
          platform: 'test',
          deviceName: 'A',
        ),
        secrets: MemorySecretStore(),
        state: MemorySyncStateStore(),
        random: Random(1),
        sleep: (d) async {
          if (++sleeps > 10000) throw StateError('poll has no local deadline');
          now = now.add(d);
        },
        clock: () => now,
      );
      await a.open();
      await a.createPool(
        mode: PoolMode.folder,
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      final b = _device('B', 2);
      await b.open();
      final offer = await b.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      final approval = await a.approveOffer(await a.readOffer(offer.qrText));
      await expectLater(
        a.confirmationDigits(approval),
        throwsA(isA<OfferExpiredException>()),
      );
      expect(sleeps, greaterThan(0));
    });

    test('a digits mismatch refuses the welcome and joins nothing', () async {
      final (:a, :b, :folder) = await _paired();
      final offer = await b.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      final approval = await a.approveOffer(await a.readOffer(offer.qrText));
      final (incoming, digits) = await admitOffer(a, approval, b, offer);
      expect(digits, incoming!.digits);

      final wrong = incoming.digits == '000 000' ? '111 111' : '000 000';
      await expectLater(
        b.acceptWelcome(incoming, digits: wrong, adapter: MemoryAdapter()),
        throwsA(isA<DigitsMismatchException>()),
      );
      expect(b.pool, isNull);
    });

    test('the folder credentials travel sealed in the welcome', () async {
      final descriptor = {'kind': 'webdav', 'password': _secret};
      final (:a, :b, :folder) = await _paired(descriptor: descriptor);
      final offer = await b.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      final approval = await a.approveOffer(await a.readOffer(offer.qrText));
      final (incoming, _) = await admitOffer(a, approval, b, offer);
      expect(incoming!.folder!.descriptor, descriptor);
      final secret = utf8.encode(_secret);
      for (final bytes in folder.files.values) {
        expect(_contains(bytes, secret), isFalse);
      }
    });

    test('a second answer to the offer writes nothing', () async {
      final (:a, :b, :folder) = await _paired();
      final offer = await b.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
      );
      final preview = await a.readOffer(offer.qrText);
      await a.approveOffer(preview);
      final before = Map.of(folder.files);
      // The same answer again is a retry and changes nothing.
      await a.approveOffer(preview);
      // A fresh answer to the same offer is someone else's and is refused.
      await expectLater(
        a.approveOffer(await a.readOffer(offer.qrText)),
        throwsA(isA<OfferTakenException>()),
      );
      expect(folder.files, before);
    });
  });
}

bool _contains(Uint8List haystack, List<int> needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    var ok = true;
    for (var j = 0; j < needle.length; j++) {
      if (haystack[i + j] != needle[j]) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}
