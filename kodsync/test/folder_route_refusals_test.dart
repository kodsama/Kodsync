import 'dart:async';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter, MemorySecretStore;
import 'package:test/test.dart';

import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/folder_store.dart'
    show MalformedListingException, MemoryFolderStore;

/// A folder whose root listing of `feeds/` is refused while [refuseFeeds] is
/// set, as a provider over its listing cap refuses it.
class _RootRefusingFolder extends MemoryFolderStore {
  bool refuseFeeds = false;
  bool garbleFeeds = false;
  bool refuseNextFeedsListing = false;

  @override
  Future<List<String>> list(String dir) async {
    if (refuseFeeds && dir == 'feeds') {
      throw const FolderLimitException(
        'feeds lists more names than a sync reads',
      );
    }
    if (garbleFeeds && dir == 'feeds') {
      throw const MalformedListingException('the listing is not UTF-8');
    }
    if (refuseNextFeedsListing && dir == 'feeds') {
      refuseNextFeedsListing = false;
      throw const RouteUnavailableException('the folder is busy');
    }
    return super.list(dir);
  }
}

/// A [MemoryAdapter] that stops inside [applyRemote] until [release] completes,
/// so a test can run other calls while a sync is in its apply step.
class _HoldingAdapter extends MemoryAdapter {
  final entered = Completer<void>();
  final release = Completer<void>();
  bool holdNextApply = false;

  @override
  Future<void> applyRemote(List<IncomingChange> changes) async {
    if (holdNextApply) {
      holdNextApply = false;
      entered.complete();
      await release.future;
    }
    await super.applyRemote(changes);
  }
}

void main() {
  group('a folder route that refuses its root listing', () {
    test('is a failed route of the sync, and the sync goes on', () async {
      final folder = _RootRefusingFolder();
      final g = await folderGroup(2, folder: folder);
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();

      folder.refuseFeeds = true;
      g.ownerAdapter.put('notes', 'n2', 'v2', modifiedMs: 2);
      final report = await g.owner.sync(g.ownerAdapter);

      expect(report.routes.single.error, isA<FolderLimitException>());
      expect(report.pushed, 1);

      folder.refuseFeeds = false;
      await g.syncAll();
      expect(g.adapters[1].text('notes', 'n2'), 'v2');
    });
  });

  test(
    'a root listing that cannot be read as names takes the route down',
    () async {
      final folder = _RootRefusingFolder();
      final g = await folderGroup(2, folder: folder);
      await g.syncAll();

      folder.garbleFeeds = true;
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      final report = await g.owner.sync(g.ownerAdapter);

      expect(report.routes.single.error, isA<MalformedListingException>());
      expect(report.pushed, 1);
    },
  );

  group('an unqueued read beside a sync', () {
    test('does not mark the route of the running sync', () async {
      final folder = _RootRefusingFolder();
      final g = await folderGroup(2, folder: folder);
      g.ownerAdapter.put('notes', 'n1', 'v1', modifiedMs: 1);
      await g.syncAll();
      g.ownerAdapter.put('notes', 'n2', 'v2', modifiedMs: 2);
      await g.owner.sync(g.ownerAdapter);

      final held = _HoldingAdapter()..holdNextApply = true;
      final sync = g.devices[1].sync(held);
      await held.entered.future;
      folder.refuseNextFeedsListing = true;
      final check = g.devices[1].checkRecoveryWords(g.wordsText);
      held.release.complete();

      final report = await sync;
      expect(report.routes.single.error, isNull);
      expect(await check, isTrue);
    });
  });

  test('a change poll whose route is down reports the route error and polls '
      'on', () async {
    final folder = _RootRefusingFolder();
    final g = await folderGroup(2, folder: folder);
    await g.syncAll();

    folder.refuseNextFeedsListing = true;
    final error = Completer<Object>();
    var resyncs = 0;
    final sub = g.owner
        .changes(pollEvery: const Duration(milliseconds: 100))
        .listen((_) => resyncs++, onError: error.complete);
    expect(await error.future, isA<RouteUnavailableException>());
    await sub.cancel();
    expect(resyncs, 1);
  });

  group('a folder route whose open fails', () {
    test('is a route outcome of the sync with its error', () async {
      final secrets = MemorySecretStore();
      final archive = MemoryFeedArchive();
      final good = MemoryFolderStore();
      final broken = MemoryFolderStore();
      final owner = folderDevice(
        'owner',
        1,
        secrets: secrets,
        archive: archive,
      );
      await owner.open();
      await owner.createPool(
        routes: [
          PoolRoute.folder(folderDescriptor(good)),
          PoolRoute.folder(folderDescriptor(broken)),
        ],
      );
      final brokenId = folderDescriptor(broken)['folder'];
      final restarted = folderDevice(
        'owner',
        1,
        secrets: secrets,
        archive: archive,
        openFolder: (descriptor) {
          if (descriptor['folder'] == brokenId) {
            throw StateError('the app lost access to the folder');
          }
          return openTestFolder(archive)(descriptor);
        },
      );
      await restarted.open();

      final report = await restarted.sync(MemoryAdapter());

      expect(report.routes, hasLength(2));
      final failed = report.routes.singleWhere((r) => r.error != null);
      expect(failed.error, isA<StateError>());
    });
  });
}
