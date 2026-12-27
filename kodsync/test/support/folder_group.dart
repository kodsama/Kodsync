import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter, MemorySecretStore;
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/feed.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'memory_feed_archive.dart';
import 'admit.dart';

const folderTestApp = 'notes';

/// The pool record a device stores on [secrets], decoded.
Future<Map<String, Object?>> storedPoolJson(SecretStore secrets) async {
  final slot = await _poolSlot(secrets);
  final raw = (await secrets.read('kodsync.$folderTestApp.pool.$slot'))!;
  return jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
}

/// The slot the pool pointer names. The pool body lives in that slot.
Future<String> _poolSlot(SecretStore secrets) async {
  final pointer = (await secrets.read('kodsync.$folderTestApp.pool'))!;
  return (jsonDecode(utf8.decode(pointer)) as Map)['slot']! as String;
}

/// Writes [pool] back as the pool record of [secrets].
Future<void> writeStoredPoolJson(
  SecretStore secrets,
  Map<String, Object?> pool,
) async => secrets.write(
  'kodsync.$folderTestApp.pool.${await _poolSlot(secrets)}',
  Uint8List.fromList(utf8.encode(jsonEncode(pool))),
);

/// A folder that runs [beforeWrite] just before the first write under [prefix],
/// or before every such write when [repeat] is set: another device's entry lands
/// at the head the writer read.
class RacingFolder extends MemoryFolderStore {
  Future<void> Function()? beforeWrite;
  String prefix = '';
  bool repeat = false;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final hook = beforeWrite;
    if (hook != null && path.startsWith(prefix)) {
      if (!repeat) beforeWrite = null;
      await hook();
    }
    return super.writeOnce(path, bytes);
  }
}

/// The chain head seq the pool record stores on [secrets].
Future<int> storedHeadSeq(SecretStore secrets) async {
  final chain =
      (await storedPoolJson(secrets))['chain']! as Map<String, Object?>;
  return (chain['hashes']! as List<Object?>).length - 1;
}

/// The epochs of every record version in [device]'s segment [seq].
List<int?> recordEpochsIn(MemoryFolderStore folder, String device, int seq) {
  final segment = Segment.parse(folder.files['feeds/$device/$seq.seg']!);
  return [
    for (final e in segment.entries)
      if (e.kind == FeedKind.record)
        peekEpoch(RecordVersion.parse(e.bytes).envelope),
  ];
}

/// The record epochs of the newest segment of [device] that carries a record.
List<int?> lastRecordEpochs(MemoryFolderStore folder, String device) {
  final seqs =
      folder.files.keys
          .where((p) => p.startsWith('feeds/$device/'))
          .map((p) => int.parse(p.split('/').last.split('.').first))
          .toList()
        ..sort((a, b) => b.compareTo(a));
  for (final seq in seqs) {
    final epochs = recordEpochsIn(folder, device, seq);
    if (epochs.isNotEmpty) return epochs;
  }
  return const [];
}

int highestSeqOf(MemoryFolderStore folder, String device) => folder.files.keys
    .where((p) => p.startsWith('feeds/$device/'))
    .map((p) => int.parse(p.split('/').last.split('.').first))
    .reduce((a, b) => a > b ? a : b);

/// The epoch keys a device holds, as its persisted pool record names them.
Future<Set<int>> heldEpochs(SecretStore secrets, String app) async {
  final pointer = (await secrets.read('kodsync.$app.pool'))!;
  final slot = (jsonDecode(utf8.decode(pointer)) as Map)['slot']! as String;
  final raw = (await secrets.read('kodsync.$app.pool.$slot'))!;
  final j = jsonDecode(utf8.decode(raw)) as Map<String, Object?>;
  return {
    for (final e in (j['epochs']! as Map<String, Object?>).keys) int.parse(e),
  };
}

/// A clock the tests move by hand, read as wall time by devices and folders.
class TestClock {
  // Starts at real time: the join waits compare the wall clock with offers
  // stamped by this clock.
  int ms = DateTime.now().millisecondsSinceEpoch;
  DateTime call() => DateTime.fromMillisecondsSinceEpoch(ms);
}

/// A folder whose file times come from [clock], as a provider's would.
class ClockFolderStore extends MemoryFolderStore {
  ClockFolderStore(this.clock);

  final TestClock clock;
  final Map<String, int> _times = {};

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final ok = await super.writeOnce(path, bytes);
    if (ok) _times[path] = clock.ms;
    return ok;
  }

  @override
  Future<int?> modifiedMs(String path) async => _times[path];
}

/// Folders the tests reach by descriptor, as an app reaches a WebDAV folder
/// by its address.
final Map<String, FolderStore> _testFolders = {};

/// The descriptor of [store]: an id the test registry resolves.
Map<String, Object?> folderDescriptor(FolderStore store) {
  final id = '${identityHashCode(store)}';
  _testFolders[id] = store;
  return {'folder': id};
}

/// A device's own replica for a test device built by hand, recording what
/// it verified in [archive].
FolderMode replicaOf([FeedArchive? archive]) => FolderMode(
  store: MemoryFolderStore(),
  archive: archive ?? MemoryFeedArchive(),
);

/// Opens the folder a test descriptor names, with this device's [archive].
OpenFolder openTestFolder(
  FeedArchive archive, {
  FolderLimits limits = const FolderLimits(),
}) =>
    (descriptor) => FolderMode(
      store: _testFolders[descriptor['folder']]!,
      archive: archive,
      limits: limits,
    );

/// A device of a folder test. [folder] is a shared folder it reaches before
/// it joins, where its offers go; [archive] is its record of what it verified,
/// kept across a restart by passing the same one. [openFolder] replaces how
/// it opens the pool's folder, as a provider that serves other bytes would.
Kodsync folderDevice(
  String name,
  int seed, {
  SecretStore? secrets,
  FolderStore? folder,
  FeedArchive? archive,
  FolderLimits limits = const FolderLimits(),
  OpenFolder? openFolder,
  FolderMode? deviceFolder,
  // Null leaves out the test seam, so the device keeps production's loopback
  // rule; a list names the hosts its peers listen on.
  List<String>? peerHosts = const [],
  DateTime Function()? clock,
  Future<void> Function(Duration)? sleep,
  http.Client? httpClient,
}) {
  // The archive is the device's record of what it verified: it goes with the
  // device's own replica, which every pool keeps.
  final verified = archive ?? MemoryFeedArchive();
  return _folderKodsync(
    name,
    seed,
    secrets: secrets,
    folder: folder,
    verified: verified,
    limits: limits,
    openFolder: openFolder,
    deviceFolder:
        deviceFolder ??
        FolderMode(
          store: MemoryFolderStore(),
          archive: verified,
          limits: limits,
        ),
    peerHosts: peerHosts,
    clock: clock,
    sleep: sleep,
    httpClient: httpClient,
  );
}

Kodsync _folderKodsync(
  String name,
  int seed, {
  required SecretStore? secrets,
  required FolderStore? folder,
  required FeedArchive verified,
  required FolderLimits limits,
  required OpenFolder? openFolder,
  required FolderMode deviceFolder,
  required List<String>? peerHosts,
  required DateTime Function()? clock,
  required Future<void> Function(Duration)? sleep,
  required http.Client? httpClient,
}) => Kodsync(
  config: SyncConfig(
    appId: folderTestApp,
    server: Uri.parse('https://sync.test'),
    client: 'notes/1',
    platform: 'test',
    deviceName: name,
  ),
  secrets: secrets ?? MemorySecretStore(),
  random: Random(seed),
  sleep: sleep ?? (_) async {},
  openFolder: openFolder ?? openTestFolder(verified, limits: limits),
  joinFolders: [if (folder != null) folderDescriptor(folder)],
  deviceFolder: deviceFolder,
  peerHosts: peerHosts == null ? null : () async => peerHosts,
  clock: clock,
  httpClient: httpClient,
);

/// A folder pool with its devices. `devices[0]` owns it; each other device
/// joined through the owner, and each has its own adapter.
class FolderGroup {
  FolderGroup(
    this.folder,
    this.devices,
    this.adapters,
    this.secrets,
    this.poolId,
    this.wordsText,
  );

  final MemoryFolderStore folder;

  /// The pool id and the kit words the owner was shown at creation.
  final String poolId;
  final String wordsText;
  final List<Kodsync> devices;
  final List<MemoryAdapter> adapters;

  /// Each device's secret store, which holds its pool keys.
  final List<SecretStore> secrets;

  Kodsync get owner => devices[0];
  MemoryAdapter get ownerAdapter => adapters[0];

  Future<void> syncAll() async {
    for (var i = 0; i < devices.length; i++) {
      await devices[i].sync(adapters[i]);
    }
  }
}

/// Makes a folder pool of [count] devices. Each joiner takes its own archive,
/// so the owner's archive and the joiners' never share state.
Future<FolderGroup> folderGroup(
  int count, {
  int seed = 1,
  MemoryFolderStore? folder,
  DateTime Function()? clock,
  FeedArchive? ownerArchive,
  Future<void> Function(Duration)? ownerSleep,
  Map<int, FeedArchive> joinerArchives = const {},
  bool productionJoiners = false,
  http.Client? ownerHttpClient,
}) async {
  final store = folder ?? MemoryFolderStore();
  final secrets = <SecretStore>[MemorySecretStore()];
  final owner = folderDevice(
    'owner',
    seed,
    secrets: secrets[0],
    archive: ownerArchive,
    clock: clock,
    sleep: ownerSleep,
    httpClient: ownerHttpClient,
  );
  await owner.open();
  final kit = await owner.createPool(
    routes: [PoolRoute.folder(folderDescriptor(store))],
  );
  final devices = [owner];
  final adapters = [MemoryAdapter()];
  for (var i = 1; i < count; i++) {
    secrets.add(MemorySecretStore());
    final joiner = folderDevice(
      'member$i',
      seed + i,
      secrets: secrets[i],
      folder: store,
      archive: joinerArchives[i],
      clock: clock,
      peerHosts: productionJoiners ? null : const [],
    );
    await joiner.open();
    final adapter = MemoryAdapter();
    final offer = await joiner.openOffer(adapter: adapter);
    final approval = await owner.approveOffer(
      await owner.readOffer(offer.qrText),
    );
    final (incoming, _) = await admitOffer(owner, approval, joiner, offer);
    await joiner.acceptWelcome(
      incoming!,
      digits: incoming.digits,
      adapter: adapter,
    );
    devices.add(joiner);
    adapters.add(adapter);
  }
  return FolderGroup(
    store,
    devices,
    adapters,
    secrets,
    kit.poolId,
    kit.wordsText,
  );
}
