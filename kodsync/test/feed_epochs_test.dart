import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart' show PoolRoute;
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/chain_state.dart' show kRecoveryMinWait;
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_epochs.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:kodsync/src/folder_clock.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/pool_store.dart';
import 'package:kodsync/src/wrap.dart';

import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/utf8_bytes.dart';

const _app = 'notes';
const _pool = 'K7M2XD4RTPV9QW3H';
const _owner = 'OWNERAAAAAAAAAAAAAAAAA';
const _bob = 'BOBAAAAAAAAAAAAAAAAAAA';
const _carol = 'CAROLAAAAAAAAAAAAAAAAA';
const _dave = 'DAVEAAAAAAAAAAAAAAAAAA';

final Random _rnd = Random(29);

SignKey _sign(int b) =>
    SignKey.fromSeed(Uint8List.fromList(List.filled(32, b)));

KemKey _box(int b) => KemKey.fromSeed(Uint8List.fromList(List.filled(64, b)));

Uint8List _kitRoot = Uint8List.fromList(List.filled(64, 7));

/// The keys of the test kit: its signing and box keys, and the wrap key the
/// words' root derives.
typedef _TestKit = ({SignKey sign, KemKey box, Uint8List wrapKey});

/// A folder in memory: write once, as the folder contract says.
class _MemoryFolder implements FolderStore {
  final Map<String, Uint8List> files = {};

  @override
  Future<List<String>> list(String dir) async => const [];

  @override
  Future<Uint8List?> read(String path) async => files[path];

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    if (files.containsKey(path)) return false;
    files[path] = bytes;
    return true;
  }

  @override
  Future<void> delete(String path) async => files.remove(path);

  @override
  Future<int?> modifiedMs(String path) async => null;
}

/// A folder whose provider stamps every recover-start anchor at the epoch and
/// every probe now, as a provider that backdated the anchor would.
class _LyingFolder extends _MemoryFolder {
  @override
  Future<int?> modifiedMs(String path) async =>
      path.startsWith('recover/') ? 0 : DateTime.now().millisecondsSinceEpoch;
}

/// Appends chain entries the way a member would, each naming the one before.
class _Chain {
  Uint8List head = ChainHead.zeroHash;
  int seq = 0;
  final List<Uint8List> raw = [];

  /// The next entry, not yet part of the chain: a refused entry must not
  /// advance the head, or every later entry would name a head that never held.
  Future<Uint8List> make({
    required ChainKind kind,
    required String actor,
    required Uint8List payload,
    required SignKey signer,
  }) => buildChainEntry(
    app: _app,
    poolId: _pool,
    seq: seq,
    prev: head,
    kind: kind,
    actor: actor,
    payload: payload,
    signer: signer,
    random: _rnd,
  );

  Future<Uint8List> add({
    required ChainKind kind,
    required String actor,
    required Uint8List payload,
    required SignKey signer,
  }) async {
    final bytes = await make(
      kind: kind,
      actor: actor,
      payload: payload,
      signer: signer,
    );
    head = await ChainEntry.parse(bytes).hash();
    seq++;
    raw.add(bytes);
    return bytes;
  }
}

/// Owner, Bob, Carol and a kit, admitted in that order at seqs 1 to 3.
class _Pool {
  late SignKey owner;
  late SignKey bob;
  late SignKey carol;
  late SignKey kitSign;
  late KemKey ownerBox;
  late KemKey bobBox;
  late KemKey carolBox;
  late _TestKit kit;
  final chain = _Chain();
  final folder = _MemoryFolder();
  final Uint8List key1 = Uint8List.fromList(List.filled(64, 3));

  Future<void> build() async {
    owner = _sign(1);
    bob = _sign(2);
    carol = _sign(3);
    ownerBox = _box(11);
    bobBox = _box(12);
    carolBox = _box(13);
    kit = (
      sign: SignKey.fromSeed(Uint8List.fromList(List.filled(32, 41))),
      box: KemKey.fromSeed(Uint8List.fromList(List.filled(64, 42))),
      wrapKey: await derive(_kitRoot, 'recovery-wrap', [_app, _pool]),
    );
    kitSign = kit.sign;
    await chain.add(
      kind: ChainKind.genesis,
      actor: _owner,
      signer: owner,
      payload: ChainPayload.genesis(
        kitWrapCommit: Uint8List(64),
        kitPackage: Uint8List(366),
        deviceId: _owner,
        signPub: owner.publicKey,
        boxPub: ownerBox.publicKey,
        kitSignPub: kit.sign.publicKey,
        kitId: Uint8List(32),
        kitBoxPub: kit.box.publicKey,
      ),
    );
    await chain.add(
      kind: ChainKind.add,
      actor: _owner,
      signer: owner,
      payload: ChainPayload.add(
        deviceId: _bob,
        signPub: bob.publicKey,
        boxPub: bobBox.publicKey,
      ),
    );
    await chain.add(
      kind: ChainKind.add,
      actor: _owner,
      signer: owner,
      payload: ChainPayload.add(
        deviceId: _carol,
        signPub: carol.publicKey,
        boxPub: carolBox.publicKey,
      ),
    );
    final genesisAuth = await recoveryEpochAuth(
      kitKey: _kitRoot,
      app: _app,
      poolId: _pool,
      firstKey: key1,
    );
    folder.files[wrapPath(1, null, kRecoveryRecipient)] = await wrapEpochKey(
      app: _app,
      poolId: _pool,
      recipient: kRecoveryRecipient,
      recipientPub: kit.box.publicKey,
      chain: kit.wrapKey,
      epochKey: EpochKey(
        epoch: 1,
        key: key1,
        auth: genesisAuth,
        naming: await poolNaming(_app, _pool, key1),
      ),
      random: _rnd,
    );
  }

  /// Removes bob, so carol stays and a rotation is due.
  Future<void> dueByRemoval() => chain.add(
    kind: ChainKind.remove,
    actor: _owner,
    signer: owner,
    payload: ChainPayload.remove(deviceId: _bob),
  );

  Future<ChainView> view(Iterable<Uint8List> raw, {RecoveryElapsed? elapsed}) =>
      evaluateChain(
        app: _app,
        poolId: _pool,
        raw: raw,
        recoveryElapsed: elapsed,
      );

  Future<Uint8List> record(
    PoolKeys keys,
    String id,
    String text,
    String writer,
  ) async {
    final v = await sealRecordVersion(
      writerHead: ChainHead(0, ChainHead.zeroHash),
      keys: keys,
      collection: 'notes',
      localId: id,
      body: Uint8List.fromList(utf8Bytes(text)),
      modifiedMs: 1,
      schema: 1,
      writerDeviceId: writer,
      parents: const [],
      random: _rnd,
    );
    return v.encode();
  }
}

Future<Uint8List> _segment(
  String device,
  SignKey signer,
  int seq,
  Uint8List prev,
  List<FeedEntry> entries,
) => buildSegment(
  app: _app,
  poolId: _pool,
  deviceId: device,
  seq: seq,
  prev: prev,
  entries: entries,
  signer: signer,
  random: _rnd,
);

FeedEntry _chainEntry(Uint8List raw) => FeedEntry(FeedKind.chain, raw);

/// A countersign by [key] of the recovery for [device] that [startRaw] opens.
Future<Uint8List> _attestWith(
  SignKey key,
  String device,
  Uint8List startRaw,
) async => cmsSign(
  await chainRecoverAttestMessage(
    app: _app,
    poolId: _pool,
    deviceId: device,
    startHash: await sha512(startRaw),
  ),
  key,
  _rnd,
);

void main() {
  late _Pool p;

  setUp(() async {
    p = _Pool();
    await p.build();
  });

  group('epoch rotation', () {
    test(
      'a removed device cannot read the epoch rotated after its removal',
      () async {
        final before = await p.view(p.chain.raw);
        final remove = await p.chain.add(
          kind: ChainKind.remove,
          actor: _owner,
          signer: p.owner,
          payload: ChainPayload.remove(deviceId: _bob),
        );
        final afterRemove = await p.view(p.chain.raw);
        expect(before.epoch, 1);
        expect(afterRemove.isActive(_bob), isFalse);

        final rot = await rotateEpoch(
          app: _app,
          poolId: _pool,
          keys: PoolKeys(
            app: _app,
            poolId: _pool,
            naming: await poolNaming(_app, _pool, p.key1),
            epochs: {1: p.key1},
          ),
          chain: afterRemove,
          kitWrapKey: p.kit.wrapKey,
          random: _rnd,
        );
        expect(rot.wraps.keys.any((k) => k.contains('/$_bob.wrap')), isFalse);
        final rotateRaw = await p.chain.add(
          kind: ChainKind.rotate,
          actor: _owner,
          signer: p.owner,
          payload: ChainPayload.rotate(
            epoch: rot.epoch,
            authHash: rot.authHash,
          ),
        );
        p.folder.files.addAll(rot.wraps);

        final view = await p.view(p.chain.raw);
        expect(view.epoch, 2);
        expect(view.rotations[2]!.authHash, equals(rot.authHash));
        expect(remove, isNotEmpty);
        expect(rotateRaw, isNotEmpty);

        final bobKeys = <int, Uint8List>{1: p.key1};
        await openEpochs(
          app: _app,
          poolId: _pool,
          chain: view,
          store: p.folder,
          recipient: _bob,
          box: _box(12),
          held: bobKeys,
        );
        expect(bobKeys.keys, [1]);

        final carolKeys = <int, Uint8List>{1: p.key1};
        await openEpochs(
          app: _app,
          poolId: _pool,
          chain: view,
          store: p.folder,
          recipient: _carol,
          box: p.carolBox,
          held: carolKeys,
        );
        expect(carolKeys[2], equals(rot.key));

        final newRecord = await p.record(
          PoolKeys(
            app: _app,
            poolId: _pool,
            naming: await poolNaming(_app, _pool, p.key1),
            epochs: {1: p.key1, 2: rot.key},
          ),
          'a',
          'after removal',
          _owner,
        );
        final recordId = await PoolKeys(
          app: _app,
          poolId: _pool,
          naming: await poolNaming(_app, _pool, p.key1),
          epochs: {1: p.key1},
        ).recordId('notes', 'a');
        await expectLater(
          openRecordData(
            keys: PoolKeys(
              app: _app,
              poolId: _pool,
              naming: await poolNaming(_app, _pool, p.key1),
              epochs: bobKeys,
            ),
            recordId: recordId,
            data: RecordVersion.parse(newRecord).envelope,
          ),
          throwsA(isA<IntegrityException>()),
        );
        final opened = await openRecordData(
          keys: PoolKeys(
            app: _app,
            poolId: _pool,
            naming: await poolNaming(_app, _pool, p.key1),
            epochs: carolKeys,
          ),
          recordId: recordId,
          data: RecordVersion.parse(newRecord).envelope,
        );
        expect(utf8.decode(opened.body), 'after removal');
      },
    );

    test('a device refuses an epoch that names another pool key, even when '
        'it reopens after a restart', () async {
      await p.dueByRemoval();
      final forged = Uint8List.fromList(List.filled(kNamingBytes, 7));
      final view = await p.view(p.chain.raw);
      final rot = await rotateEpoch(
        app: _app,
        poolId: _pool,
        keys: PoolKeys(
          app: _app,
          poolId: _pool,
          naming: forged,
          epochs: {1: p.key1},
        ),
        chain: view,
        kitWrapKey: p.kit.wrapKey,
        random: _rnd,
      );
      await p.chain.add(
        kind: ChainKind.rotate,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.rotate(epoch: rot.epoch, authHash: rot.authHash),
      );
      p.folder.files.addAll(rot.wraps);
      final rotated = await p.view(p.chain.raw);
      // What the device persisted when it first opened epoch 1.
      final persisted = await poolNaming(_app, _pool, p.key1);

      await expectLater(
        openEpochs(
          app: _app,
          poolId: _pool,
          chain: rotated,
          store: p.folder,
          recipient: _carol,
          box: p.carolBox,
          held: {1: p.key1},
          naming: persisted,
          auths: {},
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    /// Removes a member and rotates to epoch 2: the honest wrap for carol.
    Future<({Uint8List honest, String path})> rotatedTo2() async {
      await p.chain.add(
        kind: ChainKind.remove,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.remove(deviceId: _bob),
      );
      final rot = await rotateEpoch(
        app: _app,
        poolId: _pool,
        keys: PoolKeys(
          app: _app,
          poolId: _pool,
          naming: await poolNaming(_app, _pool, p.key1),
          epochs: {1: p.key1},
        ),
        chain: await p.view(p.chain.raw),
        kitWrapKey: p.kit.wrapKey,
        random: _rnd,
      );
      await p.chain.add(
        kind: ChainKind.rotate,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.rotate(epoch: 2, authHash: rot.authHash),
      );
      final path = wrapPath(2, rot.authHash, _carol);
      return (honest: rot.wraps[path]!, path: path);
    }

    test('a rotation refuses to seal under a held key the chain does not bind '
        'for its epoch', () async {
      await rotatedTo2();
      // A key at epoch 2 from a rotate that lost its fork, with its own auth.
      final losing = Uint8List.fromList(List.filled(32, 9));
      await expectLater(
        rotateEpoch(
          app: _app,
          poolId: _pool,
          keys: PoolKeys(
            app: _app,
            poolId: _pool,
            naming: await poolNaming(_app, _pool, p.key1),
            epochs: {1: p.key1, 2: losing},
            auths: {2: Uint8List(64)},
          ),
          chain: await p.view(p.chain.raw),
          kitWrapKey: p.kit.wrapKey,
          random: _rnd,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a junk wrap on one route does not stop the honest wrap another route '
        'holds', () async {
      final r = await rotatedTo2();
      final junk = Uint8List.fromList(List.filled(r.honest.length, 3));
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(
          const PoolRoute.peers(),
          MemoryFolderStore()..files[r.path] = junk,
        ),
        OpenRoute(
          const PoolRoute.peers(),
          MemoryFolderStore()..files[r.path] = r.honest,
        ),
      ]);
      final held = {1: p.key1};
      await openEpochs(
        app: _app,
        poolId: _pool,
        chain: await p.view(p.chain.raw),
        store: store,
        recipient: _carol,
        box: p.carolBox,
        held: held,
      );
      expect(held.keys, [1, 2]);
    });

    test('a copy that opens under another naming key does not stop the honest '
        'copy behind it', () async {
      final r = await rotatedTo2();
      final honest = await unwrapEpochKey(
        app: _app,
        poolId: _pool,
        recipient: _carol,
        box: p.carolBox,
        chain: p.key1,
        epoch: 2,
        blob: r.honest,
      );
      // A copy sealed under the same epoch key and auth, but another naming key.
      final forged = await wrapEpochKey(
        app: _app,
        poolId: _pool,
        recipient: _carol,
        recipientPub: p.carolBox.publicKey,
        chain: p.key1,
        epochKey: EpochKey(
          epoch: 2,
          key: honest.key,
          naming: Uint8List.fromList(List.filled(kNamingBytes, 7)),
          auth: honest.auth,
        ),
        random: _rnd,
      );
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(
          const PoolRoute.peers(),
          MemoryFolderStore()..files[r.path] = forged,
        ),
        OpenRoute(
          const PoolRoute.peers(),
          MemoryFolderStore()..files[r.path] = r.honest,
        ),
      ]);
      final held = {1: p.key1};
      await openEpochs(
        app: _app,
        poolId: _pool,
        chain: await p.view(p.chain.raw),
        store: store,
        recipient: _carol,
        box: p.carolBox,
        held: held,
        naming: await poolNaming(_app, _pool, p.key1),
        auths: {},
      );
      expect(held[2], honest.key);
    });

    test('a copy that opens with an auth the chain did not commit to does not '
        'stop the honest copy behind it', () async {
      final r = await rotatedTo2();
      final honest = await unwrapEpochKey(
        app: _app,
        poolId: _pool,
        recipient: _carol,
        box: p.carolBox,
        chain: p.key1,
        epoch: 2,
        blob: r.honest,
      );
      // Sealed under the epoch 1 key a removed member kept, with a key and
      // auth of its own choosing.
      final forged = await wrapEpochKey(
        app: _app,
        poolId: _pool,
        recipient: _carol,
        recipientPub: p.carolBox.publicKey,
        chain: p.key1,
        epochKey: EpochKey(
          epoch: 2,
          key: Uint8List.fromList(List.filled(honest.key.length, 9)),
          naming: honest.naming,
          auth: Uint8List.fromList(List.filled(honest.auth.length, 9)),
        ),
        random: _rnd,
      );
      final store = PoolStore(MemoryFolderStore(), [
        OpenRoute(
          const PoolRoute.peers(),
          MemoryFolderStore()..files[r.path] = forged,
        ),
        OpenRoute(
          const PoolRoute.peers(),
          MemoryFolderStore()..files[r.path] = r.honest,
        ),
      ]);
      final held = {1: p.key1};
      final auths = <int, Uint8List>{};
      await openEpochs(
        app: _app,
        poolId: _pool,
        chain: await p.view(p.chain.raw),
        store: store,
        recipient: _carol,
        box: p.carolBox,
        held: held,
        naming: await poolNaming(_app, _pool, p.key1),
        auths: auths,
      );
      expect(held[2], honest.key);
      expect(auths[2], honest.auth);
    });

    test(
      'a wrap no copy opens is refused with the first copy\'s failure',
      () async {
        final r = await rotatedTo2();
        final junk = Uint8List.fromList(List.filled(r.honest.length, 3));
        final store = PoolStore(MemoryFolderStore(), [
          OpenRoute(
            const PoolRoute.peers(),
            MemoryFolderStore()..files[r.path] = junk,
          ),
          OpenRoute(
            const PoolRoute.peers(),
            MemoryFolderStore()..files[r.path] = junk,
          ),
        ]);
        await expectLater(
          openEpochs(
            app: _app,
            poolId: _pool,
            chain: await p.view(p.chain.raw),
            store: store,
            recipient: _carol,
            box: p.carolBox,
            held: {1: p.key1},
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('a tampered wrap is refused, and a wrap the chain does not vouch for '
        'is refused', () async {
      final removed = await p.chain.add(
        kind: ChainKind.remove,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.remove(deviceId: _bob),
      );
      expect(removed, isNotEmpty);
      final view0 = await p.view(p.chain.raw);
      final rot = await rotateEpoch(
        app: _app,
        poolId: _pool,
        keys: PoolKeys(
          app: _app,
          poolId: _pool,
          naming: await poolNaming(_app, _pool, p.key1),
          epochs: {1: p.key1},
        ),
        chain: view0,
        kitWrapKey: p.kit.wrapKey,
        random: _rnd,
      );
      await p.chain.add(
        kind: ChainKind.rotate,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.rotate(epoch: 2, authHash: rot.authHash),
      );
      final carolPath = wrapPath(2, rot.authHash, _carol);
      p.folder.files.addAll(rot.wraps);

      // A byte flipped in the sealed wrap: the open fails.
      final good = p.folder.files[carolPath]!;
      final tampered = Uint8List.fromList(good)..[good.length - 1] ^= 1;
      p.folder.files[carolPath] = tampered;
      final view = await p.view(p.chain.raw);
      await expectLater(
        openEpochs(
          app: _app,
          poolId: _pool,
          chain: view,
          store: p.folder,
          recipient: _carol,
          box: p.carolBox,
          held: {1: p.key1},
        ),
        throwsA(isA<IntegrityException>()),
      );

      // A wrap sealed under an auth the chain never committed to. The owner
      // holds epoch 1, so it can make an auth that verifies against it; the
      // chain's SHA-512 commitment is what refuses it.
      final forgedKey = Uint8List.fromList(List.filled(64, 9));
      final forgedAuth = await epochAuth(
        app: _app,
        poolId: _pool,
        epoch: 2,
        key: forgedKey,
        chainHead: view.head!.hash,
        previousKey: p.key1,
      );
      p.folder.files[carolPath] = await wrapEpochKey(
        app: _app,
        poolId: _pool,
        recipient: _carol,
        recipientPub: p.carolBox.publicKey,
        chain: p.key1,
        epochKey: EpochKey(
          epoch: 2,
          key: forgedKey,
          auth: forgedAuth,
          naming: await poolNaming(_app, _pool, p.key1),
        ),
        random: _rnd,
      );
      await expectLater(
        openEpochs(
          app: _app,
          poolId: _pool,
          chain: view,
          store: p.folder,
          recipient: _carol,
          box: p.carolBox,
          held: {1: p.key1},
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('an auth made over another chain head is refused even when its commitment is in the chain', () async {
      await p.dueByRemoval();
      // The owner writes a rotate entry that commits to an auth made over the
      // wrong head. The commitment matches the auth, so only the head inside
      // the auth can refuse it.
      final forgedKey = Uint8List.fromList(List.filled(64, 9));
      final auth = await epochAuth(
        app: _app,
        poolId: _pool,
        epoch: 2,
        key: forgedKey,
        chainHead: ChainHead.zeroHash,
        previousKey: p.key1,
      );
      final authHash = await epochCommitment(
        epoch: 2,
        key: forgedKey,
        naming: await poolNaming(_app, _pool, p.key1),
        auth: auth,
      );
      await p.chain.add(
        kind: ChainKind.rotate,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.rotate(epoch: 2, authHash: authHash),
      );
      p.folder.files[wrapPath(2, authHash, _carol)] = await wrapEpochKey(
        app: _app,
        poolId: _pool,
        recipient: _carol,
        recipientPub: p.carolBox.publicKey,
        chain: p.key1,
        epochKey: EpochKey(
          epoch: 2,
          key: forgedKey,
          auth: auth,
          naming: await poolNaming(_app, _pool, p.key1),
        ),
        random: _rnd,
      );

      final view = await p.view(p.chain.raw);
      expect(view.epoch, 2);
      await expectLater(
        openEpochs(
          app: _app,
          poolId: _pool,
          chain: view,
          store: p.folder,
          recipient: _carol,
          box: p.carolBox,
          held: {1: p.key1},
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test(
      'the kit opens every epoch from its own words and first key',
      () async {
        await p.dueByRemoval();
        final view0 = await p.view(p.chain.raw);
        final rot = await rotateEpoch(
          app: _app,
          poolId: _pool,
          keys: PoolKeys(
            app: _app,
            poolId: _pool,
            naming: await poolNaming(_app, _pool, p.key1),
            epochs: {1: p.key1},
          ),
          chain: view0,
          kitWrapKey: p.kit.wrapKey,
          random: _rnd,
        );
        await p.chain.add(
          kind: ChainKind.rotate,
          actor: _owner,
          signer: p.owner,
          payload: ChainPayload.rotate(epoch: 2, authHash: rot.authHash),
        );
        p.folder.files.addAll(rot.wraps);
        final view = await p.view(p.chain.raw);

        final held = <int, Uint8List>{};
        await openEpochs(
          app: _app,
          poolId: _pool,
          chain: view,
          store: p.folder,
          recipient: kRecoveryRecipient,
          box: p.kit.box,
          held: held,
          kitWrapKey: p.kit.wrapKey,
          kitRoot: _kitRoot,
        );
        expect(held[1], equals(p.key1));
        expect(held[2], equals(rot.key));
      },
    );

    test(
      'the kit refuses a first key that its root does not vouch for',
      () async {
        final view = await p.view(p.chain.raw);
        await expectLater(
          openEpochs(
            app: _app,
            poolId: _pool,
            chain: view,
            store: p.folder,
            recipient: kRecoveryRecipient,
            box: p.kit.box,
            held: {},
            kitWrapKey: p.kit.wrapKey,
            kitRoot: Uint8List.fromList(List.filled(64, 8)),
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );
  });

  group('kit recovery', () {
    /// A recovery start for [device], signed by the kit, at the chain head.
    Future<Uint8List> startFor(String device, SignKey signer, KemKey box) =>
        p.chain.add(
          kind: ChainKind.recoverStart,
          actor: kKitActor,
          signer: p.kitSign,
          payload: ChainPayload.recoverStart(
            deviceId: device,
            signPub: signer.publicKey,
            boxPub: box.publicKey,
          ),
        );

    test('a recovery starts under the kit signature and completes into a '
        'member once a member countersigns it', () async {
      final dave = _sign(4);
      final daveBox = _box(14);
      final start = await startFor(_dave, dave, daveBox);
      final attest = await _attestWith(p.carol, _dave, start);
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(
          deviceId: _dave,
          attester: _carol,
          attestSig: attest,
        ),
      );
      // The minimum wait applies to a countersign too; this test is about the
      // countersign, so the wait is taken as elapsed.
      final view = await p.view(p.chain.raw, elapsed: (_) async => true);
      expect(view.pendingRecovery, isNull);
      expect(view.isActive(_dave), isTrue);
      expect(view.members[_dave]!.signPub, equals(dave.publicKey));
    });

    test('a recovery does not complete without a countersign or an elapsed '
        'wait', () async {
      final dave = _sign(4);
      await startFor(_dave, dave, _box(14));
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(deviceId: _dave),
      );
      final view = await p.view(p.chain.raw);
      expect(view.pendingRecovery?.id, _dave);
      expect(view.isActive(_dave), isFalse);
      expect(view.head!.seq, 3);
    });

    test('a recovery completes when the outside clock says the wait has '
        'elapsed for its start', () async {
      final dave = _sign(4);
      final start = await startFor(_dave, dave, _box(14));
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(deviceId: _dave),
      );
      final asked = <Uint8List>[];
      final view = await p.view(
        p.chain.raw,
        elapsed: (h) async {
          asked.add(h);
          return true;
        },
      );
      expect(view.isActive(_dave), isTrue);
      expect(asked, [await sha512(start)]);
    });

    test('an outside clock that has not reached 72 hours does not complete '
        'it', () async {
      final dave = _sign(4);
      await startFor(_dave, dave, _box(14));
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(deviceId: _dave),
      );
      final view = await p.view(p.chain.raw, elapsed: (_) async => false);
      expect(view.isActive(_dave), isFalse);
      expect(view.pendingRecovery?.id, _dave);
    });

    test(
      'a peer pool, with no outside clock, completes on a countersign alone',
      () async {
        final dave = _sign(4);
        final start = await startFor(_dave, dave, _box(14));
        final attest = await _attestWith(p.carol, _dave, start);
        await p.chain.add(
          kind: ChainKind.recoverComplete,
          actor: kKitActor,
          signer: p.kitSign,
          payload: ChainPayload.recoverComplete(
            deviceId: _dave,
            attester: _carol,
            attestSig: attest,
          ),
        );
        final view = await p.view(p.chain.raw);
        expect(view.pendingRecovery, isNull);
        expect(view.isActive(_dave), isTrue);
      },
    );

    test(
      'a folder pool keeps its provider wait on top of a countersign',
      () async {
        final dave = _sign(4);
        final start = await startFor(_dave, dave, _box(14));
        final attest = await _attestWith(p.carol, _dave, start);
        await p.chain.add(
          kind: ChainKind.recoverComplete,
          actor: kKitActor,
          signer: p.kitSign,
          payload: ChainPayload.recoverComplete(
            deviceId: _dave,
            attester: _carol,
            attestSig: attest,
          ),
        );
        final view = await p.view(p.chain.raw, elapsed: (_) async => false);
        expect(view.isActive(_dave), isFalse);
      },
    );

    test('a countersign by a device that is not a member is refused', () async {
      final dave = _sign(4);
      final start = await startFor(_dave, dave, _box(14));
      final outsider = _sign(9);
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(
          deviceId: _dave,
          attester: 'OUTSIDERAAAAAAAAAAAAAA',
          attestSig: await _attestWith(outsider, _dave, start),
        ),
      );
      final view = await p.view(p.chain.raw);
      expect(view.isActive(_dave), isFalse);
      expect(view.pendingRecovery?.id, _dave);
    });

    test(
      'a countersign for another recovery of the same device is refused',
      () async {
        final dave = _sign(4);
        final earlier = await startFor(_dave, dave, _box(14));
        await p.chain.add(
          kind: ChainKind.recoverCancel,
          actor: _carol,
          signer: p.carol,
          payload: ChainPayload.remove(deviceId: _dave),
        );
        // A veto stands until the owner replaces the refused kit.
        final newKit = _sign(9);
        await p.chain.add(
          kind: ChainKind.kit,
          actor: _owner,
          signer: p.owner,
          payload: ChainPayload.kit(
            wrapCommit: Uint8List(64),
            signPub: newKit.publicKey,
            kitId: Uint8List(32),
            kitPackage: Uint8List(366),
            boxPub: (_box(16)).publicKey,
          ),
        );
        p.kitSign = newKit;
        await startFor(_dave, dave, _box(14));
        await p.chain.add(
          kind: ChainKind.recoverComplete,
          actor: kKitActor,
          signer: p.kitSign,
          payload: ChainPayload.recoverComplete(
            deviceId: _dave,
            attester: _carol,
            attestSig: await _attestWith(p.carol, _dave, earlier),
          ),
        );
        final view = await p.view(p.chain.raw);
        expect(view.isActive(_dave), isFalse);
        expect(view.pendingRecovery?.id, _dave);
      },
    );

    test(
      'a member waits 72 hours on its own clock before it countersigns',
      () async {
        final key = _sign(7);
        final start = Uint8List.fromList(List.filled(64, 1));
        Future<Uint8List?> ask({required int now}) => countersignRecovery(
          key: key,
          app: _app,
          poolId: _pool,
          deviceId: _dave,
          startHash: start,
          firstSeenMs: 0,
          nowMs: now,
          random: _rnd,
        );
        expect(await ask(now: kRecoveryMinWait.inMilliseconds - 1), isNull);
        final signed = await ask(now: kRecoveryMinWait.inMilliseconds);
        expect(signed, isNotNull);
        expect(
          await wireVerifies(
            key.publicKey,
            await chainRecoverAttestMessage(
              app: _app,
              poolId: _pool,
              deviceId: _dave,
              startHash: start,
            ),
            signed!,
          ),
          isTrue,
        );
      },
    );

    test('a member veto cancels a recovery before it completes', () async {
      final dave = _sign(4);
      await startFor(_dave, dave, _box(14));
      await p.chain.add(
        kind: ChainKind.recoverCancel,
        actor: _carol,
        signer: p.carol,
        payload: ChainPayload.remove(deviceId: _dave),
      );
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(deviceId: _dave),
      );
      final view = await p.view(p.chain.raw);
      expect(view.pendingRecovery, isNull);
      expect(view.members.containsKey(_dave), isFalse);
      // The complete after the veto is not part of the chain.
      expect(view.head!.seq, 4);
    });

    test('a veto stops only the recovery it names', () async {
      final dave = _sign(4);
      await startFor(_dave, dave, _box(14));
      await p.chain.add(
        kind: ChainKind.recoverCancel,
        actor: _carol,
        signer: p.carol,
        payload: ChainPayload.remove(deviceId: 'ERINAAAAAAAAAAAAAAAAAA'),
      );
      final view = await p.view(p.chain.raw);
      expect(view.pendingRecovery?.id, _dave);
      expect(view.head!.seq, 3);
    });

    test('a member cannot start a recovery, and the kit cannot veto', () async {
      final dave = _sign(4);
      final memberStart = await p.chain.make(
        kind: ChainKind.recoverStart,
        actor: _bob,
        signer: p.bob,
        payload: ChainPayload.recoverStart(
          deviceId: _dave,
          signPub: dave.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      final view = await p.view([...p.chain.raw, memberStart]);
      expect(view.pendingRecovery, isNull);
      expect(view.head!.seq, 2);

      final kitStart = await p.chain.add(
        kind: ChainKind.recoverStart,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverStart(
          deviceId: _dave,
          signPub: dave.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      await p.chain.add(
        kind: ChainKind.recoverCancel,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.remove(deviceId: _dave),
      );
      final view2 = await p.view([...p.chain.raw]);
      expect(kitStart, isNotEmpty);
      expect(view2.pendingRecovery?.id, _dave);
      expect(view2.head!.seq, 3);
    });

    test('a second recovery cannot open while one is pending', () async {
      final dave = _sign(4);
      final erin = _sign(5);
      await startFor(_dave, dave, _box(14));
      await startFor('ERINAAAAAAAAAAAAAAAAAA', erin, _box(15));
      final view = await p.view(p.chain.raw);
      expect(view.pendingRecovery?.id, _dave);
      expect(view.head!.seq, 3);
    });

    test('a recovery completes only for the device it started for', () async {
      final dave = _sign(4);
      await startFor(_dave, dave, _box(14));
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(
          deviceId: 'ERINAAAAAAAAAAAAAAAAAA',
        ),
      );
      final view = await p.view(p.chain.raw);
      expect(view.members.containsKey('ERINAAAAAAAAAAAAAAAAAA'), isFalse);
      expect(view.pendingRecovery?.id, _dave);
    });

    test('a member\'s wait counts on its own clock from first sight', () {
      const start = 1000;
      expect(
        recoveryWaitElapsed(
          firstSeenMs: start,
          nowMs: start + kRecoveryMinWait.inMilliseconds - 1,
        ),
        isFalse,
      );
      expect(
        recoveryWaitElapsed(
          firstSeenMs: start,
          nowMs: start + kRecoveryMinWait.inMilliseconds,
        ),
        isTrue,
      );
    });
  });

  group('rekey and owner transfer', () {
    test(
      'a rekey moves the device to new keys under its own new signature',
      () async {
        final fresh = _sign(21);
        final freshBox = _box(22);
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: p.chain.seq,
          prev: p.chain.head,
          actor: _carol,
          newSigner: fresh,
          signPub: fresh.publicKey,
          boxPub: freshBox.publicKey,
          fromSeq: 1,
          random: _rnd,
        );
        await p.chain.add(
          kind: ChainKind.rekey,
          actor: _carol,
          signer: p.carol,
          payload: payload,
        );
        final view = await p.view(p.chain.raw);
        expect(view.members[_carol]!.signPub, equals(fresh.publicKey));
        expect(view.members[_carol]!.boxPub, equals(freshBox.publicKey));
        expect(view.head!.seq, 3);
      },
    );

    test(
      'a rekey whose new key did not sign its position is refused',
      () async {
        final fresh = _sign(21);
        final impostor = _sign(31);
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: p.chain.seq,
          prev: p.chain.head,
          actor: _carol,
          newSigner: impostor,
          signPub: fresh.publicKey,
          boxPub: (_box(22)).publicKey,
          fromSeq: 1,
          random: _rnd,
        );
        await p.chain.add(
          kind: ChainKind.rekey,
          actor: _carol,
          signer: p.carol,
          payload: payload,
        );
        final view = await p.view(p.chain.raw);
        expect(view.members[_carol]!.signPub, equals(p.carol.publicKey));
        expect(view.head!.seq, 2);
      },
    );

    test('a rekeyed device\'s segments verify under the new key, and its '
        'older ones still count', () async {
      final fresh = _sign(21);
      final freshBox = _box(22);
      final chainSoFar = [...p.chain.raw];
      final ownerSeg = await _segment(_owner, p.owner, 0, ChainHead.zeroHash, [
        for (final raw in chainSoFar) _chainEntry(raw),
      ]);
      final oldSeg = await _segment(_carol, p.carol, 0, ChainHead.zeroHash, [
        FeedEntry(
          FeedKind.record,
          RecordVersion(
            recordId: await PoolKeys(
              app: _app,
              poolId: _pool,
              naming: await poolNaming(_app, _pool, p.key1),
              epochs: {1: p.key1},
            ).recordId('notes', 'old'),
            parents: const [],
            envelope: Uint8List(4),
          ).encode(),
        ),
      ]);
      final payload = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: p.chain.seq,
        prev: p.chain.head,
        actor: _carol,
        newSigner: fresh,
        signPub: fresh.publicKey,
        boxPub: freshBox.publicKey,
        fromSeq: 1,
        random: _rnd,
      );
      final rekeyRaw = await p.chain.add(
        kind: ChainKind.rekey,
        actor: _carol,
        signer: p.carol,
        payload: payload,
      );
      final newSeg = await _segment(_carol, fresh, 1, await sha512(oldSeg), [
        _chainEntry(rekeyRaw),
      ]);
      final archive = MemoryFeedArchive();
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [ownerSeg, oldSeg, newSeg],
        archive: archive,
      );
      expect(view.chain.isActive(_carol), isTrue);
      expect(view.refused, isEmpty);
      expect(view.rejectedSegments, 0);
      expect(await archive.highestSeq(_carol), 1);
    });

    test(
      'a superseded key cannot sign a segment after the rekey point',
      () async {
        final fresh = _sign(21);
        final freshBox = _box(22);
        final ownerSeg = await _segment(
          _owner,
          p.owner,
          0,
          ChainHead.zeroHash,
          [for (final raw in p.chain.raw) _chainEntry(raw)],
        );
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: p.chain.seq,
          prev: p.chain.head,
          actor: _carol,
          newSigner: fresh,
          signPub: fresh.publicKey,
          boxPub: freshBox.publicKey,
          fromSeq: 1,
          random: _rnd,
        );
        final rekeyRaw = await p.chain.add(
          kind: ChainKind.rekey,
          actor: _carol,
          signer: p.carol,
          payload: payload,
        );
        final oldSeg = await _segment(_carol, p.carol, 0, ChainHead.zeroHash, [
          FeedEntry(
            FeedKind.cut,
            RemovalCut(deviceId: _owner, seq: 0).encode(),
          ),
        ]);
        final stolen = await _segment(
          _carol,
          p.carol,
          1,
          await sha512(oldSeg),
          [
            FeedEntry(
              FeedKind.cut,
              RemovalCut(deviceId: _owner, seq: 0).encode(),
            ),
          ],
        );
        final honest = await _segment(_carol, fresh, 1, await sha512(oldSeg), [
          _chainEntry(rekeyRaw),
        ]);
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [ownerSeg, oldSeg, stolen, honest],
          archive: MemoryFeedArchive(),
        );
        expect(view.rejectedSegments, 1);
        expect(view.refused, isEmpty);
      },
    );

    test('a rekey that moves its start back cannot reopen seqs the old key '
        'gave up', () async {
      final fresh = _sign(21);
      final payload = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: p.chain.seq,
        prev: p.chain.head,
        actor: _carol,
        newSigner: fresh,
        signPub: fresh.publicKey,
        boxPub: (_box(22)).publicKey,
        fromSeq: 5,
        random: _rnd,
      );
      await p.chain.add(
        kind: ChainKind.rekey,
        actor: _carol,
        signer: p.carol,
        payload: payload,
      );
      final back = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: p.chain.seq,
        prev: p.chain.head,
        actor: _carol,
        newSigner: _sign(23),
        signPub: (_sign(23)).publicKey,
        boxPub: (_box(24)).publicKey,
        fromSeq: 2,
        random: _rnd,
      );
      await p.chain.add(
        kind: ChainKind.rekey,
        actor: _carol,
        signer: fresh,
        payload: back,
      );
      final view = await p.view(p.chain.raw);
      expect(view.members[_carol]!.signPub, equals(fresh.publicKey));
      expect(view.head!.seq, 3);
    });

    test(
      'the creator leaves while others remain, and the rest stay active',
      () async {
        final leave = await p.chain.make(
          kind: ChainKind.remove,
          actor: _owner,
          signer: p.owner,
          payload: ChainPayload.remove(deviceId: _owner),
        );
        final view = await p.view([...p.chain.raw, leave]);
        expect(view.isActive(_owner), isFalse);
        expect(view.isActive(_carol), isTrue);
      },
    );

    test('a rotation after the creator left wraps the members left, not the '
        'creator', () async {
      await p.chain.add(
        kind: ChainKind.remove,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.remove(deviceId: _owner),
      );
      final view = await p.view(p.chain.raw);
      final rot = await rotateEpoch(
        app: _app,
        poolId: _pool,
        keys: PoolKeys(
          app: _app,
          poolId: _pool,
          naming: await poolNaming(_app, _pool, p.key1),
          epochs: {1: p.key1},
        ),
        chain: view,
        kitWrapKey: p.kit.wrapKey,
        random: _rnd,
      );
      expect(rot.wraps.keys.any((k) => k.contains('/$_owner.wrap')), isFalse);
      expect(rot.wraps.keys.any((k) => k.contains('/$_carol.wrap')), isTrue);
    });
  });

  group('forged and tampered segments', () {
    test('a rotate that skips an epoch is not part of the chain', () async {
      await p.chain.add(
        kind: ChainKind.rotate,
        actor: _owner,
        signer: p.owner,
        payload: ChainPayload.rotate(epoch: 3, authHash: ChainHead.zeroHash),
      );
      final view = await p.view(p.chain.raw);
      expect(view.epoch, 1);
      expect(view.head!.seq, 2);
    });

    test('a kit-signed entry that is not a recovery kind is refused', () async {
      await p.chain.add(
        kind: ChainKind.add,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.add(
          deviceId: _dave,
          signPub: p.kitSign.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      final view = await p.view(p.chain.raw);
      expect(view.members.containsKey(_dave), isFalse);
      expect(view.head!.seq, 2);
    });
  });

  group('provider clock against member writes', () {
    late SignKey dave;
    late Uint8List startRaw;
    late Uint8List ownerSeg;
    late _LyingFolder store;

    /// Starts a recovery of dave, holds the start in the owner's segment 0 and
    /// publishes its anchor. The complete is added per test, so it stays loose.
    setUp(() async {
      dave = _sign(4);
      store = _LyingFolder();
      startRaw = await p.chain.add(
        kind: ChainKind.recoverStart,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverStart(
          deviceId: _dave,
          signPub: dave.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      ownerSeg = await _segment(_owner, p.owner, 0, ChainHead.zeroHash, [
        for (final raw in p.chain.raw) _chainEntry(raw),
      ]);
      await publishRecoverStart(store, startRaw);
    });

    Future<Uint8List> completeRaw({String attester = '', Uint8List? sig}) =>
        p.chain.add(
          kind: ChainKind.recoverComplete,
          actor: kKitActor,
          signer: p.kitSign,
          payload: ChainPayload.recoverComplete(
            deviceId: _dave,
            attester: attester,
            attestSig: sig,
          ),
        );

    Future<FeedView> read({
      required List<Uint8List> segments,
      required Uint8List complete,
    }) => readFeeds(
      signatures: SignatureCache(),
      app: _app,
      poolId: _pool,
      segments: segments,
      loose: [complete],
      archive: MemoryFeedArchive(),
      recoveryElapsed: folderRecoveryClock(store: store, random: _rnd),
    );

    test('a provider clock completion is refused once an active member wrote '
        'past the start', () async {
      final carolSeg = await _segment(_carol, p.carol, 0, ChainHead.zeroHash, [
        FeedEntry(
          FeedKind.seen,
          encodeSeenVector(ChainHead(0, ChainHead.zeroHash), {}),
        ),
      ]);
      final complete = await completeRaw();
      final view = await read(
        segments: [ownerSeg, carolSeg],
        complete: complete,
      );
      expect(view.chain.pendingRecovery?.id, _dave);
      expect(view.chain.isActive(_dave), isFalse);
    });

    test('a provider clock completion is accepted when no member wrote past '
        'the start', () async {
      final complete = await completeRaw();
      final view = await read(segments: [ownerSeg], complete: complete);
      expect(view.chain.isActive(_dave), isTrue);
    });

    test('a provider clock completion stays refused after a member that wrote '
        'past the start leaves', () async {
      final carolSeg0 = await _segment(_carol, p.carol, 0, ChainHead.zeroHash, [
        FeedEntry(
          FeedKind.seen,
          encodeSeenVector(ChainHead(0, ChainHead.zeroHash), {}),
        ),
      ]);
      final leave = await p.chain.add(
        kind: ChainKind.remove,
        actor: _carol,
        signer: p.carol,
        payload: ChainPayload.remove(deviceId: _carol),
      );
      final carolSeg1 = await _segment(
        _carol,
        p.carol,
        1,
        await sha512(carolSeg0),
        [_chainEntry(leave)],
      );
      final complete = await completeRaw();
      final view = await read(
        segments: [ownerSeg, carolSeg0, carolSeg1],
        complete: complete,
      );
      expect(view.chain.isActive(_carol), isFalse);
      expect(view.chain.isActive(_dave), isFalse);
      expect(view.chain.pendingRecovery?.id, _dave);
    });

    test(
      'a countersign completes the start after a member wrote past it',
      () async {
        final carolSeg = await _segment(
          _carol,
          p.carol,
          0,
          ChainHead.zeroHash,
          [
            FeedEntry(
              FeedKind.seen,
              encodeSeenVector(ChainHead(0, ChainHead.zeroHash), {}),
            ),
          ],
        );
        final complete = await completeRaw(
          attester: _carol,
          sig: await _attestWith(p.carol, _dave, startRaw),
        );
        final view = await read(
          segments: [ownerSeg, carolSeg],
          complete: complete,
        );
        expect(view.chain.isActive(_dave), isTrue);
      },
    );
  });

  group('epoch preconditions', () {
    PoolKeys keys1() => PoolKeys(
      app: _app,
      poolId: _pool,
      naming: Uint8List(32),
      epochs: {1: p.key1},
    );

    test('a later epoch has no wrap path without its auth hash', () {
      expect(() => wrapPath(2, null, _bob), throwsArgumentError);
      expect(wrapPath(1, null, _bob), 'wraps/1/genesis/$_bob.wrap');
    });

    test(
      'a rotation from keys at another epoch than the chain is refused',
      () async {
        final view = await p.view(p.chain.raw);
        final ahead = PoolKeys(
          app: _app,
          poolId: _pool,
          naming: Uint8List(32),
          epochs: {1: p.key1, 2: Uint8List(64)},
        );
        await expectLater(
          rotateEpoch(
            app: _app,
            poolId: _pool,
            keys: ahead,
            chain: view,
            kitWrapKey: p.kit.wrapKey,
            random: _rnd,
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test(
      'a chain that names an epoch without a rotate entry is refused',
      () async {
        final base = await p.view(p.chain.raw);
        final lying = ChainView(
          members: base.members,
          removedBy: base.removedBy,
          head: base.head,
          kitSignPub: base.kitSignPub,
          kitId: Uint8List(32),
          kitBoxPub: base.kitBoxPub,
          forks: const [],
          epoch: 2,
          rotations: const {},
          rotationDue: false,
          pendingRecovery: null,
          pendingRecoveryStart: null,
          entryHashes: base.entryHashes,
        );
        await expectLater(
          openEpochs(
            app: _app,
            poolId: _pool,
            chain: lying,
            store: p.folder,
            recipient: _carol,
            box: p.carolBox,
            held: {1: p.key1},
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );

    test('the kit needs its wrap key and its root to open epoch 1', () async {
      final view = await p.view(p.chain.raw);
      Future<Uint8List?> open({Uint8List? wrapKey, Uint8List? root}) =>
          openEpochs(
            app: _app,
            poolId: _pool,
            chain: view,
            store: p.folder,
            recipient: kRecoveryRecipient,
            box: p.kit.box,
            held: {},
            kitWrapKey: wrapKey,
            kitRoot: root,
          );
      await expectLater(open(), throwsArgumentError);
      await expectLater(open(wrapKey: p.kit.wrapKey), throwsArgumentError);
      await open(wrapKey: p.kit.wrapKey, root: _kitRoot);
    });

    test(
      'a member without the previous epoch key cannot open the next',
      () async {
        await p.dueByRemoval();
        final view0 = await p.view(p.chain.raw);
        final rot = await rotateEpoch(
          app: _app,
          poolId: _pool,
          keys: keys1(),
          chain: view0,
          kitWrapKey: p.kit.wrapKey,
          random: _rnd,
        );
        await p.chain.add(
          kind: ChainKind.rotate,
          actor: _owner,
          signer: p.owner,
          payload: ChainPayload.rotate(
            epoch: rot.epoch,
            authHash: rot.authHash,
          ),
        );
        p.folder.files.addAll(rot.wraps);
        final view = await p.view(p.chain.raw);
        await expectLater(
          openEpochs(
            app: _app,
            poolId: _pool,
            chain: view,
            store: p.folder,
            recipient: _carol,
            box: p.carolBox,
            held: {},
            from: 2,
          ),
          throwsA(isA<IntegrityException>()),
        );
      },
    );
  });

  group('malformed chain entries', () {
    test('bytes that are not an entry and an entry with a truncated body '
        'leave the chain as it was', () async {
      final badBody = await p.chain.make(
        kind: ChainKind.rotate,
        actor: _owner,
        signer: p.owner,
        payload: Uint8List(3),
      );
      final view = await p.view([
        Uint8List.fromList([1, 2, 3]),
        ...p.chain.raw,
        badBody,
      ]);
      expect(view.head!.seq, 2);
      expect(view.epoch, 1);
      expect(view.members.keys, containsAll([_owner, _bob, _carol]));
    });

    test('loose garbage does not disturb the contested-start check', () async {
      final dave = _sign(4);
      final startRaw = await p.chain.add(
        kind: ChainKind.recoverStart,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverStart(
          deviceId: _dave,
          signPub: dave.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      final store = _LyingFolder();
      await publishRecoverStart(store, startRaw);
      final ownerSeg = await _segment(_owner, p.owner, 0, ChainHead.zeroHash, [
        for (final raw in p.chain.raw) _chainEntry(raw),
      ]);
      final carolSeg = await _segment(_carol, p.carol, 0, ChainHead.zeroHash, [
        FeedEntry(
          FeedKind.seen,
          encodeSeenVector(ChainHead(0, ChainHead.zeroHash), {}),
        ),
      ]);
      final complete = await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(
          deviceId: _dave,
          attester: '',
          attestSig: null,
        ),
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [ownerSeg, carolSeg],
        loose: [
          Uint8List.fromList([9, 9]),
          complete,
        ],
        archive: MemoryFeedArchive(),
        recoveryElapsed: folderRecoveryClock(store: store, random: _rnd),
      );
      expect(view.chain.isActive(_dave), isFalse);
    });

    test('loose garbage does not disturb a clock-based contest', () async {
      final dave = _sign(4);
      await p.chain.add(
        kind: ChainKind.recoverStart,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverStart(
          deviceId: _dave,
          signPub: dave.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(
          deviceId: _dave,
          attester: '',
          attestSig: null,
        ),
      );
      final ownerSeg = await _segment(_owner, p.owner, 0, ChainHead.zeroHash, [
        for (final raw in p.chain.raw) _chainEntry(raw),
      ]);
      final asked = <String>[];
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [ownerSeg],
        loose: [
          Uint8List.fromList([9, 9]),
        ],
        archive: MemoryFeedArchive(),
        recoveryElapsed: (_) async => false,
        recoveryContested: (hash, device, complete) async {
          asked.add(device);
          return false;
        },
      );
      expect(asked, [_dave]);
      expect(view.chain.isActive(_dave), isFalse);
    });

    test('loose garbage does not stop a peer read\'s completion', () async {
      final dave = _sign(4);
      await p.chain.add(
        kind: ChainKind.recoverStart,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverStart(
          deviceId: _dave,
          signPub: dave.publicKey,
          boxPub: (_box(14)).publicKey,
        ),
      );
      await p.chain.add(
        kind: ChainKind.recoverComplete,
        actor: kKitActor,
        signer: p.kitSign,
        payload: ChainPayload.recoverComplete(
          deviceId: _dave,
          attester: '',
          attestSig: null,
        ),
      );
      final ownerSeg = await _segment(_owner, p.owner, 0, ChainHead.zeroHash, [
        for (final raw in p.chain.raw) _chainEntry(raw),
      ]);
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [ownerSeg],
        loose: [
          Uint8List.fromList([9, 9]),
        ],
        archive: MemoryFeedArchive(),
        recoveryElapsed: (_) async => true,
      );
      // The owner's segment holds the start itself, so no write is past it and
      // the countersign-free peer read completes the recovery.
      expect(view.chain.isActive(_dave), isTrue);
    });
  });
}
