import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart' show FolderRefusalKind;
import 'package:kodsync/src/adapter.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/chain_rules.dart' show ChainVerdicts;
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:kodsync/src/members.dart' show kRouteCollection;
import 'package:kodsync/src/pool_keys.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/utf8_bytes.dart';

const _app = 'notes';
const _pool = 'K7M2XD4RTPV9QW3H';
// Device ids are 16 random bytes in base64url; readable prefixes keep the
// tests legible while passing the id check.
const _owner = 'OWNERAAAAAAAAAAAAAAAAA';
const _bob = 'BOBAAAAAAAAAAAAAAAAAAA';
const _carol = 'CAROLAAAAAAAAAAAAAAAAA';
const _dave = 'DAVEAAAAAAAAAAAAAAAAAA';
const _erin = 'ERINAAAAAAAAAAAAAAAAAA';
const _ghost = 'GHOSTAAAAAAAAAAAAAAAAA';

final Random _rnd = Random(11);

SignKey _key(int seedByte) =>
    SignKey.fromSeed(Uint8List.fromList(List.filled(32, seedByte)));

// Feed tests never open a wrap, so a fixed naming key is enough here.
PoolKeys _poolKeys() => PoolKeys(
  app: _app,
  poolId: _pool,
  naming: Uint8List(kNamingBytes),
  epochs: {1: Uint8List.fromList(List.filled(64, 5))},
);

Uint8List _zeros(int n) => Uint8List(n);

/// Appends chain entries the way a member would: each names the hash of the
/// entry before it.
/// A signing key no test holds. Its t1 is not all zero, which the chain
/// refuses as a key anyone could sign for.
Uint8List _placeholderSignPub(int n) => Uint8List(kSignPubBytes)
  ..[0] = n
  ..[kSignPubBytes - 1] = n;

class _Chain {
  Uint8List head = ChainHead.zeroHash;
  int seq = 0;

  Future<Uint8List> add({
    required ChainKind kind,
    required String actor,
    required Uint8List payload,
    required SignKey signer,
  }) async {
    final raw = await buildChainEntry(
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
    head = await ChainEntry.parse(raw).hash();
    seq++;
    return raw;
  }
}

Future<Uint8List> _segment({
  required String device,
  required SignKey signer,
  required int seq,
  required Uint8List prev,
  required List<FeedEntry> entries,
}) => buildSegment(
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

Future<FeedEntry> _recordEntry(
  PoolKeys keys,
  String localId,
  String text, {
  String writer = _bob,
  List<Uint8List> parents = const [],
  int modifiedMs = 1,
}) async {
  final v = await sealRecordVersion(
    writerHead: ChainHead(0, ChainHead.zeroHash),
    keys: keys,
    collection: 'notes',
    localId: localId,
    body: Uint8List.fromList(utf8Bytes(text)),
    modifiedMs: modifiedMs,
    schema: 1,
    writerDeviceId: writer,
    parents: parents,
    random: _rnd,
  );
  return FeedEntry(FeedKind.record, v.encode());
}

/// Owner, Bob and Carol keys and the chain that admits Bob and then removes
/// him. Owner segment 0 holds genesis and Bob's add; Bob writes segment 0 with
/// one record. Owner segment 1 removes Bob and cuts him at seq 0.
class _World {
  late SignKey owner;
  late SignKey bob;
  late SignKey carol;
  late PoolKeys keys;
  late Uint8List ownerSeg0;
  late Uint8List bobSeg0;
  late Uint8List ownerSeg1;
  late Uint8List addBobRaw;
  late Uint8List removeBobRaw;

  /// Bob's own removal, in place of [removeBobRaw].
  late Uint8List leaveBobRaw;

  Future<void> build() async {
    owner = _key(1);
    bob = _key(2);
    carol = _key(3);
    keys = _poolKeys();
    final chain = _Chain();
    final genesis = await chain.add(
      kind: ChainKind.genesis,
      actor: _owner,
      signer: owner,
      payload: ChainPayload.genesis(
        kitPackage: Uint8List(366),
        kitWrapCommit: Uint8List(64),
        deviceId: _owner,
        signPub: owner.publicKey,
        boxPub: _boxFor(owner.publicKey),
        kitSignPub: _placeholderSignPub(255),
        kitId: Uint8List(32),
        kitBoxPub: Uint8List(kKemPubBytes),
      ),
    );
    addBobRaw = await chain.add(
      kind: ChainKind.add,
      actor: _owner,
      signer: owner,
      payload: ChainPayload.add(
        deviceId: _bob,
        signPub: bob.publicKey,
        boxPub: _boxFor(bob.publicKey),
      ),
    );
    ownerSeg0 = await _segment(
      device: _owner,
      signer: owner,
      seq: 0,
      prev: _zeros(64),
      entries: [_chainEntry(genesis), _chainEntry(addBobRaw)],
    );
    bobSeg0 = await _segment(
      device: _bob,
      signer: bob,
      seq: 0,
      prev: _zeros(64),
      entries: [await _recordEntry(keys, 'a', 'from bob')],
    );
    final leave = _Chain()
      ..head = chain.head
      ..seq = chain.seq;
    removeBobRaw = await chain.add(
      kind: ChainKind.remove,
      actor: _owner,
      signer: owner,
      payload: ChainPayload.remove(deviceId: _bob),
    );
    leaveBobRaw = await leave.add(
      kind: ChainKind.remove,
      actor: _bob,
      signer: bob,
      payload: ChainPayload.remove(deviceId: _bob),
    );
    ownerSeg1 = await cutBobAt(bobSeg0);
  }

  /// Owner's segment 1: Bob's removal, cut at Bob's segment 0 [bobSeg].
  Future<Uint8List> cutBobAt(Uint8List bobSeg) async => _segment(
    device: _owner,
    signer: owner,
    seq: 1,
    prev: await sha512(ownerSeg0),
    entries: [
      _chainEntry(removeBobRaw),
      FeedEntry(
        FeedKind.cut,
        RemovalCut(deviceId: _bob, seq: 0, hash: await sha512(bobSeg)).encode(),
      ),
    ],
  );
}

/// A fake app side: `resolve` records each call and answers with [choice].
class _Adapter implements SyncAdapter {
  _Adapter(this.choice);

  final ConflictChoice Function(OutgoingChange, IncomingChange) choice;
  final List<(String, String)> calls = [];

  @override
  Future<ConflictChoice> resolve(
    OutgoingChange local,
    IncomingChange remote,
  ) async {
    calls.add((
      utf8.decode(local.body ?? Uint8List(0)),
      utf8.decode(remote.body ?? Uint8List(0)),
    ));
    return choice(local, remote);
  }

  @override
  Future<List<OutgoingChange>> pendingChanges({required int limit}) =>
      throw UnimplementedError();
  @override
  Future<void> markPushed(List<OutgoingChange> changes) =>
      throw UnimplementedError();
  @override
  Future<void> applyRemote(List<IncomingChange> changes) =>
      throw UnimplementedError();
  @override
  Future<bool> hasPendingChange(String collection, String id) =>
      throw UnimplementedError();
  @override
  Future<bool> hasData() => throw UnimplementedError();
  @override
  Future<void> wipe() => throw UnimplementedError();
}

Future<String> _recordId(String localId) =>
    _poolKeys().recordId('notes', localId);

/// A box key of its own for each fixture device. The chain refuses a device
/// whose keys another member holds, so the fixtures cannot share one.
Uint8List _boxFor(Uint8List signPub) =>
    Uint8List.fromList(signPub.sublist(0, kKemPubBytes));

void main() {
  late _World w;

  setUpAll(() async {
    w = _World();
    await w.build();
  });

  group('segment format', () {
    test('builds, parses back and verifies under the signer key', () async {
      final seg = Segment.parse(w.bobSeg0);
      expect(seg.deviceId, _bob);
      expect(seg.seq, 0);
      expect(seg.entries.single.kind, FeedKind.record);
      expect(await seg.verify(w.bob.publicKey), isTrue);
    });

    test('a signature by another key does not verify', () async {
      final seg = Segment.parse(w.bobSeg0);
      expect(await seg.verify(w.carol.publicKey), isFalse);
    });

    test('refuses truncated input and a wrong magic', () {
      expect(
        () => Segment.parse(Uint8List.sublistView(w.bobSeg0, 0, 40)),
        throwsFormatException,
      );
      final wrong = Uint8List.fromList(w.bobSeg0)..[0] = 0x58;
      expect(() => Segment.parse(wrong), throwsFormatException);
    });

    test('a segment that names no device id is refused at parse', () async {
      final raw = await _segment(
        device: 'not a device id',
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [await _recordEntry(_poolKeys(), 'a', 'from nobody')],
      );
      expect(() => Segment.parse(raw), throwsFormatException);
    });

    test('a record version round trips and keeps its id', () async {
      final v = await sealRecordVersion(
        writerHead: ChainHead(0, ChainHead.zeroHash),
        keys: _poolKeys(),
        collection: 'notes',
        localId: 'x',
        body: Uint8List.fromList(utf8Bytes('body')),
        modifiedMs: 3,
        schema: 1,
        writerDeviceId: _bob,
        parents: [_zeros(64)],
        random: _rnd,
      );
      final back = RecordVersion.parse(v.encode());
      expect(back.recordId, v.recordId);
      expect(back.parents.single, _zeros(64));
      expect(await back.id(), await v.id());
    });
  });

  group('authority', () {
    test('an add by a non-member is not part of the chain', () async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
          kitWrapCommit: Uint8List(64),
        ),
      );
      final forged = await chain.add(
        kind: ChainKind.add,
        actor: _carol,
        signer: w.carol,
        payload: ChainPayload.add(
          deviceId: 'MALLORYAAAAAAAAAAAAAAA',
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
      );
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [genesis, forged],
      );
      expect(view.members.keys, [_owner]);
    });

    test('a removal by one member of another is part of the chain', () async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
          kitWrapCommit: Uint8List(64),
        ),
      );
      final add = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _bob,
          signPub: w.bob.publicKey,
          boxPub: _boxFor(w.bob.publicKey),
        ),
      );
      final add2 = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _carol,
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
      );
      final badRemove = await chain.add(
        kind: ChainKind.remove,
        actor: _bob,
        signer: w.bob,
        payload: ChainPayload.remove(deviceId: _carol),
      );
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [genesis, add, add2, badRemove],
      );
      expect(view.isActive(_carol), isFalse);
      expect(view.head!.seq, 3);
    });

    test(
      'a valid entry that does not name the chain head is not linked',
      () async {
        final chain = _Chain();
        final genesis = await chain.add(
          kind: ChainKind.genesis,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.genesis(
            kitPackage: Uint8List(366),
            kitWrapCommit: Uint8List(64),
            deviceId: _owner,
            signPub: w.owner.publicKey,
            boxPub: _boxFor(w.owner.publicKey),
            kitSignPub: _placeholderSignPub(255),
            kitId: Uint8List(32),
            kitBoxPub: Uint8List(kKemPubBytes),
          ),
        );
        // Correctly signed by the owner, but its prev is not genesis's hash.
        final unlinked = await buildChainEntry(
          app: _app,
          poolId: _pool,
          seq: 1,
          prev: _zeros(64),
          kind: ChainKind.add,
          actor: _owner,
          payload: ChainPayload.add(
            deviceId: _bob,
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          ),
          signer: w.owner,
          random: _rnd,
        );
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [genesis, unlinked],
        );
        expect(view.head!.seq, 0);
        expect(view.members.keys, [_owner]);
      },
    );

    test('a chain entry signed for another pool is refused', () async {
      final raw = await buildChainEntry(
        app: _app,
        poolId: 'AAAAAAAAAAAAAAAA',
        seq: 0,
        prev: ChainHead.zeroHash,
        kind: ChainKind.genesis,
        actor: _owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
          kitWrapCommit: Uint8List(64),
        ),
        signer: w.owner,
        random: _rnd,
      );
      final view = await evaluateChain(app: _app, poolId: _pool, raw: [raw]);
      expect(view.head, isNull);
    });

    test('a forged segment claiming a member device is ignored', () async {
      // Carol signs a segment that names Bob as its device.
      final forged = await _segment(
        device: _bob,
        signer: w.carol,
        seq: 1,
        prev: await sha512(w.bobSeg0),
        entries: [await _recordEntry(w.keys, 'forged', 'not bob')],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, w.bobSeg0, forged],
        archive: MemoryFeedArchive(),
      );
      expect(view.rejectedSegments, 1);
      expect(view.heads.containsKey(await _recordId('forged')), isFalse);
    });

    test(
      'a removed device\'s later segments are ignored from the cut',
      () async {
        // Bob writes after his removal. Owner segment 1 cut him at seq 0.
        final late = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 1,
          prev: await sha512(w.bobSeg0),
          entries: [await _recordEntry(w.keys, 'late', 'after removal')],
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, w.ownerSeg1, late],
          archive: MemoryFeedArchive(),
        );
        expect(view.chain.isActive(_bob), isFalse);
        expect(view.heads.containsKey(await _recordId('late')), isFalse);
        expect(view.heads.containsKey(await _recordId('a')), isTrue);
      },
    );

    group('a cut from 1.5.0, which names no segment', () {
      Future<FeedView> readWith(
        Uint8List bobSeg0,
        MemoryFeedArchive archive,
      ) async {
        final legacyCut = await _segment(
          device: _owner,
          signer: w.owner,
          seq: 1,
          prev: await sha512(w.ownerSeg0),
          entries: [
            _chainEntry(w.removeBobRaw),
            FeedEntry(
              FeedKind.cut,
              RemovalCut(deviceId: _bob, seq: 0).encode(),
            ),
          ],
        );
        return readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, bobSeg0, legacyCut],
          archive: archive,
        );
      }

      test('counts the removed feed this device archived before', () async {
        final archive = MemoryFeedArchive();
        await archive.store(_bob, 0, w.bobSeg0);
        final view = await readWith(w.bobSeg0, archive);
        expect(view.heads.containsKey(await _recordId('a')), isTrue);
      });

      test('counts nothing of a removed feed this device never held', () async {
        final view = await readWith(w.bobSeg0, MemoryFeedArchive());
        expect(view.heads.containsKey(await _recordId('a')), isFalse);
      });
    });

    test('a removed device cannot shorten its own cut', () async {
      // The remover cuts Bob at seq 1, so his seq 1 record counts. Bob then
      // writes a cut at seq 0 to drop it. Only the remover's cut counts.
      final bobSeg1 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 1,
        prev: await sha512(w.bobSeg0),
        entries: [await _recordEntry(w.keys, 'kept', 'seq 1 counts')],
      );
      final ownerCut = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 1,
        prev: await sha512(w.ownerSeg0),
        entries: [
          _chainEntry(w.removeBobRaw),
          FeedEntry(
            FeedKind.cut,
            RemovalCut(
              deviceId: _bob,
              seq: 1,
              hash: await sha512(bobSeg1),
            ).encode(),
          ),
        ],
      );
      final bobSeg2 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 2,
        prev: await sha512(bobSeg1),
        entries: [
          FeedEntry(FeedKind.cut, RemovalCut(deviceId: _bob, seq: 0).encode()),
        ],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, w.bobSeg0, ownerCut, bobSeg1, bobSeg2],
        archive: MemoryFeedArchive(),
      );
      expect(view.heads.containsKey(await _recordId('kept')), isTrue);
    });
    group('a device that leaves', () {
      Future<FeedView> leaveAt(int cutSeq) async {
        final segs = [w.bobSeg0];
        segs.add(
          await _segment(
            device: _bob,
            signer: w.bob,
            seq: 1,
            prev: await sha512(segs.last),
            entries: [
              _chainEntry(w.leaveBobRaw),
              FeedEntry(
                FeedKind.cut,
                RemovalCut(deviceId: _bob, seq: cutSeq).encode(),
              ),
            ],
          ),
        );
        segs.add(
          await _segment(
            device: _bob,
            signer: w.bob,
            seq: 2,
            prev: await sha512(segs.last),
            entries: [await _recordEntry(w.keys, 'late', 'after leaving')],
          ),
        );
        return readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, ...segs],
          archive: MemoryFeedArchive(),
        );
      }

      test('is cut at the segment that carries its leave', () async {
        final view = await leaveAt(1);
        expect(view.chain.isActive(_bob), isFalse);
        expect(view.heads.containsKey(await _recordId('a')), isTrue);
        expect(view.heads.containsKey(await _recordId('late')), isFalse);
      });

      test('cannot name a later seq to keep writing', () async {
        final view = await leaveAt(2);
        expect(view.chain.isActive(_bob), isFalse);
        expect(view.heads.containsKey(await _recordId('late')), isFalse);
      });
    });

    group('a cut that names its segment', () {
      late Uint8List bobSeg1;
      late Uint8List ownerCut;
      setUp(() async {
        bobSeg1 = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 1,
          prev: await sha512(w.bobSeg0),
          entries: [await _recordEntry(w.keys, 'kept', 'seq 1 counts')],
        );
        ownerCut = await _segment(
          device: _owner,
          signer: w.owner,
          seq: 1,
          prev: await sha512(w.ownerSeg0),
          entries: [
            _chainEntry(w.removeBobRaw),
            FeedEntry(
              FeedKind.cut,
              RemovalCut(
                deviceId: _bob,
                seq: 1,
                hash: await sha512(bobSeg1),
              ).encode(),
            ),
          ],
        );
      });

      Future<FeedView> read(List<Uint8List> bob) => readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, ownerCut, ...bob],
        archive: MemoryFeedArchive(),
      );

      test('counts the removed device\'s segments it names', () async {
        final view = await read([w.bobSeg0, bobSeg1]);
        expect(view.heads.containsKey(await _recordId('kept')), isTrue);
        expect(view.heads.containsKey(await _recordId('a')), isTrue);
      });

      test('counts nothing of a removed device that signed its old seq '
          'again', () async {
        // Bob replaces his seq 1 after the removal. A device that never read
        // the first copy has no archive to see the equivocation by.
        final forged = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 1,
          prev: await sha512(w.bobSeg0),
          entries: [await _recordEntry(w.keys, 'late', 'after removal')],
        );
        final view = await read([w.bobSeg0, forged]);
        expect(view.heads.containsKey(await _recordId('late')), isFalse);
        expect(view.heads.containsKey(await _recordId('a')), isFalse);
      });

      test('settles two cuts at one seq the same in either order', () async {
        final other = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 1,
          prev: await sha512(w.bobSeg0),
          entries: [await _recordEntry(w.keys, 'other', 'another seq 1')],
        );
        final cuts = [
          for (final seg in [bobSeg1, other])
            FeedEntry(
              FeedKind.cut,
              RemovalCut(
                deviceId: _bob,
                seq: 1,
                hash: await sha512(seg),
              ).encode(),
            ),
        ];
        Future<bool> keptWith(List<FeedEntry> order) async {
          final owner = await _segment(
            device: _owner,
            signer: w.owner,
            seq: 1,
            prev: await sha512(w.ownerSeg0),
            entries: [_chainEntry(w.removeBobRaw), ...order],
          );
          final view = await readFeeds(
            signatures: SignatureCache(),
            app: _app,
            poolId: _pool,
            segments: [w.ownerSeg0, owner, w.bobSeg0, bobSeg1],
            archive: MemoryFeedArchive(),
          );
          return view.heads.containsKey(await _recordId('kept'));
        }

        expect(await keptWith(cuts), await keptWith(cuts.reversed.toList()));
      });

      test('counts nothing of a removed device whose cut segment is '
          'gone', () async {
        final view = await read([w.bobSeg0]);
        expect(view.heads.containsKey(await _recordId('a')), isFalse);
      });
    });

    test('a cut parses with and without its segment hash', () {
      final hash = Uint8List.fromList(List.filled(64, 3));
      final named = RemovalCut.parse(
        RemovalCut(deviceId: _bob, seq: 4, hash: hash).encode(),
      );
      expect(named.seq, 4);
      expect(named.hash, hash);
      expect(
        RemovalCut.parse(RemovalCut(deviceId: _bob, seq: 4).encode()).hash,
        isNull,
      );
      expect(
        () => RemovalCut.parse(
          Uint8List.fromList([
            ...RemovalCut(deviceId: _bob, seq: 4).encode(),
            1,
          ]),
        ),
        throwsFormatException,
      );
    });
  });

  group('folder integrity', () {
    test('a rollback below what the archive holds is refused', () async {
      final archive = MemoryFeedArchive();
      // Bob is still a member here, so his seq 1 record would count.
      final bobSeg1 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 1,
        prev: await sha512(w.bobSeg0),
        entries: [await _recordEntry(w.keys, 'b', 'later')],
      );
      final seen = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, w.bobSeg0, bobSeg1],
        archive: archive,
      );
      expect(seen.heads.containsKey(await _recordId('b')), isTrue);
      // The folder now shows Bob at seq 0 only.
      final rolledBack = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, w.bobSeg0],
        archive: archive,
      );
      expect(rolledBack.refused[_bob], FeedRefusal.rollback);
      expect(rolledBack.heads.containsKey(await _recordId('b')), isFalse);
    });

    test('a prefix deleted from a feed with no snapshot is refused', () async {
      final archive = MemoryFeedArchive();
      await archive.store(_bob, 0, w.bobSeg0);
      final bobSeg1 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 1,
        prev: await sha512(w.bobSeg0),
        entries: [await _recordEntry(w.keys, 'b', 'one')],
      );
      await archive.store(_bob, 1, bobSeg1);
      final bobSeg2 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 2,
        prev: await sha512(bobSeg1),
        entries: [await _recordEntry(w.keys, 'c', 'two')],
      );
      await archive.store(_bob, 2, bobSeg2);
      // The folder deletes Bob's first two segments. The link to the archive
      // holds, so only the missing snapshot shows the deletion.
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, bobSeg2],
        archive: archive,
      );
      expect(view.refused[_bob], FeedRefusal.broken);
      expect(view.heads.containsKey(await _recordId('c')), isFalse);
    });

    test(
      'a tampered folder file is dropped, and its records with it',
      () async {
        final tampered = Uint8List.fromList(w.bobSeg0);
        tampered[tampered.length - 10] ^= 0x01;
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, tampered],
          archive: MemoryFeedArchive(),
        );
        expect(view.rejectedSegments, 1);
        expect(view.heads.containsKey(await _recordId('a')), isFalse);
      },
    );

    group('refusals are reported, not thrown', () {
      test('a clean read reports nothing', () async {
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0],
          archive: MemoryFeedArchive(),
        );
        expect(view.refusals, isEmpty);
      });

      test('unparsable bytes are reported as malformed', () async {
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0.sublist(0, 10)],
          archive: MemoryFeedArchive(),
        );
        expect(view.refusals.single.kind, FolderRefusalKind.malformed);
        expect(view.refusals.single.deviceId, isNull);
      });

      test(
        'a segment from a device the chain does not know is forged',
        () async {
          final forged = await _segment(
            device: _ghost,
            signer: w.carol,
            seq: 0,
            prev: _zeros(64),
            entries: [await _recordEntry(w.keys, 'g', 'ghost')],
          );
          final view = await readFeeds(
            signatures: SignatureCache(),
            app: _app,
            poolId: _pool,
            segments: [w.ownerSeg0, w.bobSeg0, forged],
            archive: MemoryFeedArchive(),
          );
          expect(view.refusals.single.kind, FolderRefusalKind.forged);
          expect(view.refusals.single.deviceId, _ghost);
        },
      );

      test('a segment signed by another key is a bad signature', () async {
        final forged = await _segment(
          device: _bob,
          signer: w.carol,
          seq: 1,
          prev: await sha512(w.bobSeg0),
          entries: [await _recordEntry(w.keys, 'forged', 'not bob')],
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, forged],
          archive: MemoryFeedArchive(),
        );
        expect(view.refusals.single.kind, FolderRefusalKind.badSignature);
        expect(view.refusals.single.deviceId, _bob);
        expect(view.refusals.single.seq, 1);
      });

      test('two segments with one seq are equivocation', () async {
        final other = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 0,
          prev: _zeros(64),
          entries: [await _recordEntry(w.keys, 'alt', 'other history')],
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, other],
          archive: MemoryFeedArchive(),
        );
        expect(view.refused[_bob], FeedRefusal.equivocation);
        expect(view.refusals.single.kind, FolderRefusalKind.equivocation);
        expect(view.refusals.single.deviceId, _bob);
      });

      test('a missing middle seq is a broken feed', () async {
        final later = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 2,
          prev: _zeros(64),
          entries: [await _recordEntry(w.keys, 'late', 'after a gap')],
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, later],
          archive: MemoryFeedArchive(),
        );
        expect(view.refused[_bob], FeedRefusal.broken);
        expect(view.refusals.single.kind, FolderRefusalKind.broken);
        expect(view.refusals.single.deviceId, _bob);
      });

      test(
        'a folder copy that differs from the archive is a changed segment',
        () async {
          final view = await readFeeds(
            signatures: SignatureCache(),
            app: _app,
            poolId: _pool,
            segments: [w.ownerSeg0, w.bobSeg0],
            archive: MemoryFeedArchive(),
            changedSegments: {
              _bob: [0],
            },
          );
          expect(view.refusals.single.kind, FolderRefusalKind.changedSegment);
          expect(view.refusals.single.deviceId, _bob);
          expect(view.refusals.single.seq, 0);
        },
      );
    });

    group('chain refusals are reported', () {
      Future<({_Chain chain, Uint8List genesis, Uint8List addBob})>
      startChain() async {
        final chain = _Chain();
        final genesis = await chain.add(
          kind: ChainKind.genesis,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.genesis(
            kitPackage: Uint8List(366),
            kitWrapCommit: Uint8List(64),
            deviceId: _owner,
            signPub: w.owner.publicKey,
            boxPub: _boxFor(w.owner.publicKey),
            kitSignPub: _placeholderSignPub(255),
            kitId: Uint8List(32),
            kitBoxPub: Uint8List(kKemPubBytes),
          ),
        );
        final addBob = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _bob,
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          ),
        );
        return (chain: chain, genesis: genesis, addBob: addBob);
      }

      test(
        'an entry that fails the chain rules at its seq is reported',
        () async {
          final c = await startChain();
          final forged = await c.chain.add(
            kind: ChainKind.add,
            actor: _carol,
            signer: w.carol,
            payload: ChainPayload.add(
              deviceId: 'MALLORYAAAAAAAAAAAAAAA',
              signPub: w.carol.publicKey,
              boxPub: _boxFor(w.carol.publicKey),
            ),
          );
          final view = await readFeeds(
            signatures: SignatureCache(),
            app: _app,
            poolId: _pool,
            segments: const [],
            loose: [c.genesis, c.addBob, forged],
            archive: MemoryFeedArchive(),
          );
          expect(
            view.chain.members.containsKey('MALLORYAAAAAAAAAAAAAAA'),
            isFalse,
          );
          expect(
            view.refusals.single.kind,
            FolderRefusalKind.refusedChainEntry,
          );
          expect(view.refusals.single.deviceId, _carol);
          expect(view.refusals.single.seq, 2);
        },
      );

      test('two valid entries at one seq are reported as a fork', () async {
        final c = await startChain();
        final seq = c.chain.seq;
        final prev = c.chain.head;
        Future<Uint8List> admit(String id) => buildChainEntry(
          app: _app,
          poolId: _pool,
          seq: seq,
          prev: prev,
          kind: ChainKind.add,
          actor: _owner,
          payload: ChainPayload.add(
            deviceId: id,
            signPub: w.carol.publicKey,
            boxPub: _boxFor(w.carol.publicKey),
          ),
          signer: w.owner,
          random: _rnd,
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: const [],
          loose: [
            c.genesis,
            c.addBob,
            await admit('carol1AAAAAAAAAAAAAAAA'),
            await admit('daveAAAAAAAAAAAAAAAAAA'),
          ],
          archive: MemoryFeedArchive(),
        );
        expect(view.chain.forks.single.seq, seq);
        expect(view.refusals.single.kind, FolderRefusalKind.fork);
        expect(view.refusals.single.seq, seq);
      });

      group('adds by different members at one head', () {
        Future<Uint8List> addBy(
          int seq,
          Uint8List prev,
          String actor,
          SignKey signer,
          String id,
          SignKey subject,
        ) => buildChainEntry(
          app: _app,
          poolId: _pool,
          seq: seq,
          prev: prev,
          kind: ChainKind.add,
          actor: actor,
          payload: ChainPayload.add(
            deviceId: id,
            signPub: subject.publicKey,
            boxPub: _boxFor(subject.publicKey),
          ),
          signer: signer,
          random: _rnd,
        );

        test('both are admitted, in either read order, to one head', () async {
          final c = await startChain();
          final carolAdd = await c.chain.add(
            kind: ChainKind.add,
            actor: _owner,
            signer: w.owner,
            payload: ChainPayload.add(
              deviceId: _carol,
              signPub: w.carol.publicKey,
              boxPub: _boxFor(w.carol.publicKey),
            ),
          );
          final seq = c.chain.seq;
          final prev = c.chain.head;
          final fromBob = await addBy(seq, prev, _bob, w.bob, _dave, _key(4));
          final fromCarol = await addBy(
            seq,
            prev,
            _carol,
            w.carol,
            _erin,
            _key(5),
          );
          Future<ChainView> read(List<Uint8List> order) async =>
              (await readFeeds(
                signatures: SignatureCache(),
                app: _app,
                poolId: _pool,
                segments: const [],
                loose: [c.genesis, c.addBob, carolAdd, ...order],
                archive: MemoryFeedArchive(),
              )).chain;
          final one = await read([fromBob, fromCarol]);
          final two = await read([fromCarol, fromBob]);
          for (final chain in [one, two]) {
            expect(chain.members[_dave]?.active, isTrue);
            expect(chain.members[_erin]?.active, isTrue);
          }
          expect(one.head!.hash, two.head!.hash);
          expect(one.head!.seq, two.head!.seq);
        });

        test('two adds by one device at one head settle by hash, in either '
            'order', () async {
          final c = await startChain();
          final seq = c.chain.seq;
          final prev = c.chain.head;
          final first = await addBy(seq, prev, _bob, w.bob, _dave, _key(4));
          final second = await addBy(seq, prev, _bob, w.bob, _erin, _key(5));
          final winner = _lessThan(await sha512(first), await sha512(second))
              ? first
              : second;
          for (final order in [
            [first, second],
            [second, first],
          ]) {
            final view = await readFeeds(
              signatures: SignatureCache(),
              app: _app,
              poolId: _pool,
              segments: const [],
              loose: [c.genesis, c.addBob, ...order],
              archive: MemoryFeedArchive(),
            );
            expect(view.chain.forks.single.winner, equals(winner));
            expect(view.chain.head!.hash, await sha512(winner));
            expect(view.chain.head!.seq, seq);
          }
        });

        test('an add that races a removal of its actor loses to it', () async {
          final c = await startChain();
          final seq = c.chain.seq;
          final prev = c.chain.head;
          final add = await addBy(seq, prev, _bob, w.bob, _dave, _key(4));
          final removal = await buildChainEntry(
            app: _app,
            poolId: _pool,
            seq: seq,
            prev: prev,
            kind: ChainKind.remove,
            actor: _owner,
            payload: ChainPayload.remove(deviceId: _bob),
            signer: w.owner,
            random: _rnd,
          );
          final view = await readFeeds(
            signatures: SignatureCache(),
            app: _app,
            poolId: _pool,
            segments: const [],
            loose: [c.genesis, c.addBob, add, removal],
            archive: MemoryFeedArchive(),
          );
          expect(view.chain.members[_bob]?.active, isFalse);
          expect(view.chain.members.containsKey(_dave), isFalse);
        });
      });
    });

    group('malformed payloads', () {
      // A removed device still holds its key, so its malformed entry is
      // signed. The read must refuse that segment and nothing else.
      Future<void> expectRefusedAlone(List<FeedEntry> bad) async {
        final malformed = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 1,
          prev: await sha512(w.bobSeg0),
          entries: bad,
        );
        final clean = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, w.ownerSeg1],
          archive: MemoryFeedArchive(),
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, w.ownerSeg1, malformed],
          archive: MemoryFeedArchive(),
        );
        expect(view.rejectedSegments, 1);
        expect(view.refused, isEmpty);
        expect(view.heads.keys, unorderedEquals(clean.heads.keys));
      }

      test(
        'a removed device\'s malformed seen vector refuses only its segment',
        () async {
          await expectRefusedAlone([
            FeedEntry(FeedKind.seen, Uint8List.fromList([0, 0, 0, 9, 1])),
          ]);
        },
      );

      test(
        'a removed device\'s malformed cut refuses only its segment',
        () async {
          await expectRefusedAlone([
            FeedEntry(FeedKind.cut, Uint8List.fromList([0, 0, 0, 1])),
          ]);
        },
      );

      test(
        'a record whose id is not 16 bytes refuses only its segment',
        () async {
          // A short id is a malformed payload, so it must surface as the same
          // FormatException as any other bad entry, not an ArgumentError.
          final shortId = cat([lpStr(b64u(Uint8List(1))), u16(0), u32(0)]);
          await expectRefusedAlone([FeedEntry(FeedKind.record, shortId)]);
        },
      );

      test('two seen vectors in one segment refuse that segment', () async {
        final vector = encodeSeenVector(ChainHead(0, ChainHead.zeroHash), {
          _owner: 0,
        });
        await expectRefusedAlone([
          FeedEntry(FeedKind.seen, vector),
          FeedEntry(FeedKind.seen, vector),
        ]);
      });
    });

    test('a stored ack of a member whose feed this read refuses casts no vote', () async {
      // Owner, Bob and Carol are members. Bob's stored ack and Carol's fresh
      // ack name Bob's removal of the owner, so with Bob's vote the fork has a
      // majority. Bob then signs two segments at seq 0, and his feed is refused.
      final addCarol = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 2,
        prev: await sha512(w.addBobRaw),
        kind: ChainKind.add,
        actor: _owner,
        payload: ChainPayload.add(
          deviceId: _carol,
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
        signer: w.owner,
        random: _rnd,
      );
      final prev = await sha512(addCarol);
      final bobRemovesOwner = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 3,
        prev: prev,
        kind: ChainKind.remove,
        actor: _bob,
        payload: ChainPayload.remove(deviceId: _owner),
        signer: w.bob,
        random: _rnd,
      );
      final ownerRemovesBob = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 3,
        prev: prev,
        kind: ChainKind.remove,
        actor: _owner,
        payload: ChainPayload.remove(deviceId: _bob),
        signer: w.owner,
        random: _rnd,
      );
      final ownerSeg1 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 1,
        prev: await sha512(w.ownerSeg0),
        entries: [
          _chainEntry(addCarol),
          _chainEntry(ownerRemovesBob),
          _chainEntry(bobRemovesOwner),
        ],
      );
      final carolAck = await _segment(
        device: _carol,
        signer: w.carol,
        seq: 0,
        prev: _zeros(64),
        entries: [
          // Carol also carries the entry that loses the fork, after the owner's
          // segment that carries the winner.
          _chainEntry(bobRemovesOwner),
          FeedEntry(
            FeedKind.seen,
            encodeSeenVector(
              ChainHead(3, await sha512(bobRemovesOwner)),
              const {},
            ),
          ),
        ],
      );
      final bobAlt = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [await _recordEntry(w.keys, 'b', 'other history')],
      );
      final segments = [carolAck, w.ownerSeg0, ownerSeg1, w.bobSeg0, bobAlt];
      final storedAck = {
        _bob: (feedSeq: 0, head: ChainHead(3, await sha512(bobRemovesOwner))),
      };
      final withStored = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: segments,
        archive: MemoryFeedArchive(),
        acks: storedAck,
      );
      final withoutStored = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: segments,
        archive: MemoryFeedArchive(),
      );
      expect(withStored.refused[_bob], FeedRefusal.equivocation);
      expect(withStored.chain.head!.hash, withoutStored.chain.head!.hash);
      expect(withoutStored.chain.head!.hash, await sha512(ownerRemovesBob));
      // The seq is dated by the segment that carries the winner, not by the
      // later segment that carries the loser.
      expect(withoutStored.chainAt[3]!.device, _owner);
    });

    test('stored votes can settle a fork the read without them settles the '
        'other way, so a delete is read only with them', () async {
      final addCarol = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 2,
        prev: await sha512(w.addBobRaw),
        kind: ChainKind.add,
        actor: _owner,
        payload: ChainPayload.add(
          deviceId: _carol,
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
        signer: w.owner,
        random: _rnd,
      );
      final prev = await sha512(addCarol);
      final ownerDeletes = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 3,
        prev: prev,
        kind: ChainKind.delete,
        actor: _owner,
        payload: ChainPayload.delete(),
        signer: w.owner,
        random: _rnd,
      );
      final ownerRemovesBob = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 3,
        prev: prev,
        kind: ChainKind.remove,
        actor: _owner,
        payload: ChainPayload.remove(deviceId: _bob),
        signer: w.owner,
        random: _rnd,
      );
      final ownerSeg1 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 1,
        prev: await sha512(w.ownerSeg0),
        entries: [
          _chainEntry(addCarol),
          _chainEntry(ownerDeletes),
          _chainEntry(ownerRemovesBob),
        ],
      );
      final segments = [w.ownerSeg0, ownerSeg1, w.bobSeg0];
      final withoutVotes = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: segments,
        archive: MemoryFeedArchive(),
      );
      // The order settles the fork on one entry. Stored acks of a majority
      // name the other, so the same segments read with them settle the other
      // way, and only one of the two reads holds the delete.
      final orderWinner = withoutVotes.chain.forks.single.winner!;
      final voted =
          b64u(await sha512(orderWinner)) == b64u(await sha512(ownerDeletes))
          ? ownerRemovesBob
          : ownerDeletes;
      final votedHash = await sha512(voted);
      final withVotes = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: segments,
        archive: MemoryFeedArchive(),
        acks: {
          _owner: (feedSeq: 0, head: ChainHead(3, votedHash)),
          _carol: (feedSeq: 0, head: ChainHead(3, votedHash)),
        },
      );
      expect(withVotes.chain.head!.hash, isNot(withoutVotes.chain.head!.hash));
      expect(withVotes.chain.deleted, isNot(withoutVotes.chain.deleted));
    });

    test('two segments with one seq from one device refuse the feed', () async {
      final other = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [await _recordEntry(w.keys, 'other', 'second history')],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, w.bobSeg0, other],
        archive: MemoryFeedArchive(),
      );
      expect(view.refused[_bob], FeedRefusal.equivocation);
      expect(view.heads.containsKey(await _recordId('a')), isFalse);
    });

    test('a gap in a device feed refuses the feed', () async {
      final seg2 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 2,
        prev: _zeros(64),
        entries: [await _recordEntry(w.keys, 'gap', 'after a gap')],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, w.bobSeg0, seg2],
        archive: MemoryFeedArchive(),
      );
      expect(view.refused[_bob], FeedRefusal.broken);
    });

    test(
      'a segment whose prev does not name its predecessor is broken',
      () async {
        final wrongPrev = await _segment(
          device: _bob,
          signer: w.bob,
          seq: 1,
          prev: _zeros(64),
          entries: [await _recordEntry(w.keys, 'b', 'wrong link')],
        );
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, w.bobSeg0, wrongPrev],
          archive: MemoryFeedArchive(),
        );
        expect(view.refused[_bob], FeedRefusal.broken);
      },
    );

    test('a device\'s own next seq never reuses an archived one', () async {
      final archive = MemoryFeedArchive();
      expect((await nextPosition(archive, _bob)).seq, 0);
      await archive.store(_bob, 0, w.bobSeg0);
      final next = await nextPosition(archive, _bob);
      expect(next.seq, 1);
      expect(next.prev, await sha512(w.bobSeg0));
      // Hiding every segment from the folder does not change the answer.
      await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0],
        archive: archive,
      );
      expect((await nextPosition(archive, _bob)).seq, 1);
    });
  });

  group('chain forks', () {
    /// Genesis, Bob admitted, Carol admitted. The next seq is 3.
    Future<({List<Uint8List> raw, Uint8List head})> admitBobAndCarol() async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
          kitWrapCommit: Uint8List(64),
        ),
      );
      final addBob = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _bob,
          signPub: w.bob.publicKey,
          boxPub: _boxFor(w.bob.publicKey),
        ),
      );
      final addCarol = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _carol,
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
      );
      return (raw: [genesis, addBob, addCarol], head: chain.head);
    }

    Future<Uint8List> entryAt(
      int seq,
      Uint8List prev,
      ChainKind kind,
      String actor,
      SignKey signer,
      Uint8List payload,
    ) => buildChainEntry(
      app: _app,
      poolId: _pool,
      seq: seq,
      prev: prev,
      kind: kind,
      actor: actor,
      payload: payload,
      signer: signer,
      random: _rnd,
    );

    Uint8List rotatePayload(int epoch) =>
        ChainPayload.rotate(epoch: epoch, authHash: _zeros(64));

    // A rotation is legal only while one is due, and only by the owner or the
    // device whose rekey made it due. Bob's rekey makes Bob that device.
    Future<Uint8List> bobRekeyAt(int seq, Uint8List prev, SignKey next) async =>
        entryAt(
          seq,
          prev,
          ChainKind.rekey,
          _bob,
          w.bob,
          await ChainPayload.rekey(
            app: _app,
            poolId: _pool,
            seq: seq,
            prev: prev,
            actor: _bob,
            newSigner: next,
            signPub: next.publicKey,
            boxPub: _boxFor(next.publicKey),
            fromSeq: 1,
            random: _rnd,
          ),
        );

    test('a member racing its own rotates: the smaller hash wins, in any '
        'order', () async {
      final base = await admitBobAndCarol();
      // Bob's rekey makes Bob the one member who may rotate. Two rotates of
      // his at one head are settled by hash, so the chain never stalls.
      final bobNext = _key(0x41);
      final rekey = await bobRekeyAt(3, base.head, bobNext);
      final head = await sha512(rekey);
      Future<Uint8List> bobRotate(String tag) async => entryAt(
        4,
        head,
        ChainKind.rotate,
        _bob,
        bobNext,
        ChainPayload.rotate(epoch: 2, authHash: await sha512(utf8.encode(tag))),
      );
      final first = await bobRotate('first');
      final second = await bobRotate('second');
      final winner = _lessThan(await sha512(first), await sha512(second))
          ? first
          : second;
      final a = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, rekey, first, second],
      );
      final b = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [second, first, rekey, ...base.raw.reversed],
      );
      expect(a.head!.seq, 4);
      expect(a.head!.hash, await sha512(winner));
      expect(b.head!.hash, a.head!.hash);
      expect(a.forks.single.winner, equals(winner));
    });

    test(
      'the more senior member beats a junior whatever the hashes say',
      () async {
        final base = await admitBobAndCarol();
        // Carol's removal leaves a rotation due, which either member may take.
        final removeCarol = await entryAt(
          3,
          base.head,
          ChainKind.remove,
          _owner,
          w.owner,
          ChainPayload.remove(deviceId: _carol),
        );
        final head = await sha512(removeCarol);
        late Uint8List ownerRotate;
        late Uint8List bobRotate;
        for (var attempt = 0; ; attempt++) {
          ownerRotate = await entryAt(
            4,
            head,
            ChainKind.rotate,
            _owner,
            w.owner,
            rotatePayload(2),
          );
          bobRotate = await entryAt(
            4,
            head,
            ChainKind.rotate,
            _bob,
            w.bob,
            rotatePayload(2),
          );
          // The junior's hash must be the smaller one, or a hash rule would
          // pick it too and the test would prove nothing.
          if (_lessThan(await sha512(bobRotate), await sha512(ownerRotate))) {
            break;
          }
          if (attempt > 40) fail('no ordering found');
        }
        final raw = [...base.raw, removeCarol, bobRotate, ownerRotate];
        final view = await evaluateChain(app: _app, poolId: _pool, raw: raw);
        expect(view.head!.hash, await sha512(ownerRotate));
        expect(view.forks.single.winner, equals(ownerRotate));
        expect(view.rotations[2]!.actor, _owner);
        final reversed = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: raw.reversed.toList(),
        );
        expect(reversed.head!.hash, view.head!.hash);
      },
    );

    test('mutual removal at one seq goes to the more senior member, in either '
        'order', () async {
      final base = await admitBobAndCarol();
      final bobRemovesCarol = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _carol),
      );
      final carolRemovesBob = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _carol,
        w.carol,
        ChainPayload.remove(deviceId: _bob),
      );
      final a = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, bobRemovesCarol, carolRemovesBob],
      );
      final b = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [carolRemovesBob, bobRemovesCarol, ...base.raw],
      );
      expect(a.forks.single.winner, equals(bobRemovesCarol));
      expect(a.isActive(_carol), isFalse);
      expect(a.isActive(_bob), isTrue);
      expect(b.head!.hash, a.head!.hash);
      expect(b.forks.single.winner, equals(bobRemovesCarol));
    });

    test('a member\'s removal of another beats that member\'s own write at the '
        'seq, whoever the remover is', () async {
      final base = await admitBobAndCarol();
      final daveKey = _key(4);
      final addDave = await entryAt(
        3,
        base.head,
        ChainKind.add,
        _bob,
        w.bob,
        ChainPayload.add(
          deviceId: _dave,
          signPub: daveKey.publicKey,
          boxPub: _boxFor(daveKey.publicKey),
        ),
      );
      final removeBob = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _carol,
        w.carol,
        ChainPayload.remove(deviceId: _bob),
      );
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, addDave, removeBob],
      );
      expect(view.forks.single.winner, equals(removeBob));
      expect(view.isActive(_bob), isFalse);
      expect(view.isActive(_dave), isFalse);
    });

    test('members admitted at one seq settle a mutual removal by device id, in '
        'either order', () async {
      final base = await admitBobAndCarol();
      final daveKey = _key(4);
      final erinKey = _key(5);
      final addDave = await entryAt(
        3,
        base.head,
        ChainKind.add,
        _bob,
        w.bob,
        ChainPayload.add(
          deviceId: _dave,
          signPub: daveKey.publicKey,
          boxPub: _boxFor(daveKey.publicKey),
        ),
      );
      final addErin = await entryAt(
        3,
        base.head,
        ChainKind.add,
        _carol,
        w.carol,
        ChainPayload.add(
          deviceId: _erin,
          signPub: erinKey.publicKey,
          boxPub: _boxFor(erinKey.publicKey),
        ),
      );
      // The two adds commute, so the lower hash heads seq 3 and both are in.
      final daveHash = await sha512(addDave);
      final erinHash = await sha512(addErin);
      final prev = _lessThan(daveHash, erinHash) ? daveHash : erinHash;
      final daveRemovesErin = await entryAt(
        4,
        prev,
        ChainKind.remove,
        _dave,
        daveKey,
        ChainPayload.remove(deviceId: _erin),
      );
      final erinRemovesDave = await entryAt(
        4,
        prev,
        ChainKind.remove,
        _erin,
        erinKey,
        ChainPayload.remove(deviceId: _dave),
      );
      final raw = [
        ...base.raw,
        addDave,
        addErin,
        daveRemovesErin,
        erinRemovesDave,
      ];
      final a = await evaluateChain(app: _app, poolId: _pool, raw: raw);
      final b = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: raw.reversed.toList(),
      );
      expect(
        a.forks.singleWhere((f) => f.seq == 4).winner,
        equals(daveRemovesErin),
      );
      expect(a.isActive(_erin), isFalse);
      expect(a.isActive(_dave), isTrue);
      expect(b.head!.hash, a.head!.hash);
    });

    test('two entries by one member at one seq settle by hash, so the chain '
        'goes on', () async {
      final base = await admitBobAndCarol();
      final removeCarol = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _carol),
      );
      final head = await sha512(removeCarol);
      final bobRotate = await entryAt(
        4,
        head,
        ChainKind.rotate,
        _bob,
        w.bob,
        rotatePayload(2),
      );
      final bobAdd = await entryAt(
        4,
        head,
        ChainKind.add,
        _bob,
        w.bob,
        ChainPayload.add(
          deviceId: _dave,
          signPub: _key(4).publicKey,
          boxPub: _boxFor(_key(4).publicKey),
        ),
      );
      final winner = _lessThan(await sha512(bobRotate), await sha512(bobAdd))
          ? bobRotate
          : bobAdd;
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, removeCarol, bobRotate, bobAdd],
      );
      expect(view.forks.single.winner, equals(winner));
      expect(view.head!.seq, 4);
      expect(view.head!.hash, await sha512(winner));
    });

    test('two removals by one member at one seq settle by hash, in either '
        'order', () async {
      final base = await admitBobAndCarol();
      // Bob removes Carol or the owner: two entries by one actor at one seq.
      final removeCarol = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _carol),
      );
      final removeOwner = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _owner),
      );
      final winner =
          _lessThan(await sha512(removeCarol), await sha512(removeOwner))
          ? removeCarol
          : removeOwner;
      for (final order in [
        [removeCarol, removeOwner],
        [removeOwner, removeCarol],
      ]) {
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [...base.raw, ...order],
        );
        expect(view.forks.single.winner, equals(winner));
        expect(view.head!.hash, await sha512(winner));
      }
    });

    test(
      'adds by three members for three devices at one seq all commute',
      () async {
        final base = await admitBobAndCarol();
        final addDave = await entryAt(
          3,
          base.head,
          ChainKind.add,
          _bob,
          w.bob,
          ChainPayload.add(
            deviceId: _dave,
            signPub: _key(4).publicKey,
            boxPub: _boxFor(_key(4).publicKey),
          ),
        );
        final addErin = await entryAt(
          3,
          base.head,
          ChainKind.add,
          _carol,
          w.carol,
          ChainPayload.add(
            deviceId: _erin,
            signPub: _key(5).publicKey,
            boxPub: _boxFor(_key(5).publicKey),
          ),
        );
        const frank = 'FRANKAAAAAAAAAAAAAAAAA';
        final addFrank = await entryAt(
          3,
          base.head,
          ChainKind.add,
          _owner,
          w.owner,
          ChainPayload.add(
            deviceId: frank,
            signPub: _key(6).publicKey,
            boxPub: _boxFor(_key(6).publicKey),
          ),
        );
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [...base.raw, addDave, addErin, addFrank],
        );
        expect(view.head!.seq, 3);
        for (final id in [_dave, _erin, frank]) {
          expect(view.isActive(id), isTrue, reason: id);
        }
      },
    );

    test('a removed member cannot keep its entry by grinding hashes', () async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
          kitWrapCommit: Uint8List(64),
        ),
      );
      final addBob = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _bob,
          signPub: w.bob.publicKey,
          boxPub: _boxFor(w.bob.publicKey),
        ),
      );
      // Bob's rekey makes Bob a device that may rotate, so only the removal's
      // priority, not the rotation rule, keeps his grinds out.
      final bobNext = _key(0x43);
      final rekey = await bobRekeyAt(2, chain.head, bobNext);
      final head = await sha512(rekey);
      final removeBob = await entryAt(
        3,
        head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      final removeHash = await sha512(removeBob);
      final grinds = <Uint8List>[];
      var beating = 0;
      // Each grind differs only in its auth tag, so every one is a valid
      // rotate to epoch 2 with its own hash. Signing is randomized, so the
      // removal's hash differs per run: grind until one beats it, as a hash
      // rule would have let Bob do.
      for (var i = 0; i < 60 || beating == 0; i++) {
        final grind = await entryAt(
          3,
          head,
          ChainKind.rotate,
          _bob,
          bobNext,
          ChainPayload.rotate(
            epoch: 2,
            authHash: await sha512(utf8.encode('grind $i')),
          ),
        );
        grinds.add(grind);
        if (_lessThan(await sha512(grind), removeHash)) beating++;
      }

      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [genesis, addBob, rekey, removeBob, ...grinds],
      );
      expect(view.head!.hash, removeHash);
      expect(view.isActive(_bob), isFalse);
      expect(view.forks.single.winner, equals(removeBob));
      // A read tries at most kChainAttemptsPerActor entries per actor at a seq,
      // so only that many of Bob's grinds are listed beside the removal.
      expect(view.forks.single.entries, hasLength(kChainAttemptsPerActor + 1));
    });

    test(
      'two members adding different devices at one seq are both admitted',
      () async {
        final base = await admitBobAndCarol();
        final addByBob = await entryAt(
          3,
          base.head,
          ChainKind.add,
          _bob,
          w.bob,
          ChainPayload.add(
            deviceId: 'DAVEAAAAAAAAAAAAAAAAAA',
            signPub: _placeholderSignPub(1),
            boxPub: _boxFor(_placeholderSignPub(1)),
          ),
        );
        final addByCarol = await entryAt(
          3,
          base.head,
          ChainKind.add,
          _carol,
          w.carol,
          ChainPayload.add(
            deviceId: 'EVEAAAAAAAAAAAAAAAAAAA',
            signPub: _placeholderSignPub(2),
            boxPub: _boxFor(_placeholderSignPub(2)),
          ),
        );
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [...base.raw, addByBob, addByCarol],
        );
        expect(view.head!.seq, 3);
        expect(view.forks.single.winner, isNotNull);
        expect(view.members['DAVEAAAAAAAAAAAAAAAAAA']!.active, isTrue);
        expect(view.members['EVEAAAAAAAAAAAAAAAAAAA']!.active, isTrue);
      },
    );

    /// Genesis and Bob's admission only: the owner (seq 0) and Bob (seq 1). The
    /// next seq is 2.
    Future<({List<Uint8List> raw, Uint8List head})> admitBob() async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
          kitWrapCommit: Uint8List(64),
        ),
      );
      final addBob = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _bob,
          signPub: w.bob.publicKey,
          boxPub: _boxFor(w.bob.publicKey),
        ),
      );
      return (raw: [genesis, addBob], head: chain.head);
    }

    test('three removals in a cycle settle on the most senior member, in '
        'every read order', () async {
      final base = await admitBobAndCarol();
      // Each removal is valid alone, and each one's actor is removed by
      // another of the three: no entry beats both others.
      final ownerRemovesBob = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      final bobRemovesCarol = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _carol),
      );
      final carolRemovesOwner = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _carol,
        w.carol,
        ChainPayload.remove(deviceId: _owner),
      );
      final cycle = [ownerRemovesBob, bobRemovesCarol, carolRemovesOwner];
      for (final order in _orders(cycle)) {
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [...base.raw, ...order],
        );
        expect(view.forks.single.winner, equals(ownerRemovesBob));
        expect(view.head!.hash, await sha512(ownerRemovesBob));
        expect(view.isActive(_bob), isFalse);
        expect(view.isActive(_carol), isTrue);
      }
    });

    test('an entry most voters acknowledged keeps its seq against a more '
        'senior member\'s later sibling, in either order', () async {
      final base = await admitBobAndCarol();
      // Bob's add is the entry the others built on. The owner, the most senior
      // member, signs a removal of Carol at the same seq afterwards.
      final bobAdds = await entryAt(
        3,
        base.head,
        ChainKind.add,
        _bob,
        w.bob,
        ChainPayload.add(
          deviceId: _dave,
          signPub: _key(4).publicKey,
          boxPub: _boxFor(_key(4).publicKey),
        ),
      );
      final ownerRemovesCarol = await entryAt(
        3,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _carol),
      );
      final carolAdds = await entryAt(
        4,
        await sha512(bobAdds),
        ChainKind.add,
        _carol,
        w.carol,
        ChainPayload.add(
          deviceId: _erin,
          signPub: _key(5).publicKey,
          boxPub: _boxFor(_key(5).publicKey),
        ),
      );
      final acks = {
        _owner: ChainHead(2, base.head),
        _bob: ChainHead(3, await sha512(bobAdds)),
        _carol: ChainHead(4, await sha512(carolAdds)),
      };
      final raw = [...base.raw, bobAdds, ownerRemovesCarol, carolAdds];
      for (final order in [raw, raw.reversed.toList()]) {
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: order,
          acks: acks,
        );
        expect(view.forks.single.winner, equals(bobAdds));
        expect(view.head!.hash, await sha512(carolAdds));
        expect(view.isActive(_dave), isTrue);
        expect(view.isActive(_carol), isTrue);
      }
      // Without the acks the senior member's sibling wins, as before.
      final unacked = await evaluateChain(app: _app, poolId: _pool, raw: raw);
      expect(unacked.forks.single.winner, equals(ownerRemovesCarol));
      expect(unacked.head!.seq, 3);
    });

    test('a removed member that acknowledged the honest sibling loses with its '
        'own entry, even as the senior member', () async {
      final base = await admitBob();
      // Bob removes the owner at seq 2. The owner, now removed, had verified
      // that removal, then signs a removal of Bob at the same seq.
      final bobRemovesOwner = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _owner),
      );
      final ownerRemovesBob = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      final honest = await sha512(bobRemovesOwner);
      final raw = [...base.raw, ownerRemovesBob, bobRemovesOwner];
      for (final order in [raw, raw.reversed.toList()]) {
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: order,
          acks: {_owner: ChainHead(2, honest)},
        );
        expect(view.forks.single.winner, equals(bobRemovesOwner));
        expect(view.head!.hash, honest);
        expect(view.isActive(_owner), isFalse);
        expect(view.isActive(_bob), isTrue);
      }
    });

    test('a member that confirmed the stored sibling loses with its own entry, '
        'without any ack', () async {
      final base = await admitBob();
      final bobRemovesOwner = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _owner),
      );
      final ownerRemovesBob = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      // The stored chain took Bob's removal at seq 2, and the owner's ack named
      // that stored chain at seq 2.
      final stored = [
        await sha512(base.raw[0]),
        await sha512(base.raw[1]),
        await sha512(bobRemovesOwner),
      ];
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, ownerRemovesBob, bobRemovesOwner],
        stored: stored,
        confirmed: {_owner: 2},
      );
      expect(view.forks.single.winner, equals(bobRemovesOwner));
      expect(view.isActive(_owner), isFalse);
      // Without the confirmation, the senior member's removal wins as before.
      final unconfirmed = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, ownerRemovesBob, bobRemovesOwner],
        stored: stored,
      );
      expect(unconfirmed.forks.single.winner, equals(ownerRemovesBob));
    });

    test('when every contender is withdrawn, the order rules settle the fork '
        'as if none were', () async {
      final base = await admitBob();
      final bobRemovesOwner = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _owner),
      );
      final ownerRemovesBob = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      // Each member acknowledged the other's entry, so each entry is withdrawn.
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...base.raw, bobRemovesOwner, ownerRemovesBob],
        acks: {
          _owner: ChainHead(2, await sha512(bobRemovesOwner)),
          _bob: ChainHead(2, await sha512(ownerRemovesBob)),
        },
      );
      expect(view.forks.single.winner, equals(ownerRemovesBob));
      expect(view.head!.seq, 2);
    });

    test('the acks a read verifies settle a fork in that same read', () async {
      final base = await admitBob();
      final bobRemovesOwner = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _owner),
      );
      final ownerRemovesBob = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      final honest = await sha512(bobRemovesOwner);
      // The owner's own segment carries its removal and its seen entry, which
      // says it verified Bob's removal of it. No ack is stored yet.
      final ownerSeg0 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 0,
        prev: _zeros(64),
        entries: [_chainEntry(base.raw[0]), _chainEntry(base.raw[1])],
      );
      final ownerSeg1 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 1,
        prev: await sha512(ownerSeg0),
        entries: [
          _chainEntry(ownerRemovesBob),
          FeedEntry(
            FeedKind.seen,
            encodeSeenVector(ChainHead(2, honest), const {}),
          ),
        ],
      );
      final bobSeg0 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [_chainEntry(bobRemovesOwner)],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [ownerSeg0, ownerSeg1, bobSeg0],
        archive: MemoryFeedArchive(),
      );
      expect(view.chain.forks.single.winner, equals(bobRemovesOwner));
      expect(view.chain.head!.hash, honest);
      expect(view.acks[_owner]!.feedSeq, 1);
      expect(view.acks[_owner]!.head.seq, 2);
      expect(view.acks[_owner]!.head.hash, honest);
    });

    test('a stored ack settles a fork whose segment the folder no longer '
        'shows', () async {
      final base = await admitBob();
      final bobRemovesOwner = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _bob,
        w.bob,
        ChainPayload.remove(deviceId: _owner),
      );
      final ownerRemovesBob = await entryAt(
        2,
        base.head,
        ChainKind.remove,
        _owner,
        w.owner,
        ChainPayload.remove(deviceId: _bob),
      );
      final ownerSeg0 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 0,
        prev: _zeros(64),
        entries: [_chainEntry(base.raw[0]), _chainEntry(base.raw[1])],
      );
      final ownerSeg1 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 1,
        prev: await sha512(ownerSeg0),
        entries: [_chainEntry(ownerRemovesBob)],
      );
      final bobSeg0 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [_chainEntry(bobRemovesOwner)],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [ownerSeg0, ownerSeg1, bobSeg0],
        archive: MemoryFeedArchive(),
        acks: {
          _owner: (
            feedSeq: 1,
            head: ChainHead(2, await sha512(bobRemovesOwner)),
          ),
        },
      );
      expect(view.chain.forks.single.winner, equals(bobRemovesOwner));
      expect(view.chain.head!.hash, await sha512(bobRemovesOwner));
    });
  });

  group('hostile reads', () {
    /// A genesis entry that names [id] as its creator and owner, signed by [signer].
    Future<Uint8List> genesisBy(String id, SignKey signer) async {
      final chain = _Chain();
      return chain.add(
        kind: ChainKind.genesis,
        actor: id,
        signer: signer,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          kitWrapCommit: Uint8List(64),
          deviceId: id,
          signPub: signer.publicKey,
          boxPub: _boxFor(signer.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
        ),
      );
    }

    test(
      'once the pool\'s genesis is pinned, a second genesis is not read',
      () async {
        final pinned = await genesisBy(_owner, w.owner);
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: const [],
          // An entry that does not parse is left to the chain rules, which
          // refuse it; the genesis pin only looks at entries it can read.
          loose: [
            pinned,
            await genesisBy(_carol, w.carol),
            Uint8List.fromList([1, 2, 3]),
          ],
          archive: MemoryFeedArchive(),
          genesis: await sha512(pinned),
        );
        expect(view.chain.members.keys, [_owner]);
        expect(view.chain.forks, isEmpty);
      },
    );

    test('two genesis entries with no pinned genesis are listed as a fork, '
        'and the view is empty', () async {
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: const [],
        loose: [
          await genesisBy(_owner, w.owner),
          await genesisBy(_carol, w.carol),
        ],
        archive: MemoryFeedArchive(),
      );
      expect(view.chain.head, isNull);
      expect(view.chain.members, isEmpty);
      expect(view.chain.forks.single.seq, 0);
      expect(view.chain.forks.single.winner, isNull);
      expect(
        view.refusals.where((r) => r.kind == FolderRefusalKind.fork).single.seq,
        0,
      );
    });

    test('a folder that plants bad-signature entries at the head costs a '
        'bounded number of checks, and the real entry still applies', () async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          kitWrapCommit: Uint8List(64),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
        ),
      );
      final addBob = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _bob,
          signPub: w.bob.publicKey,
          boxPub: _boxFor(w.bob.publicKey),
        ),
      );
      final addCarol = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _carol,
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
      );
      final head = chain.head;
      final real = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 3,
        prev: head,
        kind: ChainKind.add,
        actor: _owner,
        payload: ChainPayload.add(
          deviceId: 'DAVEAAAAAAAAAAAAAAAAAA',
          signPub: _key(8).publicKey,
          boxPub: _boxFor(_key(8).publicKey),
        ),
        signer: w.owner,
        random: _rnd,
      );
      final forger = _key(9);
      final bogus = [
        for (var i = 0; i < 500; i++)
          await buildChainEntry(
            app: _app,
            poolId: _pool,
            seq: 3,
            prev: head,
            kind: ChainKind.add,
            actor: _bob,
            payload: ChainPayload.add(
              deviceId: 'bogus-$i',
              signPub: _placeholderSignPub(3),
              boxPub: _boxFor(_placeholderSignPub(3)),
            ),
            signer: forger,
            random: _rnd,
          ),
      ];
      final verdicts = ChainVerdicts();
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [genesis, addBob, addCarol, real, ...bogus],
        verdicts: verdicts,
      );
      expect(view.head!.hash, await sha512(real));
      // Three genesis-and-adds verify once each, the real entry once, and at
      // most kChainAttemptsPerActor of Bob's 500 forgeries.
      expect(
        verdicts.verifications,
        lessThanOrEqualTo(3 + 1 + kChainAttemptsPerActor),
      );
    });

    group('own segments planted by a folder writer', () {
      // The owner's genesis and Bob's add sit in its segment 0, Carol's add in
      // segment 1. The forger plants [forged] segments in the owner's feed, each
      // carrying an add at the seq after Bob's, signed by a key that is not the
      // owner's.
      Future<
        ({List<({Uint8List raw, Segment carrier})> carried, Uint8List real})
      >
      withPlanted(int forged) async {
        final chain = _Chain();
        final genesis = await chain.add(
          kind: ChainKind.genesis,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.genesis(
            kitPackage: Uint8List(366),
            kitWrapCommit: Uint8List(64),
            deviceId: _owner,
            signPub: w.owner.publicKey,
            boxPub: _boxFor(w.owner.publicKey),
            kitSignPub: _placeholderSignPub(255),
            kitId: Uint8List(32),
            kitBoxPub: Uint8List(kKemPubBytes),
          ),
        );
        final addBob = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _bob,
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          ),
        );
        final head = chain.head;
        final real = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _carol,
            signPub: w.carol.publicKey,
            boxPub: _boxFor(w.carol.publicKey),
          ),
        );
        final seg0 = await _segment(
          device: _owner,
          signer: w.owner,
          seq: 0,
          prev: _zeros(64),
          entries: [_chainEntry(genesis), _chainEntry(addBob)],
        );
        final seg1 = await _segment(
          device: _owner,
          signer: w.owner,
          seq: 1,
          prev: await sha512(seg0),
          entries: [_chainEntry(real)],
        );
        final forger = _key(9);
        final carried = <({Uint8List raw, Segment carrier})>[
          (raw: genesis, carrier: Segment.parse(seg0)),
          (raw: addBob, carrier: Segment.parse(seg0)),
          (raw: real, carrier: Segment.parse(seg1)),
        ];
        for (var i = 0; i < forged; i++) {
          final bogus = await buildChainEntry(
            app: _app,
            poolId: _pool,
            seq: 2,
            prev: head,
            kind: ChainKind.add,
            actor: _owner,
            payload: ChainPayload.add(
              deviceId: 'bogus-$i',
              signPub: _placeholderSignPub(3),
              boxPub: _boxFor(_placeholderSignPub(3)),
            ),
            signer: forger,
            random: _rnd,
          );
          final planted = await _segment(
            device: _owner,
            signer: forger,
            seq: 2 + i,
            prev: _zeros(64),
            entries: [_chainEntry(bogus)],
          );
          carried.add((raw: bogus, carrier: Segment.parse(planted)));
        }
        return (carried: carried, real: real);
      }

      test('a feed planted with forged segments costs one signature check '
          'before its forgery, and the genuine entry still applies', () async {
        final planted = await withPlanted(40);
        final signatures = SignatureCache();
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: const [],
          carried: planted.carried,
          signatures: signatures,
        );
        expect(view.head!.hash, await sha512(planted.real));
        // Segment 0, segment 1, then the first forgery ends the feed.
        expect(signatures.verifications, 3);
      });

      test('past the read budget no own segment is taken, and the genuine '
          'entry still applies on its own signature', () async {
        final planted = await withPlanted(2);
        final signatures = SignatureCache();
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: const [],
          carried: planted.carried,
          signatures: signatures,
          ownSegmentChecks: 1,
        );
        expect(view.head!.hash, await sha512(planted.real));
        expect(signatures.verifications, 1);
      });
    });

    test('a genesis whose payload does not parse starts no chain', () async {
      final signed = await buildChainEntry(
        app: _app,
        poolId: _pool,
        seq: 0,
        prev: ChainHead.zeroHash,
        kind: ChainKind.genesis,
        actor: _owner,
        payload: Uint8List.fromList([1, 2, 3]),
        signer: w.owner,
        random: _rnd,
      );
      final view = await evaluateChain(app: _app, poolId: _pool, raw: [signed]);
      expect(view.head, isNull);
    });

    test('garbage naming the owner, carried by a feed that sorts first, does '
        'not stop the owner\'s removal', () async {
      final chain = _Chain();
      final genesis = await chain.add(
        kind: ChainKind.genesis,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.genesis(
          kitPackage: Uint8List(366),
          kitWrapCommit: Uint8List(64),
          deviceId: _owner,
          signPub: w.owner.publicKey,
          boxPub: _boxFor(w.owner.publicKey),
          kitSignPub: _placeholderSignPub(255),
          kitId: Uint8List(32),
          kitBoxPub: Uint8List(kKemPubBytes),
        ),
      );
      final addBob = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _bob,
          signPub: w.bob.publicKey,
          boxPub: _boxFor(w.bob.publicKey),
        ),
      );
      final addCarol = await chain.add(
        kind: ChainKind.add,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.add(
          deviceId: _carol,
          signPub: w.carol.publicKey,
          boxPub: _boxFor(w.carol.publicKey),
        ),
      );
      final ownerSeg0 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 0,
        prev: _zeros(64),
        entries: [
          _chainEntry(genesis),
          _chainEntry(addBob),
          _chainEntry(addCarol),
        ],
      );
      final head = chain.head;
      final removeCarol = await chain.add(
        kind: ChainKind.remove,
        actor: _owner,
        signer: w.owner,
        payload: ChainPayload.remove(deviceId: _carol),
      );
      final ownerSeg1 = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 1,
        prev: await sha512(ownerSeg0),
        entries: [_chainEntry(removeCarol)],
      );
      // Bob's feed sorts first and carries six entries that name the owner at
      // the removal's seq. Bob's own signature covers the segment, not them.
      final forger = _key(9);
      final garbage = <FeedEntry>[];
      for (var i = 0; i < 6; i++) {
        final raw = await buildChainEntry(
          app: _app,
          poolId: _pool,
          seq: 3,
          prev: head,
          kind: ChainKind.remove,
          actor: _owner,
          payload: ChainPayload.remove(deviceId: _bob),
          signer: forger,
          random: _rnd,
        );
        garbage.add(_chainEntry(raw));
      }
      final bobSeg0 = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: garbage,
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [bobSeg0, ownerSeg0, ownerSeg1],
        archive: MemoryFeedArchive(),
      );
      expect(view.chain.head!.seq, 3);
      expect(view.chain.isActive(_carol), isFalse);
      expect(view.chain.isActive(_bob), isTrue);
    });

    group('a rekey must be backed by the segment that carries it', () {
      // Owner segment 0 holds genesis and Bob's add. Bob's segment 0 carries
      // his rekey, so the rekey's fromSeq may be at most 1.
      Future<
        ({
          Uint8List ownerSeg,
          Uint8List ownerCarrying,
          Uint8List bobSeg,
          SignKey next,
          Uint8List? ownerRemoval,
        })
      >
      rekeyed(int fromSeq, {bool removeBob = false}) async {
        final chain = _Chain();
        final genesis = await chain.add(
          kind: ChainKind.genesis,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.genesis(
            kitPackage: Uint8List(366),
            kitWrapCommit: Uint8List(64),
            deviceId: _owner,
            signPub: w.owner.publicKey,
            boxPub: _boxFor(w.owner.publicKey),
            kitSignPub: _placeholderSignPub(255),
            kitId: Uint8List(32),
            kitBoxPub: Uint8List(kKemPubBytes),
          ),
        );
        final addBob = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _bob,
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          ),
        );
        final next = _key(0x51);
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: chain.seq,
          prev: chain.head,
          actor: _bob,
          newSigner: next,
          signPub: next.publicKey,
          boxPub: _boxFor(next.publicKey),
          fromSeq: fromSeq,
          random: _rnd,
        );
        final rekey = await chain.add(
          kind: ChainKind.rekey,
          actor: _bob,
          signer: w.bob,
          payload: payload,
        );
        final ownerSeg = await _segment(
          device: _owner,
          signer: w.owner,
          seq: 0,
          prev: _zeros(64),
          entries: [_chainEntry(genesis), _chainEntry(addBob)],
        );
        Uint8List? ownerRemoval;
        if (removeBob) {
          final removal = await chain.add(
            kind: ChainKind.remove,
            actor: _owner,
            signer: w.owner,
            payload: ChainPayload.remove(deviceId: _bob),
          );
          ownerRemoval = await _segment(
            device: _owner,
            signer: w.owner,
            seq: 1,
            prev: await sha512(ownerSeg),
            entries: [_chainEntry(removal)],
          );
        }
        return (
          ownerSeg: ownerSeg,
          ownerCarrying: await _segment(
            device: _owner,
            signer: w.owner,
            seq: 0,
            prev: _zeros(64),
            entries: [
              _chainEntry(genesis),
              _chainEntry(addBob),
              _chainEntry(rekey),
            ],
          ),
          bobSeg: await _segment(
            device: _bob,
            signer: w.bob,
            seq: 0,
            prev: _zeros(64),
            entries: [_chainEntry(rekey)],
          ),
          next: next,
          ownerRemoval: ownerRemoval,
        );
      }

      Future<FeedView> read(
        ({
          Uint8List ownerSeg,
          Uint8List ownerCarrying,
          Uint8List bobSeg,
          SignKey next,
          Uint8List? ownerRemoval,
        })
        r,
      ) => readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [r.ownerSeg, r.bobSeg],
        archive: MemoryFeedArchive(),
      );

      test('a new key that starts at the segment after its carrier is '
          'applied', () async {
        final r = await rekeyed(1);
        final view = await read(r);
        expect(view.chain.members[_bob]!.signPub, r.next.publicKey);
      });

      test('a rekey copied into another device\'s segment does not start the '
          'new key', () async {
        final r = await rekeyed(1);
        final view = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [r.ownerCarrying],
          archive: MemoryFeedArchive(),
        );
        expect(view.chain.members[_bob]!.signPub, w.bob.publicKey);
      });

      test('a new key that starts beyond its carrier is refused, and the '
          'old key stays', () async {
        final r = await rekeyed(1 << 40);
        final view = await read(r);
        expect(view.chain.members[_bob]!.signPub, w.bob.publicKey);
        expect(
          view.refusals.any(
            (f) =>
                f.kind == FolderRefusalKind.refusedChainEntry &&
                f.deviceId == _bob &&
                f.seq == 2,
          ),
          isTrue,
        );
      });

      test('a removal stays when the removed device deletes the feed that '
          'carried its rekey', () async {
        final r = await rekeyed(1, removeBob: true);
        final archive = MemoryFeedArchive();
        final first = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [r.ownerSeg, r.ownerRemoval!, r.bobSeg],
          archive: archive,
        );
        expect(first.chain.isActive(_bob), isFalse);
        // Bob deletes its feed. The owner's files and the stored chain remain.
        final stored = first.chain;
        final second = await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [r.ownerSeg, r.ownerRemoval!],
          archive: archive,
          knownMembers: [_owner, _bob],
          knownChain: [
            for (var seq = 0; seq <= stored.head!.seq; seq++)
              stored.entryHashes[seq]!,
          ],
        );
        expect(second.refused[_bob], FeedRefusal.rollback);
        expect(second.chain.head!.seq, 3);
        expect(second.chain.isActive(_bob), isFalse);
        expect(second.chain.removedBy[_bob], _owner);
      });

      // Bob's first keys, before its rekey, may not admit a new device.
      Future<({ChainView view, int seq})> admitWithRekeyedKeys({
        required Uint8List signPub,
        required Uint8List boxPub,
      }) async {
        final chain = _Chain();
        final genesis = await chain.add(
          kind: ChainKind.genesis,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.genesis(
            kitPackage: Uint8List(366),
            kitWrapCommit: Uint8List(64),
            deviceId: _owner,
            signPub: w.owner.publicKey,
            boxPub: _boxFor(w.owner.publicKey),
            kitSignPub: _placeholderSignPub(255),
            kitId: Uint8List(32),
            kitBoxPub: Uint8List(kKemPubBytes),
          ),
        );
        final addBob = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _bob,
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          ),
        );
        final next = _key(0x52);
        final rekey = await chain.add(
          kind: ChainKind.rekey,
          actor: _bob,
          signer: w.bob,
          payload: await ChainPayload.rekey(
            app: _app,
            poolId: _pool,
            seq: chain.seq,
            prev: chain.head,
            actor: _bob,
            newSigner: next,
            signPub: next.publicKey,
            boxPub: _boxFor(next.publicKey),
            fromSeq: 1,
            random: _rnd,
          ),
        );
        final admit = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _carol,
            signPub: signPub,
            boxPub: boxPub,
          ),
        );
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [genesis, addBob, rekey, admit],
        );
        return (view: view, seq: 3);
      }

      test('a second rekey from the same seq is not applied', () async {
        final chain = _Chain();
        final genesis = await chain.add(
          kind: ChainKind.genesis,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.genesis(
            kitPackage: Uint8List(366),
            kitWrapCommit: Uint8List(64),
            deviceId: _owner,
            signPub: w.owner.publicKey,
            boxPub: _boxFor(w.owner.publicKey),
            kitSignPub: _placeholderSignPub(0x40),
            kitId: Uint8List(32),
            kitBoxPub: Uint8List(kKemPubBytes),
          ),
        );
        final addBob = await chain.add(
          kind: ChainKind.add,
          actor: _owner,
          signer: w.owner,
          payload: ChainPayload.add(
            deviceId: _bob,
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          ),
        );
        Future<Uint8List> rekeyTo(SignKey next, SignKey signer) async =>
            chain.add(
              kind: ChainKind.rekey,
              actor: _bob,
              signer: signer,
              payload: await ChainPayload.rekey(
                app: _app,
                poolId: _pool,
                seq: chain.seq,
                prev: chain.head,
                actor: _bob,
                newSigner: next,
                signPub: next.publicKey,
                boxPub: _boxFor(next.publicKey),
                fromSeq: 1,
                random: _rnd,
              ),
            );
        final first = _key(0x53);
        final second = _key(0x54);
        final one = await rekeyTo(first, w.bob);
        final two = await rekeyTo(second, first);
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [genesis, addBob, one, two],
        );
        // The first key would sign no seq at all.
        expect(view.members[_bob]!.signPub, first.publicKey);
      });

      test(
        'a new device cannot reuse a signing key a rekeyed device gave up',
        () async {
          final r = await admitWithRekeyedKeys(
            signPub: w.bob.publicKey,
            boxPub: _boxFor(w.carol.publicKey),
          );
          expect(r.view.isActive(_carol), isFalse);
          expect(r.view.refusedEntries, contains((seq: r.seq, actor: _owner)));
        },
      );

      test(
        'a new device cannot reuse a sealing key a rekeyed device gave up',
        () async {
          final r = await admitWithRekeyedKeys(
            signPub: w.carol.publicKey,
            boxPub: _boxFor(w.bob.publicKey),
          );
          expect(r.view.isActive(_carol), isFalse);
          expect(r.view.refusedEntries, contains((seq: r.seq, actor: _owner)));
        },
      );
    });
  });

  group('merge', () {
    test('concurrent versions fold through resolve in id order', () async {
      final ownerV = await sealRecordVersion(
        keys: w.keys,
        writerHead: ChainHead(0, ChainHead.zeroHash),
        collection: 'notes',
        localId: 'a',
        body: Uint8List.fromList(utf8Bytes('owner text')),
        modifiedMs: 5,
        schema: 1,
        writerDeviceId: _owner,
        parents: const [],
        random: _rnd,
      );
      final bobV = await sealRecordVersion(
        keys: w.keys,
        writerHead: ChainHead(0, ChainHead.zeroHash),
        collection: 'notes',
        localId: 'a',
        body: Uint8List.fromList(utf8Bytes('bob text')),
        modifiedMs: 6,
        schema: 1,
        writerDeviceId: _bob,
        parents: const [],
        random: _rnd,
      );
      final bobSeg = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [FeedEntry(FeedKind.record, bobV.encode())],
      );
      final ownerSeg1 = await w.cutBobAt(bobSeg);
      final ownerSeg = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 2,
        prev: await sha512(ownerSeg1),
        entries: [FeedEntry(FeedKind.record, ownerV.encode())],
      );
      final base = [w.ownerSeg0, ownerSeg1, ownerSeg, bobSeg];
      final adapter = _Adapter((local, remote) => const KeepLocal());
      final recordId = await _recordId('a');
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, ownerSeg, ownerSeg1, bobSeg].reversed,
        archive: MemoryFeedArchive(),
      );
      expect(view.heads[recordId], hasLength(2));
      final merged = await mergeFeedRecords(
        keys: w.keys,
        view: view,
        adapter: adapter,
      );
      expect(merged.records.single.heads, hasLength(2));
      expect(adapter.calls, hasLength(1));
      final first = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: base,
        archive: MemoryFeedArchive(),
      );
      final again = await mergeFeedRecords(
        keys: w.keys,
        view: first,
        adapter: _Adapter((l, r) => const KeepLocal()),
      );
      expect(again.records.single.body, merged.records.single.body);
    });

    test('a version naming both heads ends the conflict', () async {
      final ownerV = await sealRecordVersion(
        keys: w.keys,
        writerHead: ChainHead(0, ChainHead.zeroHash),
        collection: 'notes',
        localId: 'a',
        body: Uint8List.fromList(utf8Bytes('owner text')),
        modifiedMs: 5,
        schema: 1,
        writerDeviceId: _owner,
        parents: const [],
        random: _rnd,
      );
      final bobV = await sealRecordVersion(
        keys: w.keys,
        writerHead: ChainHead(0, ChainHead.zeroHash),
        collection: 'notes',
        localId: 'a',
        body: Uint8List.fromList(utf8Bytes('bob text')),
        modifiedMs: 6,
        schema: 1,
        writerDeviceId: _bob,
        parents: const [],
        random: _rnd,
      );
      final bobSeg = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [FeedEntry(FeedKind.record, bobV.encode())],
      );
      final ownerSeg1 = await w.cutBobAt(bobSeg);
      final ownerSeg = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 2,
        prev: await sha512(ownerSeg1),
        entries: [FeedEntry(FeedKind.record, ownerV.encode())],
      );
      final heads = [await ownerV.id(), await bobV.id()];
      final resolved = await sealRecordVersion(
        keys: w.keys,
        writerHead: ChainHead(0, ChainHead.zeroHash),
        collection: 'notes',
        localId: 'a',
        body: Uint8List.fromList(utf8Bytes('both')),
        modifiedMs: 7,
        schema: 1,
        writerDeviceId: _owner,
        parents: heads,
        random: _rnd,
      );
      final resolveSeg = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 3,
        prev: await sha512(ownerSeg),
        entries: [FeedEntry(FeedKind.record, resolved.encode())],
      );
      final adapter = _Adapter((l, r) => const KeepLocal());
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, ownerSeg1, ownerSeg, bobSeg, resolveSeg],
        archive: MemoryFeedArchive(),
      );
      final merged = await mergeFeedRecords(
        keys: w.keys,
        view: view,
        adapter: adapter,
      );
      expect(adapter.calls, isEmpty);
      expect(utf8.decode(merged.records.single.body!), 'both');
    });
  });

  group('refused construction', () {
    Future<Uint8List> build(List<FeedEntry> entries) async => buildSegment(
      app: _app,
      poolId: _pool,
      deviceId: _owner,
      seq: 0,
      prev: Uint8List(64),
      entries: entries,
      signer: SignKey.fromSeed(Uint8List.fromList(List.filled(32, 4))),
      random: _rnd,
    );

    test('an unknown entry kind code is a format error', () {
      expect(() => FeedKind.fromCode(99), throwsFormatException);
    });

    test('a record version needs a real record id', () {
      expect(
        () => RecordVersion(
          recordId: 'AAAA',
          parents: const [],
          envelope: Uint8List(1),
        ),
        throwsArgumentError,
      );
    });

    test('a segment with too many entries is not built', () async {
      final entry = FeedEntry(FeedKind.seen, Uint8List(0));
      await expectLater(
        build(List.filled(kFeedMaxEntries + 1, entry)),
        throwsA(isA<SegmentTooLargeException>()),
      );
    });

    test('a segment over 8 MiB is not built', () async {
      final big = FeedEntry(FeedKind.seen, Uint8List(kFeedMaxBytes));
      await expectLater(build([big]), throwsA(isA<SegmentTooLargeException>()));
    });

    test(
      'a segment at the entry budget is built, with room for its framing',
      () async {
        final entry = FeedEntry(
          FeedKind.seen,
          Uint8List(kFeedEntryBudget ~/ 2),
        );
        final raw = await build([entry, entry]);
        expect(raw.length, lessThanOrEqualTo(kFeedMaxBytes));
      },
    );

    test('an archive refuses a second segment at a seq it holds', () async {
      final archive = MemoryFeedArchive();
      final first = await build([FeedEntry(FeedKind.seen, Uint8List(1))]);
      await archive.store(_owner, 0, first);
      await archive.store(_owner, 0, first);
      await expectLater(
        archive.store(
          _owner,
          0,
          await build([FeedEntry(FeedKind.seen, Uint8List(2))]),
        ),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('merge choices', () {
    Future<Uint8List> sealed(
      PoolKeys keys,
      String writer,
      String text,
      int at,
    ) async => (await sealRecordVersion(
      keys: keys,
      writerHead: ChainHead(0, ChainHead.zeroHash),
      collection: 'notes',
      localId: 'a',
      body: Uint8List.fromList(utf8Bytes(text)),
      modifiedMs: at,
      schema: 1,
      writerDeviceId: writer,
      parents: const [],
      random: _rnd,
    )).encode();

    Future<FeedView> twoHeads({
      PoolKeys? ownerKeys,
      PoolKeys? bobKeys,
      int ownerAt = 5,
    }) async {
      final bobSeg = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [
          FeedEntry(
            FeedKind.record,
            await sealed(bobKeys ?? w.keys, _bob, 'bob text', 6),
          ),
        ],
      );
      final ownerSeg1 = await w.cutBobAt(bobSeg);
      final ownerSeg = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 2,
        prev: await sha512(ownerSeg1),
        entries: [
          FeedEntry(
            FeedKind.record,
            await sealed(ownerKeys ?? w.keys, _owner, 'owner text', ownerAt),
          ),
        ],
      );
      return readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, ownerSeg1, ownerSeg, bobSeg],
        archive: MemoryFeedArchive(),
      );
    }

    Future<String> bodyAfter(FeedView view, ConflictChoice choice) async {
      final merged = await mergeFeedRecords(
        keys: w.keys,
        view: view,
        adapter: _Adapter((l, r) => choice),
      );
      return utf8.decode(merged.records.single.body!);
    }

    test('keeping the remote value yields the other head than keeping the '
        'local one', () async {
      final view = await twoHeads();
      final local = await bodyAfter(view, const KeepLocal());
      final remote = await bodyAfter(view, const KeepRemote());
      expect({local, remote}, {'owner text', 'bob text'});
    });

    test('a merged body becomes the record value', () async {
      final merged = await bodyAfter(
        await twoHeads(),
        Merged(Uint8List.fromList(utf8Bytes('merged text'))),
      );
      expect(merged, 'merged text');
    });

    test('a merged record takes the later modification time of its two '
        'heads, whichever head comes first', () async {
      final merged = await mergeFeedRecords(
        keys: w.keys,
        view: await twoHeads(ownerAt: 7),
        adapter: _Adapter(
          (l, r) => Merged(Uint8List.fromList(utf8Bytes('merged text'))),
        ),
      );
      expect(merged.records.single.modifiedMs, 7);
      final older = await mergeFeedRecords(
        keys: w.keys,
        view: await twoHeads(ownerAt: 3),
        adapter: _Adapter(
          (l, r) => Merged(Uint8List.fromList(utf8Bytes('merged text'))),
        ),
      );
      expect(older.records.single.modifiedMs, 6);
    });

    Future<Map<String, Uint8List?>> routesOf(
      ({String? body, int at}) owner,
      ({String? body, int at}) bob,
    ) async {
      Future<FeedEntry> head(
        PoolKeys keys,
        String who,
        ({String? body, int at}) v,
      ) async => FeedEntry(
        FeedKind.record,
        (await sealRecordVersion(
          keys: keys,
          writerHead: ChainHead(0, ChainHead.zeroHash),
          collection: kRouteCollection,
          localId: 'r',
          body: v.body == null ? null : Uint8List.fromList(utf8Bytes(v.body!)),
          modifiedMs: v.at,
          schema: 1,
          writerDeviceId: who,
          parents: const [],
          random: _rnd,
        )).encode(),
      );
      final bobSeg = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [await head(w.keys, _bob, bob)],
      );
      final ownerSeg1 = await w.cutBobAt(bobSeg);
      final ownerSeg = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 2,
        prev: await sha512(ownerSeg1),
        entries: [await head(w.keys, _owner, owner)],
      );
      final view = await readFeeds(
        signatures: SignatureCache(),
        app: _app,
        poolId: _pool,
        segments: [w.ownerSeg0, ownerSeg1, ownerSeg, bobSeg],
        archive: MemoryFeedArchive(),
      );
      return (await mergeFeedRecords(
        keys: w.keys,
        view: view,
        adapter: _Adapter((l, r) => const KeepLocal()),
      )).routes;
    }

    test('concurrent route heads settle on the newest write', () async {
      final routes = await routesOf((body: 'old', at: 5), (body: 'new', at: 9));
      expect(utf8.decode(routes['r']!), 'new');
      final swapped = await routesOf(
        (body: 'new', at: 9),
        (body: 'old', at: 5),
      );
      expect(utf8.decode(swapped['r']!), 'new');
    });

    test(
      'a delete wins a tie between route heads, from either writer',
      () async {
        for (final (owner, bob) in [
          ((body: null, at: 7), (body: 'live', at: 7)),
          ((body: 'live', at: 7), (body: null, at: 7)),
        ]) {
          final routes = await routesOf(owner, bob);
          expect(routes.containsKey('r'), isTrue);
          expect(routes['r'], isNull);
        }
      },
    );

    test('a record with a head sealed under an epoch this device lacks is '
        'held and counted, and folds in full once the key arrives', () async {
      // A device that holds epoch 2 alone lacks epoch 1, which the chain has
      // reached: both heads are sealed under it, so the record waits.
      final lacking = PoolKeys(
        app: _app,
        poolId: _pool,
        naming: w.keys.naming,
        epochs: {2: Uint8List.fromList(List.filled(64, 9))},
      );
      final adapter = _Adapter((l, r) => const KeepLocal());
      final held = await mergeFeedRecords(
        keys: lacking,
        view: await twoHeads(),
        adapter: adapter,
      );
      expect(held.unreadable, 2);
      expect(held.records, isEmpty);
      expect(adapter.calls, isEmpty);

      final full = await mergeFeedRecords(
        keys: w.keys,
        view: await twoHeads(),
        adapter: _Adapter((l, r) => const KeepLocal()),
      );
      expect(full.unreadable, 0);
      expect(full.records.single.heads, hasLength(2));
    });

    test('a head that fails under a key this device holds is garbage, and the '
        'record folds from its readable head', () async {
      final garbage = PoolKeys(
        app: _app,
        poolId: _pool,
        naming: w.keys.naming,
        epochs: {1: Uint8List.fromList(List.filled(64, 9))},
      );
      final adapter = _Adapter((l, r) => const KeepLocal());
      final merged = await mergeFeedRecords(
        keys: w.keys,
        view: await twoHeads(bobKeys: garbage),
        adapter: adapter,
      );
      expect(merged.unreadable, 1);
      expect(utf8.decode(merged.records.single.body!), 'owner text');
      expect(adapter.calls, isEmpty);
    });

    test('a record whose heads all fail under keys this device holds is left '
        'out, and each head is counted', () async {
      final garbage = PoolKeys(
        app: _app,
        poolId: _pool,
        naming: w.keys.naming,
        epochs: {1: Uint8List.fromList(List.filled(64, 9))},
      );
      final merged = await mergeFeedRecords(
        keys: w.keys,
        view: await twoHeads(ownerKeys: garbage, bobKeys: garbage),
        adapter: _Adapter((l, r) => const KeepLocal()),
      );
      expect(merged.unreadable, 2);
      expect(merged.records, isEmpty);
    });

    test('a route with a head sealed under an epoch this device lacks is held '
        'too', () async {
      final other = PoolKeys(
        app: _app,
        poolId: _pool,
        naming: w.keys.naming,
        epochs: {2: Uint8List.fromList(List.filled(64, 9))},
      );
      final bobSeg = await _segment(
        device: _bob,
        signer: w.bob,
        seq: 0,
        prev: _zeros(64),
        entries: [
          FeedEntry(
            FeedKind.record,
            (await sealRecordVersion(
              keys: w.keys,
              writerHead: ChainHead(0, ChainHead.zeroHash),
              collection: kRouteCollection,
              localId: 'r',
              body: Uint8List.fromList(utf8Bytes('new')),
              modifiedMs: 9,
              schema: 1,
              writerDeviceId: _bob,
              parents: const [],
              random: _rnd,
            )).encode(),
          ),
        ],
      );
      final ownerSeg1 = await w.cutBobAt(bobSeg);
      final ownerSeg = await _segment(
        device: _owner,
        signer: w.owner,
        seq: 2,
        prev: await sha512(ownerSeg1),
        entries: [
          FeedEntry(
            FeedKind.record,
            (await sealRecordVersion(
              keys: w.keys,
              writerHead: ChainHead(0, ChainHead.zeroHash),
              collection: kRouteCollection,
              localId: 'r',
              body: Uint8List.fromList(utf8Bytes('old')),
              modifiedMs: 5,
              schema: 1,
              writerDeviceId: _owner,
              parents: const [],
              random: _rnd,
            )).encode(),
          ),
        ],
      );
      // The device holds epoch 2 alone, and both route heads are sealed under
      // epoch 1, which the chain has reached.
      final merged = await mergeFeedRecords(
        keys: other,
        view: await readFeeds(
          signatures: SignatureCache(),
          app: _app,
          poolId: _pool,
          segments: [w.ownerSeg0, ownerSeg1, ownerSeg, bobSeg],
          archive: MemoryFeedArchive(),
        ),
        adapter: _Adapter((l, r) => const KeepLocal()),
      );
      expect(merged.unreadable, 2);
      expect(merged.routes, isEmpty);
    });

    test('three devices folding the same heads with equal modifiedMs keep the '
        'same value, whichever one folds', () async {
      final view = await twoHeads(ownerAt: 6);
      final bodies = <String>{};
      for (final observer in [_owner, _bob, 'ZZZZZZZZZZZZZZZZZZZZZZ']) {
        final merged = await mergeFeedRecords(
          keys: w.keys,
          view: view,
          adapter: _Adapter(
            (l, r) => lastWriterWins(l, r, localDeviceId: observer),
          ),
        );
        bodies.add(utf8.decode(merged.records.single.body!));
      }
      expect(bodies, hasLength(1));
    });
  });
}

bool _lessThan(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return a[i] < b[i];
  }
  return false;
}

/// Every order of [items].
List<List<T>> _orders<T>(List<T> items) {
  if (items.length <= 1) return [items];
  return [
    for (var i = 0; i < items.length; i++)
      for (final rest in _orders([
        for (var j = 0; j < items.length; j++)
          if (j != i) items[j],
      ]))
        [items[i], ...rest],
  ];
}
