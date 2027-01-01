import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/chain_rules.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:test/test.dart';

const _app = 'app';
const _pool = 'pool-under-test';
final _rand = Random(19);

Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rand.nextInt(256)));

class _Person {
  _Person(this.id, this.sign, this.box);

  // Member ids are 22-character canonical base64url. The kit's name is not a device.
  static Future<_Person> make(String name) async => _Person(
    name == kKitActor ? name : name.padRight(22, 'A'),
    SignKey.fromSeed(_bytes(32)),
    KemKey.fromSeed(_bytes(64)),
  );

  final String id;
  final SignKey sign;
  final KemKey box;

  Uint8List get signPub => sign.publicKey;
  Uint8List get boxPub => box.publicKey;
}

/// The entries of one chain as raw bytes, as the feed reader takes them.
class _Log {
  final List<Uint8List> raws = [];

  Future<ChainHead> head() async {
    if (raws.isEmpty) return ChainHead(-1, ChainHead.zeroHash);
    final last = ChainEntry.parse(raws.last);
    return ChainHead(last.seq, await last.hash());
  }

  Future<Uint8List> entry(
    ChainKind kind,
    String actor,
    Uint8List payload,
    SignKey signer,
  ) async {
    final h = await head();
    return buildChainEntry(
      app: _app,
      poolId: _pool,
      seq: h.nextSeq,
      prev: h.nextPrev,
      kind: kind,
      actor: actor,
      payload: payload,
      signer: signer,
      random: _rand,
    );
  }

  Future<void> add(
    ChainKind kind,
    String actor,
    Uint8List payload,
    SignKey signer,
  ) async => raws.add(await entry(kind, actor, payload, signer));

  Future<ChainView> folder(Uint8List bad) =>
      evaluateChain(app: _app, poolId: _pool, raw: [...raws, bad]);
}

/// The reader refuses [bad] after the log, and the log's own head is kept.
Future<void> _expectRefused(_Log log, Uint8List bad, String why) async {
  final view = await log.folder(bad);
  expect(view.head!.seq, log.raws.length - 1, reason: '$why: accepted');
}

/// Facts of a chain with no recovery open, whose kit signs with [kitSignPub].
class _NoRecoveryFacts implements ChainFacts {
  _NoRecoveryFacts(this.kitSignPub);

  @override
  final Uint8List kitSignPub;
  @override
  Uint8List? get kitBoxPub => null;
  @override
  int get currentEpoch => 0;
  @override
  bool get rotationDue => false;
  @override
  int get protocol => 1;
  @override
  bool get deleted => false;
  @override
  bool get kitSpent => false;
  @override
  String? get pendingDevice => null;
  @override
  bool recoveryHoldsKey(Uint8List signPub, Uint8List boxPub) => false;
  @override
  Iterable<String> get activeDeviceIds => const ['owner-id'];
  @override
  bool isActive(String deviceId) => deviceId == 'owner-id';
  @override
  bool isKnown(String deviceId) => deviceId == 'owner-id';
  @override
  bool hasCaseVariant(String deviceId) => false;
  @override
  Uint8List? memberSignPub(String deviceId) => null;
  @override
  bool holdsKey(Uint8List signPub, Uint8List boxPub) => false;

  @override
  bool holdsKeyOfOther(String deviceId, Uint8List signPub, Uint8List boxPub) =>
      false;
}

void main() {
  late _Person alice;
  late _Person bob;
  late _Person carol;
  late _Person dave;
  late _Person erin;
  late _Person kit;
  late _Log log;

  setUpAll(() async {
    alice = await _Person.make('alice');
    bob = await _Person.make('bob');
    carol = await _Person.make('carol');
    dave = await _Person.make('dave');
    erin = await _Person.make('erin');
    kit = await _Person.make(kKitActor);
  });

  // Genesis, three adds, then carol removed: alice, bob and dave are active.
  setUp(() async {
    log = _Log();
    await log.add(
      ChainKind.genesis,
      alice.id,
      ChainPayload.genesis(
        kitPackage: Uint8List(366),
        kitWrapCommit: Uint8List(64),
        deviceId: alice.id,
        signPub: alice.signPub,
        boxPub: alice.boxPub,
        kitSignPub: kit.signPub,
        kitId: Uint8List(32),
        kitBoxPub: kit.boxPub,
      ),
      alice.sign,
    );
    for (final p in [bob, carol, dave]) {
      await log.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(deviceId: p.id, signPub: p.signPub, boxPub: p.boxPub),
        alice.sign,
      );
    }
    await log.add(
      ChainKind.remove,
      alice.id,
      ChainPayload.remove(deviceId: carol.id),
      alice.sign,
    );
  });

  test('a recovery completes only while one is open', () async {
    final kitKey = SignKey.fromSeed(_bytes(32));
    final raw = await buildChainEntry(
      app: _app,
      poolId: _pool,
      seq: 1,
      prev: ChainHead.zeroHash,
      kind: ChainKind.recoverComplete,
      actor: kKitActor,
      payload: Uint8List(0),
      signer: kitKey,
      random: _rand,
    );
    final refusal = await refuseChainEntry(
      app: _app,
      poolId: _pool,
      entry: ChainEntry.parse(raw),
      body: const ChainBody(),
      facts: _NoRecoveryFacts(kitKey.publicKey),
    );
    expect(refusal, 'no recovery is open');
  });

  group('the entry rules', () {
    test('a valid entry is accepted', () async {
      final ok = await log.entry(
        ChainKind.rotate,
        alice.id,
        ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
        alice.sign,
      );
      final view = await log.folder(ok);
      expect(view.head!.seq, log.raws.length);
    });

    test('an add whose keys have the wrong size', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: Uint8List(1),
          ),
          alice.sign,
        ),
        'add with a one-byte sealing key',
      );
    });

    test('an add whose signing key anyone could sign for', () async {
      // ML-DSA's t1 all zero: the signature with z = 0 verifies for any
      // message, whatever the seed before it.
      final degenerate = Uint8List(kSignPubBytes)..fillRange(0, 32, 7);
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: erin.id,
            signPub: degenerate,
            boxPub: erin.boxPub,
          ),
          alice.sign,
        ),
        'add with a degenerate signing key',
      );
    });

    test('a kit replacement closes the recovery the old kit opened', () async {
      await log.add(
        ChainKind.recoverStart,
        kKitActor,
        ChainPayload.recoverStart(
          deviceId: erin.id,
          signPub: erin.signPub,
          boxPub: erin.boxPub,
        ),
        kit.sign,
      );
      expect(
        (await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: log.raws,
        )).pendingRecovery?.id,
        erin.id,
      );
      final next = await _Person.make('next');
      await log.add(
        ChainKind.kit,
        alice.id,
        ChainPayload.kit(
          signPub: next.signPub,
          kitId: _bytes(32),
          kitPackage: Uint8List(366),
          boxPub: next.boxPub,
          wrapCommit: _bytes(64),
        ),
        alice.sign,
      );
      final view = await evaluateChain(app: _app, poolId: _pool, raw: log.raws);
      expect(view.head!.seq, log.raws.length - 1);
      expect(view.pendingRecovery, isNull);
    });

    test('an add of a member already in the chain', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        ),
        'add of an active member',
      );
    });

    test('an add of a removed device, which joins once only', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: carol.id,
            signPub: carol.signPub,
            boxPub: carol.boxPub,
          ),
          alice.sign,
        ),
        'add of a removed device',
      );
    });

    test('an add that names the recovery kit as a device', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: kKitActor,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          alice.sign,
        ),
        'add of the kit',
      );
    });

    test('a member removes another active member', () async {
      final view = await log.folder(
        await log.entry(
          ChainKind.remove,
          bob.id,
          ChainPayload.remove(deviceId: dave.id),
          bob.sign,
        ),
      );
      expect(view.head!.seq, log.raws.length);
      expect(view.isActive(dave.id), isFalse);
    });

    test(
      'a member removes the creator, which leaves no owner to ask',
      () async {
        final view = await log.folder(
          await log.entry(
            ChainKind.remove,
            bob.id,
            ChainPayload.remove(deviceId: alice.id),
            bob.sign,
          ),
        );
        expect(view.head!.seq, log.raws.length);
        expect(view.isActive(alice.id), isFalse);
        expect(view.isActive(bob.id), isTrue);
      },
    );

    test('a member leaves while other devices remain', () async {
      final view = await log.folder(
        await log.entry(
          ChainKind.remove,
          alice.id,
          ChainPayload.remove(deviceId: alice.id),
          alice.sign,
        ),
      );
      expect(view.head!.seq, log.raws.length);
      expect(view.isActive(alice.id), isFalse);
      expect(view.isActive(bob.id), isTrue);
    });

    test('a removal of a device that is no longer a member', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.remove,
          bob.id,
          ChainPayload.remove(deviceId: carol.id),
          bob.sign,
        ),
        'remove of a removed device',
      );
    });

    test('a removal by a device that is no longer active', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          carol.id,
          ChainPayload.add(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          carol.sign,
        ),
        'add by a removed device',
      );
    });

    test('an entry whose signature is by another device', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          bob.id,
          ChainPayload.add(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          alice.sign,
        ),
        'bad signature',
      );
    });

    test('a delete by any active member ends the pool', () async {
      final ok = await log.entry(
        ChainKind.delete,
        bob.id,
        ChainPayload.delete(),
        bob.sign,
      );
      expect((await log.folder(ok)).deleted, isTrue);
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.delete,
          carol.id,
          ChainPayload.delete(),
          carol.sign,
        ),
        'delete by a removed member',
      );
    });

    test('a kit replacement by any active member', () async {
      final newKit = SignKey.fromSeed(_bytes(32));
      final view = await log.folder(
        await log.entry(
          ChainKind.kit,
          bob.id,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            wrapCommit: Uint8List(64),
            signPub: newKit.publicKey,
            kitId: Uint8List(32),
            boxPub: (KemKey.fromSeed(_bytes(64))).publicKey,
          ),
          bob.sign,
        ),
      );
      expect(view.head!.seq, log.raws.length);
      expect(view.kitSignPub, equals(newKit.publicKey));
    });

    group('while a recovery is open', () {
      setUp(() async {
        await log.add(
          ChainKind.recoverStart,
          kKitActor,
          ChainPayload.recoverStart(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          kit.sign,
        );
      });

      test('an add on its keys under another id is refused', () async {
        final other = await _Person.make('other');
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.add,
            alice.id,
            ChainPayload.add(
              deviceId: other.id,
              signPub: other.signPub,
              boxPub: erin.boxPub,
            ),
            alice.sign,
          ),
          'add on the recovering device\'s box key',
        );
      });

      test('a rekey onto its keys is refused', () async {
        final newSign = SignKey.fromSeed(_bytes(32));
        final h = await log.head();
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.rekey,
            bob.id,
            await ChainPayload.rekey(
              app: _app,
              poolId: _pool,
              seq: h.nextSeq,
              prev: h.nextPrev,
              actor: bob.id,
              newSigner: newSign,
              signPub: newSign.publicKey,
              boxPub: erin.boxPub,
              fromSeq: 1,
              random: _rand,
            ),
            bob.sign,
          ),
          'rekey onto the recovering device\'s box key',
        );
      });
    });

    group('a kit on keys the chain already named', () {
      Future<Uint8List> kitEntry(Uint8List signPub, Uint8List boxPub) =>
          log.entry(
            ChainKind.kit,
            bob.id,
            ChainPayload.kit(
              kitPackage: Uint8List(366),
              wrapCommit: Uint8List(64),
              signPub: signPub,
              kitId: Uint8List(32),
              boxPub: boxPub,
            ),
            bob.sign,
          );

      test('of a removed device is refused', () async {
        await _expectRefused(
          log,
          await kitEntry(carol.signPub, _bytes(kKemPubBytes)),
          'kit on a removed device\'s sign key',
        );
        await _expectRefused(
          log,
          await kitEntry(_bytes(kSignPubBytes), carol.boxPub),
          'kit on a removed device\'s box key',
        );
      });

      test('of an earlier kit is refused', () async {
        final next = await _Person.make('next');
        await log.add(
          ChainKind.kit,
          alice.id,
          ChainPayload.kit(
            signPub: next.signPub,
            kitId: _bytes(32),
            kitPackage: Uint8List(366),
            boxPub: next.boxPub,
            wrapCommit: _bytes(64),
          ),
          alice.sign,
        );
        await _expectRefused(
          log,
          await kitEntry(kit.signPub, kit.boxPub),
          'kit back on the genesis kit\'s keys',
        );
      });

      test('of the live kit, stated again, is taken', () async {
        final view = await log.folder(await kitEntry(kit.signPub, kit.boxPub));
        expect(view.head!.seq, log.raws.length);
      });

      test('and an add on the genesis kit\'s keys is refused', () async {
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.add,
            alice.id,
            ChainPayload.add(
              deviceId: erin.id,
              signPub: kit.signPub,
              boxPub: erin.boxPub,
            ),
            alice.sign,
          ),
          'add on the kit\'s key',
        );
      });
    });

    test('a kit replacement by a removed member', () async {
      final newKit = SignKey.fromSeed(_bytes(32));
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.kit,
          carol.id,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            wrapCommit: Uint8List(64),
            signPub: newKit.publicKey,
            kitId: Uint8List(32),
            boxPub: (KemKey.fromSeed(_bytes(64))).publicKey,
          ),
          carol.sign,
        ),
        'kit replaced by a removed member',
      );
    });

    test('a kit entry signed by the recovery kit', () async {
      final newKit = SignKey.fromSeed(_bytes(32));
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.kit,
          kKitActor,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            wrapCommit: Uint8List(64),
            signPub: newKit.publicKey,
            kitId: Uint8List(32),
            boxPub: (KemKey.fromSeed(_bytes(64))).publicKey,
          ),
          kit.sign,
        ),
        'kit kind signed by the kit',
      );
    });

    test('a rotation that skips an epoch', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.rotate,
          alice.id,
          ChainPayload.rotate(epoch: 3, authHash: _bytes(64)),
          alice.sign,
        ),
        'rotation skips an epoch',
      );
    });

    test('any active member rotates a due pool', () async {
      final view = await log.folder(
        await log.entry(
          ChainKind.rotate,
          bob.id,
          ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
          bob.sign,
        ),
      );
      expect(view.head!.seq, log.raws.length);
      expect(view.epoch, 2);
    });

    test('a removed member rotates nothing', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.rotate,
          carol.id,
          ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
          carol.sign,
        ),
        'a removed member rotates a due pool',
      );
    });

    test('a rotation with nothing due is refused', () async {
      await log.add(
        ChainKind.rotate,
        alice.id,
        ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
        alice.sign,
      );
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.rotate,
          alice.id,
          ChainPayload.rotate(epoch: 3, authHash: _bytes(64)),
          alice.sign,
        ),
        'rotation with nothing due',
      );
    });

    test(
      'the device whose rekey made a rotation due rotates it, once',
      () async {
        final newSign = SignKey.fromSeed(_bytes(32));
        final h = await log.head();
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: h.nextSeq,
          prev: h.nextPrev,
          actor: bob.id,
          newSigner: newSign,
          signPub: newSign.publicKey,
          boxPub: bob.boxPub,
          fromSeq: 1,
          random: _rand,
        );
        await log.add(ChainKind.rekey, bob.id, payload, bob.sign);
        final rotate = await log.entry(
          ChainKind.rotate,
          bob.id,
          ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
          newSign,
        );
        expect((await log.folder(rotate)).head!.seq, log.raws.length);
        await log.add(
          ChainKind.rotate,
          bob.id,
          ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
          newSign,
        );
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.rotate,
            bob.id,
            ChainPayload.rotate(epoch: 3, authHash: _bytes(64)),
            newSign,
          ),
          'rotation by the rekeyer after its rotation landed',
        );
      },
    );

    test('a removal leaves the due rotation to any active member, and the '
        'removed one is out of it', () async {
      final newSign = SignKey.fromSeed(_bytes(32));
      final h = await log.head();
      final payload = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: h.nextSeq,
        prev: h.nextPrev,
        actor: bob.id,
        newSigner: newSign,
        signPub: newSign.publicKey,
        boxPub: bob.boxPub,
        fromSeq: 1,
        random: _rand,
      );
      await log.add(ChainKind.rekey, bob.id, payload, bob.sign);
      await log.add(
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: dave.id),
        alice.sign,
      );
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.rotate,
          dave.id,
          ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
          dave.sign,
        ),
        'a device removed since the rekey rotates',
      );
      final view = await log.folder(
        await log.entry(
          ChainKind.rotate,
          alice.id,
          ChainPayload.rotate(epoch: 2, authHash: _bytes(64)),
          alice.sign,
        ),
      );
      expect(view.epoch, 2);
      expect(view.rotationDue, isFalse);
    });

    test('a rekey whose new key does not sign it', () async {
      final newSign = SignKey.fromSeed(_bytes(32));
      final otherSign = SignKey.fromSeed(_bytes(32));
      final h = await log.head();
      final payload = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: h.nextSeq,
        prev: h.nextPrev,
        actor: bob.id,
        newSigner: otherSign,
        signPub: newSign.publicKey,
        boxPub: bob.boxPub,
        fromSeq: 1,
        random: _rand,
      );
      await _expectRefused(
        log,
        await log.entry(ChainKind.rekey, bob.id, payload, bob.sign),
        'rekey signed by another key',
      );
    });

    test('a rekey onto the keys of a removed device', () async {
      final newSign = SignKey.fromSeed(_bytes(32));
      final h = await log.head();
      final payload = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: h.nextSeq,
        prev: h.nextPrev,
        actor: bob.id,
        newSigner: newSign,
        signPub: newSign.publicKey,
        // Carol was removed in setUp, and she still holds this box key.
        boxPub: carol.boxPub,
        fromSeq: 1,
        random: _rand,
      );
      await _expectRefused(
        log,
        await log.entry(ChainKind.rekey, bob.id, payload, bob.sign),
        'rekey onto a removed device\'s keys',
      );
    });

    test('a recovery started by a member rather than the kit', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.recoverStart,
          bob.id,
          ChainPayload.recoverStart(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          bob.sign,
        ),
        'recovery started by a member',
      );
    });

    test('a recovery started for a device already a member', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.recoverStart,
          kKitActor,
          ChainPayload.recoverStart(
            deviceId: dave.id,
            signPub: dave.signPub,
            boxPub: dave.boxPub,
          ),
          kit.sign,
        ),
        'recovery for an active member',
      );
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.recoverStart,
          kKitActor,
          ChainPayload.recoverStart(
            deviceId: carol.id,
            signPub: carol.signPub,
            boxPub: carol.boxPub,
          ),
          kit.sign,
        ),
        'recovery for a removed device',
      );
    });

    test(
      'a recovery started for a malformed id or a case variant of a member',
      () async {
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.recoverStart,
            kKitActor,
            ChainPayload.recoverStart(
              deviceId: 'Not A Device',
              signPub: dave.signPub,
              boxPub: dave.boxPub,
            ),
            kit.sign,
          ),
          'recovery for a malformed device id',
        );
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.recoverStart,
            kKitActor,
            ChainPayload.recoverStart(
              deviceId: dave.id.toUpperCase(),
              signPub: dave.signPub,
              boxPub: dave.boxPub,
            ),
            kit.sign,
          ),
          'recovery for a case variant of a member',
        );
      },
    );

    test(
      'a recover-cancel or recover-complete with no open recovery',
      () async {
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.recoverCancel,
            kKitActor,
            ChainPayload.recoverCancel(deviceId: dave.id),
            kit.sign,
          ),
          'cancel with none open',
        );
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.recoverComplete,
            kKitActor,
            ChainPayload.recoverComplete(deviceId: dave.id),
            kit.sign,
          ),
          'complete with none open',
        );
      },
    );
    test('two members\' kit entries at one seq: the more senior one stands, '
        'and the fork is listed', () async {
      final erin = await _Person.make('erin');
      await log.add(
        ChainKind.recoverStart,
        kKitActor,
        ChainPayload.recoverStart(
          deviceId: erin.id,
          signPub: erin.signPub,
          boxPub: erin.boxPub,
        ),
        kit.sign,
      );
      await log.add(
        ChainKind.recoverCancel,
        alice.id,
        ChainPayload.recoverCancel(deviceId: erin.id),
        alice.sign,
      );
      Future<Uint8List> kitBy(_Person m) async {
        final fresh = await _Person.make('kit-${m.id}');
        return log.entry(
          ChainKind.kit,
          m.id,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            wrapCommit: Uint8List(64),
            signPub: fresh.signPub,
            kitId: Uint8List(32),
            boxPub: fresh.boxPub,
          ),
          m.sign,
        );
      }

      final bobKit = await kitBy(bob);
      final daveKit = await kitBy(dave);
      final both = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...log.raws, daveKit, bobKit],
      );
      expect(both.forks.single.winner, equals(bobKit));
      expect(both.head!.hash, await sha512(bobKit));
      expect(both.refusedEntries, isEmpty);
    });
  });

  group('the recovery kit against members', () {
    Future<Uint8List> at(
      int seq,
      Uint8List prev,
      ChainKind kind,
      String actor,
      Uint8List payload,
      SignKey signer,
    ) => buildChainEntry(
      app: _app,
      poolId: _pool,
      seq: seq,
      prev: prev,
      kind: kind,
      actor: actor,
      payload: payload,
      signer: signer,
      random: _rand,
    );

    test('a member write beats a late recover-start at its seq, and the '
        'removal after it still applies', () async {
      final frank = await _Person.make('frank');
      final h = await log.head();
      final memberWrite = await at(
        h.nextSeq,
        h.nextPrev,
        ChainKind.add,
        bob.id,
        ChainPayload.add(
          deviceId: erin.id,
          signPub: erin.signPub,
          boxPub: erin.boxPub,
        ),
        bob.sign,
      );
      final removal = await at(
        h.nextSeq + 1,
        await sha512(memberWrite),
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: dave.id),
        alice.sign,
      );
      final lateStart = await at(
        h.nextSeq,
        h.nextPrev,
        ChainKind.recoverStart,
        kKitActor,
        ChainPayload.recoverStart(
          deviceId: frank.id,
          signPub: frank.signPub,
          boxPub: frank.boxPub,
        ),
        kit.sign,
      );
      final forked = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...log.raws, memberWrite, removal, lateStart],
      );
      expect(forked.forks.single.seq, h.nextSeq);
      expect(forked.forks.single.winner, equals(memberWrite));
      expect(forked.head!.seq, h.nextSeq + 1);
      expect(forked.isActive(dave.id), isFalse);
      expect(forked.pendingRecovery, isNull);
    });

    test('a member write beats a recover-start at its seq, so the kit only '
        'delays the recovery', () async {
      final frank = await _Person.make('frank');
      final h = await log.head();
      final memberWrite = await at(
        h.nextSeq,
        h.nextPrev,
        ChainKind.add,
        bob.id,
        ChainPayload.add(
          deviceId: erin.id,
          signPub: erin.signPub,
          boxPub: erin.boxPub,
        ),
        bob.sign,
      );
      final kitStart = await at(
        h.nextSeq,
        h.nextPrev,
        ChainKind.recoverStart,
        kKitActor,
        ChainPayload.recoverStart(
          deviceId: frank.id,
          signPub: frank.signPub,
          boxPub: frank.boxPub,
        ),
        kit.sign,
      );
      final stalled = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [...log.raws, memberWrite, kitStart],
      );
      expect(stalled.forks.single.winner, equals(memberWrite));
      expect(stalled.head!.hash, await sha512(memberWrite));
      expect(stalled.isActive(erin.id), isTrue);
      expect(stalled.pendingRecovery, isNull);
    });
  });

  group('device ids the kit and an open recovery hold', () {
    test('the recovery kit\'s own device id is not a device, in an add or a '
        'recovery', () async {
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: kKitDevice,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          alice.sign,
        ),
        'add of the kit device id',
      );
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.recoverStart,
          kKitActor,
          ChainPayload.recoverStart(
            deviceId: kKitDevice,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          kit.sign,
        ),
        'recovery for the kit device id',
      );
    });

    test('a new device id with a known device\'s keys is refused, in an add '
        'or a recovery, removed devices included', () async {
      for (final copied in [bob, carol]) {
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.add,
            alice.id,
            ChainPayload.add(
              deviceId: erin.id,
              signPub: copied.signPub,
              boxPub: erin.boxPub,
            ),
            alice.sign,
          ),
          'add with the sign key of ${copied.id}',
        );
        await _expectRefused(
          log,
          await log.entry(
            ChainKind.recoverStart,
            kKitActor,
            ChainPayload.recoverStart(
              deviceId: erin.id,
              signPub: erin.signPub,
              boxPub: copied.boxPub,
            ),
            kit.sign,
          ),
          'recovery with the box key of ${copied.id}',
        );
      }
    });

    test('an add of the device whose recovery is open is refused', () async {
      await log.add(
        ChainKind.recoverStart,
        kKitActor,
        ChainPayload.recoverStart(
          deviceId: erin.id,
          signPub: erin.signPub,
          boxPub: erin.boxPub,
        ),
        kit.sign,
      );
      await _expectRefused(
        log,
        await log.entry(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          alice.sign,
        ),
        'add of the device being recovered',
      );
    });
  });

  group('inviteLapsed', () {
    const window = Duration(minutes: 15);
    const added = 1000000;

    test('an unproven invite lapses only after the window', () {
      bool lapsed(int nowMs) => inviteLapsed(
        proven: false,
        addedAtMs: added,
        nowMs: nowMs,
        window: window,
      );
      expect(lapsed(added + window.inMilliseconds - 1), isFalse);
      expect(lapsed(added + window.inMilliseconds), isFalse);
      expect(lapsed(added + window.inMilliseconds + 1), isTrue);
    });

    test('a proven device never lapses', () {
      expect(
        inviteLapsed(
          proven: true,
          addedAtMs: added,
          nowMs: added + window.inMilliseconds * 10,
          window: window,
        ),
        isFalse,
      );
    });

    test('an invite with no receipt time does not lapse', () {
      expect(
        inviteLapsed(
          proven: false,
          addedAtMs: null,
          nowMs: added + window.inMilliseconds * 10,
          window: window,
        ),
        isFalse,
      );
    });
  });
}
