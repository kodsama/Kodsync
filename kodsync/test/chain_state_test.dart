import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/chain_state.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/feed_state.dart';
import 'package:test/test.dart';

const _app = 'app';
const _pool = 'pool-under-test';
final _rand = Random(7);

Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rand.nextInt(256)));

/// Whether hash [a] sorts before hash [b].
bool _lowerHash(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return a[i] < b[i];
  }
  return false;
}

class _Person {
  _Person(this.id, this.sign, this.box);

  // Device ids are 22 characters in canonical base64url, so names pad to that.
  static Future<_Person> make(String name) async => _Person(
    name.padRight(22, 'A'),
    SignKey.fromSeed(_bytes(32)),
    KemKey.fromSeed(_bytes(64)),
  );

  final String id;
  SignKey sign;
  KemKey box;

  Uint8List get signPub => sign.publicKey;
  Uint8List get boxPub => box.publicKey;
}

/// Builds a chain one entry at a time, the way the server would store it.
class _Chain {
  _Chain(this.owner, this.kit);

  final _Person owner;
  final _Person kit;
  final List<Uint8List> raws = [];

  /// The server's receipt time for each stored entry, in Unix seconds. [clock]
  /// is the time the next [add] is received at.
  final List<int> times = [];
  int clock = 0;

  Future<ChainHead> head() async {
    if (raws.isEmpty) return ChainHead(-1, ChainHead.zeroHash);
    final last = ChainEntry.parse(raws.last);
    return ChainHead(last.seq, await last.hash());
  }

  Future<Uint8List> build(
    ChainKind kind,
    String actor,
    Uint8List payload,
    SignKey signer, {
    ChainHead? at,
  }) async {
    final h = at ?? await head();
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
  ) async {
    raws.add(await build(kind, actor, payload, signer));
    times.add(clock);
  }

  Future<void> genesis() => add(
    ChainKind.genesis,
    owner.id,
    ChainPayload.genesis(
      kitPackage: Uint8List(366),
      deviceId: owner.id,
      signPub: owner.signPub,
      boxPub: owner.boxPub,
      kitSignPub: kit.signPub,
      kitId: Uint8List(32),
      kitBoxPub: kit.boxPub,
      kitWrapCommit: Uint8List(kChainHashBytes),
    ),
    owner.sign,
  );

  Future<ChainState> replay() => read(List.of(raws));

  /// Reads [entries] through the feed reader, the way a device verifies a
  /// chain, and refuses them unless every one is taken. A recovery's wait
  /// counts on [clock] from the time its start was added.
  Future<ChainState> read(List<Uint8List> entries) async {
    final view = await evaluateChain(
      app: _app,
      poolId: _pool,
      raw: entries,
      recoveryElapsed: (start) async {
        for (var i = 0; i < raws.length; i++) {
          if (constantTimeEquals(await sha512(raws[i]), start)) {
            return times[i] + _minWait <= clock;
          }
        }
        return false;
      },
    );
    if (view.head?.seq != entries.length - 1) {
      throw const IntegrityException('the reader stopped before the end');
    }
    final state = ChainState.fromVerifiedView(view, app: _app, poolId: _pool);
    _readFrom[state] = (chain: this, entries: entries);
    return state;
  }
}

/// The chain and entries each state in these tests was read from.
final _readFrom = Expando<({_Chain chain, List<Uint8List> entries})>();

extension on ChainState {
  /// The state [raw] leads to after this one's entries. Throws
  /// [IntegrityException] unless the reader takes it as the new head.
  Future<ChainState> extend(Uint8List raw) async {
    final from = _readFrom[this]!;
    return from.chain.read([...from.entries, raw]);
  }
}

/// The shortest wait a recovery completes after, in seconds.
const int _minWait = 72 * 3600;

Future<void> _expectRefused(Future<Object?> Function() action) async {
  await expectLater(action, throwsA(isA<IntegrityException>()));
}

void main() {
  late _Person alice;
  late _Person bob;
  late _Person carol;
  late _Person kit;
  late _Chain chain;

  setUpAll(() async {
    alice = await _Person.make('alice');
    bob = await _Person.make('bob');
    carol = await _Person.make('carol');
    kit = await _Person.make('recovery');
  });

  setUp(() async {
    chain = _Chain(alice, kit);
    await chain.genesis();
  });

  group('extending the verified head', () {
    test('a fresh replay of the chain reads the members and the kit', () async {
      final state = await chain.replay();
      expect(state.kitSignPub, kit.signPub);
      expect(state.kitBoxPub, kit.boxPub);
      expect(state.isActive(alice.id), isTrue);
      expect(state.currentEpoch, 1);
    });

    test('an entry naming the wrong sequence number is refused', () async {
      final state = await chain.replay();
      final h = await chain.head();
      final skipped = await chain.build(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
        at: ChainHead(h.seq + 1, h.hash),
      );
      await _expectRefused(() => state.extend(skipped));
    });

    test('an entry built on another head is refused (a fork)', () async {
      final state = await chain.replay();
      final forked = await chain.build(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
        at: ChainHead(0, ChainHead.zeroHash),
      );
      await _expectRefused(() => state.extend(forked));
    });

    test(
      'an entry signed with a key other than the actor\'s is refused',
      () async {
        final state = await chain.replay();
        final forged = await chain.build(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          bob.sign,
        );
        await _expectRefused(() => state.extend(forged));
      },
    );

    test('an accepted entry advances the head', () async {
      final state = await chain.replay();
      final add = await chain.build(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final next = await state.extend(add);
      expect(next.head.seq, 1);
      expect(next.head.hash, await sha512(add));
      expect(next.isActive(bob.id), isTrue);
    });

    test('a replay refuses a stored chain with a gap', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final gapped = [chain.raws.first, chain.raws.last];
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        alice.sign,
      );
      await _expectRefused(() => chain.read([gapped.first, chain.raws.last]));
    });
  });

  group('who may write', () {
    test('a device that was never a member cannot add a device', () async {
      final state = await chain.replay();
      final stranger = await chain.build(
        ChainKind.add,
        carol.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        carol.sign,
      );
      await _expectRefused(() => state.extend(stranger));
    });

    test(
      'any active member removes another device, the creator included',
      () async {
        await chain.add(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        );
        final state = await chain.replay();
        final byBob = await chain.build(
          ChainKind.remove,
          bob.id,
          ChainPayload.remove(deviceId: alice.id),
          bob.sign,
        );
        final after = await state.extend(byBob);
        expect(after.isActive(alice.id), isFalse);
        expect(after.isActive(bob.id), isTrue);
      },
    );

    test('a device may leave on its own', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final state = await chain.replay();
      final leave = await chain.build(
        ChainKind.remove,
        bob.id,
        ChainPayload.remove(deviceId: bob.id),
        bob.sign,
      );
      expect((await state.extend(leave)).isActive(bob.id), isFalse);
    });

    test('a removed device cannot remove another device', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        alice.sign,
      );
      await chain.add(
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: carol.id),
        alice.sign,
      );
      final state = await chain.replay();
      final byCarol = await chain.build(
        ChainKind.remove,
        carol.id,
        ChainPayload.remove(deviceId: bob.id),
        carol.sign,
      );
      await _expectRefused(() => state.extend(byCarol));
    });

    test('a member may leave while other devices remain', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final state = await chain.replay();
      final leave = await chain.build(
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: alice.id),
        alice.sign,
      );
      expect((await state.extend(leave)).isActive(alice.id), isFalse);
    });

    test('the last active device may leave', () async {
      final state = await chain.replay();
      final leave = await chain.build(
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: alice.id),
        alice.sign,
      );
      expect((await state.extend(leave)).isActive(alice.id), isFalse);
    });

    test('a removed device cannot add, rotate or rekey', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      await chain.add(
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: bob.id),
        alice.sign,
      );
      final state = await chain.replay();
      final h = await chain.head();
      final add = await chain.build(
        ChainKind.add,
        bob.id,
        ChainPayload.add(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        bob.sign,
      );
      await _expectRefused(() => state.extend(add));
      final rotate = await chain.build(
        ChainKind.rotate,
        bob.id,
        ChainPayload.rotate(epoch: 2, authHash: Uint8List(kChainHashBytes)),
        bob.sign,
        at: h,
      );
      await _expectRefused(() => state.extend(rotate));
    });

    test(
      'any active member replaces the kit, and a removed one cannot',
      () async {
        await chain.add(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        );
        final state = await chain.replay();
        final newKit = await _Person.make('recovery');
        final byBob = await chain.build(
          ChainKind.kit,
          bob.id,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            signPub: newKit.signPub,
            kitId: Uint8List(32),
            boxPub: newKit.boxPub,
            wrapCommit: Uint8List(kChainHashBytes),
          ),
          bob.sign,
        );
        final after = await state.extend(byBob);
        expect(after.kitSignPub, newKit.signPub);
        await chain.add(
          ChainKind.remove,
          alice.id,
          ChainPayload.remove(deviceId: bob.id),
          alice.sign,
        );
        final removed = await chain.replay();
        final byRemovedBob = await chain.build(
          ChainKind.kit,
          bob.id,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            signPub: newKit.signPub,
            kitId: Uint8List(32),
            boxPub: newKit.boxPub,
            wrapCommit: Uint8List(kChainHashBytes),
          ),
          bob.sign,
        );
        await _expectRefused(() => removed.extend(byRemovedBob));
      },
    );
  });

  group('upgrades', () {
    // No protocol above this build's exists, so an upgrade entry, even the
    // member's, is refused: a device cannot follow a protocol it does not speak.
    test('an upgrade entry is refused for every signer and protocol', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final state = await chain.replay();
      final byBob = await chain.build(
        ChainKind.upgrade,
        bob.id,
        ChainPayload.upgrade(protocol: 3),
        bob.sign,
      );
      await _expectRefused(() => state.extend(byBob));
      final byOwner = await chain.build(
        ChainKind.upgrade,
        alice.id,
        ChainPayload.upgrade(protocol: 3),
        alice.sign,
      );
      await _expectRefused(() => state.extend(byOwner));
      final above = await chain.build(
        ChainKind.upgrade,
        alice.id,
        ChainPayload.upgrade(protocol: 4),
        alice.sign,
      );
      await _expectRefused(() => state.extend(above));
    });
  });

  group('rekeying', () {
    test(
      'a rekey replaces the device keys and the old key stops working',
      () async {
        await chain.add(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        );
        final state = await chain.replay();
        final newSign = SignKey.fromSeed(_bytes(32));
        final newBox = KemKey.fromSeed(_bytes(64));
        final h = await chain.head();
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: h.nextSeq,
          prev: h.nextPrev,
          actor: bob.id,
          newSigner: newSign,
          signPub: newSign.publicKey,
          boxPub: newBox.publicKey,
          fromSeq: 1,
          random: _rand,
        );
        final rekey = await chain.build(
          ChainKind.rekey,
          bob.id,
          payload,
          bob.sign,
        );
        final after = await state.extend(rekey);
        expect(after.devices[bob.id]!.signPub, newSign.publicKey);
        final stale = await chain.build(
          ChainKind.remove,
          bob.id,
          ChainPayload.remove(deviceId: bob.id),
          bob.sign,
          at: ChainHead(after.head.seq, after.head.hash),
        );
        await _expectRefused(() => after.extend(stale));
      },
    );

    test('a rekey without the new key signature is refused', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final state = await chain.replay();
      final newSign = SignKey.fromSeed(_bytes(32));
      final newBox = KemKey.fromSeed(_bytes(64));
      final h = await chain.head();
      final signedByOther = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: h.nextSeq,
        prev: h.nextPrev,
        actor: bob.id,
        newSigner: carol.sign,
        signPub: newSign.publicKey,
        boxPub: newBox.publicKey,
        fromSeq: 1,
        random: _rand,
      );
      final rekey = await chain.build(
        ChainKind.rekey,
        bob.id,
        signedByOther,
        bob.sign,
      );
      await _expectRefused(() => state.extend(rekey));
    });
  });

  /// Adds bob and carol, then removes carol: bob stays, so a rotation is due.
  Future<void> makeRotationDue() async {
    for (final p in [bob, carol]) {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(deviceId: p.id, signPub: p.signPub, boxPub: p.boxPub),
        alice.sign,
      );
    }
    await chain.add(
      ChainKind.remove,
      alice.id,
      ChainPayload.remove(deviceId: carol.id),
      alice.sign,
    );
  }

  group('epoch bindings', () {
    setUp(makeRotationDue);

    Future<Uint8List> rotateTo(int epoch, Uint8List auth) async => chain.build(
      ChainKind.rotate,
      alice.id,
      ChainPayload.rotate(epoch: epoch, authHash: await sha512(auth)),
      alice.sign,
    );

    test(
      'a rotation records the epoch with its predecessor and auth hash',
      () async {
        final state = await chain.replay();
        final h = await chain.head();
        final auth = _bytes(kAuthBytes);
        final rotate = await rotateTo(2, auth);
        final next = await state.extend(rotate);
        final binding = next.epochs[2]!;
        expect(next.currentEpoch, 2);
        expect(binding.actor, alice.id);
        expect(binding.chainHead, h.hash);
        expect(binding.authHash, await sha512(auth));
      },
    );

    test('a rotation must be for the next epoch', () async {
      final state = await chain.replay();
      await _expectRefused(
        () async => state.extend(await rotateTo(3, _bytes(64))),
      );
    });

    test('a rotation by a member who is not active is refused', () async {
      final state = await chain.replay();
      final byStranger = await chain.build(
        ChainKind.rotate,
        carol.id,
        ChainPayload.rotate(epoch: 2, authHash: Uint8List(kChainHashBytes)),
        carol.sign,
      );
      await _expectRefused(() => state.extend(byStranger));
    });
  });

  group('recovery kit', () {
    Future<ChainState> accept(
      ChainKind kind,
      String actor,
      Uint8List payload,
      SignKey signer,
    ) async {
      await chain.add(kind, actor, payload, signer);
      return chain.replay();
    }

    Future<void> refuse(
      ChainKind kind,
      String actor,
      Uint8List payload,
      SignKey signer,
    ) async {
      final state = await chain.replay();
      final raw = await chain.build(kind, actor, payload, signer);
      await _expectRefused(() => state.extend(raw));
    }

    Uint8List start(_Person device) => ChainPayload.recoverStart(
      deviceId: device.id,
      signPub: device.signPub,
      boxPub: device.boxPub,
    );

    Uint8List complete(_Person device) =>
        ChainPayload.recoverComplete(deviceId: device.id);

    Uint8List veto(_Person device) =>
        ChainPayload.recoverCancel(deviceId: device.id);

    Future<ChainState> addMember(_Person device) => accept(
      ChainKind.add,
      alice.id,
      ChainPayload.add(
        deviceId: device.id,
        signPub: device.signPub,
        boxPub: device.boxPub,
      ),
      alice.sign,
    );

    test(
      'the kit opens a recovery that does not yet admit the device',
      () async {
        final state = await accept(
          ChainKind.recoverStart,
          kKitActor,
          start(bob),
          kit.sign,
        );
        expect(state.isActive(bob.id), isFalse);
        expect(state.pending?.deviceId, bob.id);
        expect(
          state.pending?.startHash,
          await ChainEntry.parse(chain.raws.last).hash(),
        );
        // The stored state names the open recovery's keys as taken, as the
        // read that judges entries does.
        expect(state.recoveryHoldsKey(bob.signPub, carol.boxPub), isTrue);
        expect(state.recoveryHoldsKey(carol.signPub, bob.boxPub), isTrue);
        expect(state.recoveryHoldsKey(carol.signPub, carol.boxPub), isFalse);
      },
    );

    test('a recover-start signed by another key is refused', () async {
      await refuse(ChainKind.recoverStart, kKitActor, start(bob), carol.sign);
    });

    test('the kit completes an open recovery and admits the device', () async {
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      chain.clock = _minWait;
      final state = await accept(
        ChainKind.recoverComplete,
        kKitActor,
        complete(bob),
        kit.sign,
      );
      expect(state.isActive(bob.id), isTrue);
      expect(state.pending, isNull);
    });

    test(
      'a completed recovery spends the kit until a kit entry replaces it',
      () async {
        await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
        chain.clock = _minWait;
        final done = await accept(
          ChainKind.recoverComplete,
          kKitActor,
          complete(bob),
          kit.sign,
        );
        expect(done.kitSpent, isTrue);
        await refuse(ChainKind.recoverStart, kKitActor, start(carol), kit.sign);

        final newKit = await _Person.make('recovery');
        final replaced = await accept(
          ChainKind.kit,
          bob.id,
          ChainPayload.kit(
            kitPackage: Uint8List(366),
            signPub: newKit.signPub,
            kitId: Uint8List(32),
            boxPub: newKit.boxPub,
            wrapCommit: Uint8List(kChainHashBytes),
          ),
          bob.sign,
        );
        expect(replaced.kitSpent, isFalse);
        final reopened = await accept(
          ChainKind.recoverStart,
          kKitActor,
          start(carol),
          newKit.sign,
        );
        expect(reopened.pending?.deviceId, carol.id);
      },
    );

    test('replacing the kit closes a recovery the old kit started', () async {
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      final newKit = await _Person.make('recovery');
      final replaced = await accept(
        ChainKind.kit,
        alice.id,
        ChainPayload.kit(
          kitPackage: Uint8List(366),
          signPub: newKit.signPub,
          kitId: Uint8List(32),
          boxPub: newKit.boxPub,
          wrapCommit: Uint8List(kChainHashBytes),
        ),
        alice.sign,
      );
      expect(replaced.pending, isNull);
      chain.clock = _minWait;
      await refuse(
        ChainKind.recoverComplete,
        kKitActor,
        complete(bob),
        newKit.sign,
      );
      final restarted = await accept(
        ChainKind.recoverStart,
        kKitActor,
        start(bob),
        newKit.sign,
      );
      expect(restarted.pending?.deviceId, bob.id);
    });

    test('a recovery completed before the minimum wait is refused', () async {
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      chain.clock = _minWait - 1;
      await refuse(
        ChainKind.recoverComplete,
        kKitActor,
        complete(bob),
        kit.sign,
      );
      chain.clock = _minWait;
      final state = await accept(
        ChainKind.recoverComplete,
        kKitActor,
        complete(bob),
        kit.sign,
      );
      expect(state.isActive(bob.id), isTrue);
    });

    test('a member cannot start or complete a recovery', () async {
      await refuse(ChainKind.recoverStart, alice.id, start(bob), alice.sign);
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      await refuse(
        ChainKind.recoverComplete,
        alice.id,
        complete(bob),
        alice.sign,
      );
    });

    test(
      'one recovery is open at a time, and each completes its own device',
      () async {
        await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
        await refuse(ChainKind.recoverStart, kKitActor, start(carol), kit.sign);
        await refuse(
          ChainKind.recoverComplete,
          kKitActor,
          complete(carol),
          kit.sign,
        );
      },
    );

    test('a member\'s countersign does not shorten the wait', () async {
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      final countersigned = ChainPayload.recoverComplete(
        deviceId: bob.id,
        attester: alice.id,
        attestSig: await cmsSign(
          await chainRecoverAttestMessage(
            app: _app,
            poolId: _pool,
            deviceId: bob.id,
            startHash: await sha512(chain.raws.last),
          ),
          alice.sign,
          _rand,
        ),
      );
      chain.clock = _minWait - 1;
      await refuse(
        ChainKind.recoverComplete,
        kKitActor,
        countersigned,
        kit.sign,
      );
      chain.clock = _minWait;
      final state = await accept(
        ChainKind.recoverComplete,
        kKitActor,
        countersigned,
        kit.sign,
      );
      expect(state.isActive(bob.id), isTrue);
    });

    test(
      'a veto by a member refuses the device and leaves the kit due',
      () async {
        await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
        final state = await accept(
          ChainKind.recoverCancel,
          alice.id,
          veto(bob),
          alice.sign,
        );
        expect(state.pending, isNull);
        expect(state.kitSpent, isTrue);
        expect(state.isActive(bob.id), isFalse);
        await refuse(
          ChainKind.recoverComplete,
          kKitActor,
          complete(bob),
          kit.sign,
        );
      },
    );

    test('a veto names the open recovery and comes from a member', () async {
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      await refuse(ChainKind.recoverCancel, alice.id, veto(carol), alice.sign);
      await refuse(ChainKind.recoverCancel, carol.id, veto(bob), carol.sign);
    });

    test('while a veto stands no recovery starts, and any member may replace '
        'the kit', () async {
      await addMember(carol);
      await accept(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);
      await accept(ChainKind.recoverCancel, alice.id, veto(bob), alice.sign);
      await refuse(ChainKind.recoverStart, kKitActor, start(bob), kit.sign);

      final newKit = await _Person.make('recovery');
      final state = await accept(
        ChainKind.kit,
        carol.id,
        ChainPayload.kit(
          kitPackage: Uint8List(366),
          signPub: newKit.signPub,
          kitId: Uint8List(32),
          boxPub: newKit.boxPub,
          wrapCommit: Uint8List(kChainHashBytes),
        ),
        carol.sign,
      );
      expect(state.kitSpent, isFalse);
      expect(state.kitSignPub, newKit.signPub);
      final reopened = await accept(
        ChainKind.recoverStart,
        kKitActor,
        start(bob),
        newKit.sign,
      );
      expect(reopened.pending?.deviceId, bob.id);
    });

    test('without a veto any member may replace the kit', () async {
      await addMember(carol);
      final newKit = await _Person.make('recovery');
      final state = await accept(
        ChainKind.kit,
        carol.id,
        ChainPayload.kit(
          kitPackage: Uint8List(366),
          signPub: newKit.signPub,
          kitId: Uint8List(32),
          boxPub: newKit.boxPub,
          wrapCommit: Uint8List(kChainHashBytes),
        ),
        carol.sign,
      );
      expect(state.kitSignPub, newKit.signPub);
    });

    test('an open recovery and a veto survive a save and reload', () async {
      final state = await accept(
        ChainKind.recoverStart,
        kKitActor,
        start(bob),
        kit.sign,
      );
      final saved = ChainState.fromJson(
        app: state.app,
        poolId: state.poolId,
        json: jsonDecode(jsonEncode(state.toJson())) as Map<String, Object?>,
      );
      expect(saved.pending?.deviceId, bob.id);
      expect(saved.pending?.startHash, state.pending?.startHash);
      expect(saved.kitSpent, isFalse);
    });
  });

  group('stored state', () {
    test('a saved state reloads to the same head and members', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final saved = await chain.replay();
      final stored =
          jsonDecode(jsonEncode(saved.toJson())) as Map<String, Object?>;
      final reloaded = ChainState.fromJson(
        app: _app,
        poolId: _pool,
        json: stored,
      );
      expect(reloaded.head.seq, saved.head.seq);
      expect(reloaded.head.hash, saved.head.hash);
      expect(reloaded.isActive(bob.id), isTrue);
      expect(reloaded.currentEpoch, 1);
    });
  });

  group('acks in the stored chain', () {
    test(
      'the newest acks and the confirmed seqs survive a save and reload',
      () async {
        await chain.add(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        );
        final state = await chain.replay();
        final acked = ChainState.fromVerifiedView(
          await evaluateChain(
            app: _app,
            poolId: _pool,
            raw: List.of(chain.raws),
          ),
          app: _app,
          poolId: _pool,
          acks: {bob.id: (feedSeq: 4, head: state.head)},
          confirmed: {bob.id: 1},
        );
        final stored =
            jsonDecode(jsonEncode(acked.toJson())) as Map<String, Object?>;
        final reloaded = ChainState.fromJson(
          app: _app,
          poolId: _pool,
          json: stored,
        );
        expect(reloaded.acks[bob.id]!.feedSeq, 4);
        expect(reloaded.acks[bob.id]!.head.seq, 1);
        expect(reloaded.acks[bob.id]!.head.hash, state.head.hash);
        expect(reloaded.confirmed, {bob.id: 1});
      },
    );

    test('a confirmed seq rises to the ack the view holds, and stops at the '
        'first stored entry the view drops', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        alice.sign,
      );
      final bobHash = await sha512(chain.raws[1]);
      final carolHash = await sha512(chain.raws[2]);
      final held = ChainState.fromVerifiedView(
        await evaluateChain(app: _app, poolId: _pool, raw: List.of(chain.raws)),
        app: _app,
        poolId: _pool,
        confirmed: {bob.id: 1, carol.id: 2},
      );
      // The view drops Carol's entry at seq 2 and keeps Bob's at seq 1.
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: chain.raws.take(2).toList(),
      );
      final acks = {
        bob.id: (feedSeq: 3, head: ChainHead(1, bobHash)),
        carol.id: (feedSeq: 3, head: ChainHead(2, carolHash)),
      };
      expect(ChainState.confirmedAfter(held: held, view: view, acks: acks), {
        bob.id: 1,
        carol.id: 1,
      });
      final full = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: List.of(chain.raws),
      );
      expect(
        ChainState.confirmedAfter(
          held: null,
          view: full,
          acks: {carol.id: (feedSeq: 1, head: ChainHead(2, carolHash))},
        ),
        {carol.id: 2},
      );
    });
  });

  group('admitting a view', () {
    test('a view that holds every stored entry is admitted', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final stored = await chain.replay();
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        alice.sign,
      );
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: List.of(chain.raws),
      );
      expect(await stored.admits(view), isTrue);
    });

    test('a view that drops a stored entry no fork settled is not admitted', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      final stored = await chain.replay();
      // A read that lacks Bob's entry, as a folder withholding a segment does.
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [chain.raws.first],
      );
      expect(stored.divergence(view), 1);
      expect(await stored.admits(view), isFalse);
    });

    test('a view that settles a fork the other way admits the stored entry the '
        'fork dropped', () async {
      final genesisHead = await chain.head();
      final first = await chain.build(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
        at: genesisHead,
      );
      final rival = await chain.build(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        alice.sign,
        at: genesisHead,
      );
      // Both are adds by one member at one seq, so the lower hash wins. The
      // stored chain holds the loser.
      final loser = _lowerHash(await sha512(first), await sha512(rival))
          ? rival
          : first;
      final stored = ChainState.fromVerifiedView(
        await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [chain.raws.first, loser],
        ),
        app: _app,
        poolId: _pool,
      );
      final view = await evaluateChain(
        app: _app,
        poolId: _pool,
        raw: [chain.raws.first, first, rival],
      );
      expect(view.head!.hash, isNot(stored.head.hash));
      expect(stored.divergence(view), 1);
      expect(await stored.admits(view), isTrue);
    });

    group('commuted adds', () {
      late _Person bob;
      late _Person carol;
      late _Person dave;
      late _Person erin;
      late ChainHead at;
      late ({Uint8List raw, Uint8List hash, String actor, SignKey signer})
      byAlice;
      late ({Uint8List raw, Uint8List hash, String actor, SignKey signer})
      byBob;

      setUp(() async {
        bob = await _Person.make('bob');
        carol = await _Person.make('carol');
        dave = await _Person.make('dave');
        erin = await _Person.make('erin');
        await chain.add(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        );
        at = await chain.head();
        // Adds by two members for two devices at one seq commute, so both are
        // applied and the lower hash heads the seq.
        final rawAlice = await chain.build(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: carol.id,
            signPub: carol.signPub,
            boxPub: carol.boxPub,
          ),
          alice.sign,
          at: at,
        );
        final rawBob = await chain.build(
          ChainKind.add,
          bob.id,
          ChainPayload.add(
            deviceId: dave.id,
            signPub: dave.signPub,
            boxPub: dave.boxPub,
          ),
          bob.sign,
          at: at,
        );
        byAlice = (
          raw: rawAlice,
          hash: await sha512(rawAlice),
          actor: alice.id,
          signer: alice.sign,
        );
        byBob = (
          raw: rawBob,
          hash: await sha512(rawBob),
          actor: bob.id,
          signer: bob.sign,
        );
      });

      test('a fork that settles on the commuted add the stored chain holds '
          'beside its head is admitted', () async {
        final stored = ChainState.fromVerifiedView(
          await evaluateChain(
            app: _app,
            poolId: _pool,
            raw: [...chain.raws, byAlice.raw, byBob.raw],
          ),
          app: _app,
          poolId: _pool,
        );
        final sides = [byAlice, byBob]
          ..sort((a, b) => _lowerHash(a.hash, b.hash) ? -1 : 1);
        final kept = sides.first;
        final other = sides.last;
        // A rival by the other add's actor does not commute with it, so the
        // view settles the fork without the kept head.
        final rival = await chain.build(
          ChainKind.add,
          other.actor,
          ChainPayload.add(
            deviceId: erin.id,
            signPub: erin.signPub,
            boxPub: erin.boxPub,
          ),
          other.signer,
          at: at,
        );
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [...chain.raws, other.raw, rival],
        );
        expect(view.forks.single.seq, at.nextSeq);
        expect(stored.divergence(view), at.nextSeq);
        expect(kept.hash, isNot(other.hash));
        expect(await stored.admits(view), isTrue);
        // The commuted add is kept across a restart.
        final reloaded = ChainState.fromJson(
          app: _app,
          poolId: _pool,
          json: jsonDecode(jsonEncode(stored.toJson())) as Map<String, Object?>,
        );
        expect(await reloaded.admits(view), isTrue);
      });

      test('an ack that names the commuted add the stored chain holds beside '
          'its head confirms that seq', () async {
        final sides = [byAlice, byBob]
          ..sort((a, b) => _lowerHash(a.hash, b.hash) ? -1 : 1);
        final other = sides.last;
        final view = await evaluateChain(
          app: _app,
          poolId: _pool,
          raw: [...chain.raws, byAlice.raw, byBob.raw],
        );
        final confirmed = ChainState.confirmedAfter(
          held: null,
          view: view,
          acks: {bob.id: (feedSeq: 1, head: ChainHead(at.nextSeq, other.hash))},
        );
        expect(confirmed[bob.id], at.nextSeq);
      });
    });
  });

  test('an empty stored chain has the head before genesis', () {
    final empty = ChainState.empty(app: _app, poolId: _pool);
    expect(empty.head.seq, -1);
    expect(empty.head.hash, ChainHead.zeroHash);
  });

  group('rule facts', () {
    test('a stored chain, saved and reloaded, answers the rule facts its '
        'entries set', () async {
      await chain.add(
        ChainKind.add,
        alice.id,
        ChainPayload.add(
          deviceId: bob.id,
          signPub: bob.signPub,
          boxPub: bob.boxPub,
        ),
        alice.sign,
      );
      await chain.add(
        ChainKind.remove,
        alice.id,
        ChainPayload.remove(deviceId: bob.id),
        alice.sign,
      );
      await chain.add(
        ChainKind.recoverStart,
        kKitActor,
        ChainPayload.recoverStart(
          deviceId: carol.id,
          signPub: carol.signPub,
          boxPub: carol.boxPub,
        ),
        kit.sign,
      );
      final state = await chain.replay();
      final facts = ChainState.fromJson(
        app: _app,
        poolId: _pool,
        json: jsonDecode(jsonEncode(state.toJson())) as Map<String, Object?>,
      );
      expect(facts.activeDeviceIds, [alice.id]);
      expect(facts.isKnown(bob.id), isTrue);
      expect(facts.isActive(bob.id), isFalse);
      expect(facts.memberSignPub(bob.id), isNull);
      expect(facts.isKnown(carol.id), isFalse);
      expect(facts.pendingDevice, carol.id);
      expect(facts.hasCaseVariant(bob.id.toUpperCase()), isTrue);
      expect(facts.hasCaseVariant(carol.id.toUpperCase()), isFalse);
    });

    group('keys a device gave up at a rekey', () {
      late SignKey newSign;
      late KemKey newBox;

      // Bob's first keys are the ones alice admitted. Bob rekeys to new keys.
      Future<ChainState> rekeyedBob() async {
        await chain.add(
          ChainKind.add,
          alice.id,
          ChainPayload.add(
            deviceId: bob.id,
            signPub: bob.signPub,
            boxPub: bob.boxPub,
          ),
          alice.sign,
        );
        final state = await chain.replay();
        newSign = SignKey.fromSeed(_bytes(32));
        newBox = KemKey.fromSeed(_bytes(64));
        final h = await chain.head();
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: _pool,
          seq: h.nextSeq,
          prev: h.nextPrev,
          actor: bob.id,
          newSigner: newSign,
          signPub: newSign.publicKey,
          boxPub: newBox.publicKey,
          fromSeq: 1,
          random: _rand,
        );
        final rekey = await chain.build(
          ChainKind.rekey,
          bob.id,
          payload,
          bob.sign,
        );
        return state.extend(rekey);
      }

      test('stay held after the stored chain is saved and reloaded', () async {
        final after = await rekeyedBob();
        final reloaded = ChainState.fromJson(
          app: _app,
          poolId: _pool,
          json: jsonDecode(jsonEncode(after.toJson())) as Map<String, Object?>,
        );
        expect(reloaded.holdsKey(newSign.publicKey, _bytes(32)), isTrue);
        expect(reloaded.holdsKey(_bytes(32), bob.boxPub), isTrue);
        expect(reloaded.holdsKey(bob.signPub, _bytes(32)), isTrue);
      });

      test('are not kept by a store written before they were saved', () async {
        final after = await rekeyedBob();
        final json =
            jsonDecode(jsonEncode(after.toJson())) as Map<String, Object?>;
        final devices = json['devices']! as Map<String, Object?>;
        (devices[bob.id]! as Map<String, Object?>)
          ..remove('pastSignPubs')
          ..remove('pastBoxPubs');
        final reloaded = ChainState.fromJson(
          app: _app,
          poolId: _pool,
          json: json,
        );
        expect(reloaded.holdsKey(_bytes(32), bob.boxPub), isFalse);
      });
    });
  });

  group('malformed input', () {
    test('bytes that are not a chain entry are an integrity failure', () async {
      final state = await chain.replay();
      await _expectRefused(() => state.extend(Uint8List.fromList([1, 2, 3])));
    });

    test(
      'a signed entry with a truncated body is an integrity failure',
      () async {
        final state = await chain.replay();
        final raw = await chain.build(
          ChainKind.rotate,
          alice.id,
          Uint8List(3),
          alice.sign,
        );
        await _expectRefused(() => state.extend(raw));
      },
    );

    test('a chain view without a head cannot become a stored chain', () {
      expect(
        () => ChainState.fromVerifiedView(
          ChainView.empty,
          app: _app,
          poolId: _pool,
        ),
        throwsStateError,
      );
    });

    test('epoch bindings survive a save and reload', () async {
      await makeRotationDue();
      final state = await chain.replay();
      final h = await chain.head();
      final auth = await sha512(_bytes(kAuthBytes));
      final rotated = await state.extend(
        await chain.build(
          ChainKind.rotate,
          alice.id,
          ChainPayload.rotate(epoch: 2, authHash: auth),
          alice.sign,
        ),
      );
      final reloaded = ChainState.fromJson(
        app: _app,
        poolId: _pool,
        json: jsonDecode(jsonEncode(rotated.toJson())) as Map<String, Object?>,
      );
      final binding = reloaded.epochs[2]!;
      expect(binding.actor, alice.id);
      expect(binding.authHash, auth);
      expect(binding.chainHead, h.hash);
    });
  });
}
