import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/chain_state.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:test/test.dart';

const _app = 'app';
const _pool = 'pool-binding';
final _rand = Random(23);

Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rand.nextInt(256)));

/// What the rotate entry for [epoch] commits to, as the chain would hold it.
Future<EpochBinding> _binding({
  required int epoch,
  required Uint8List key,
  required Uint8List auth,
  required Uint8List chainHead,
}) async => EpochBinding(
  actor: 'alice',
  authHash: await epochCommitment(
    epoch: epoch,
    key: key,
    naming: Uint8List(64),
    auth: auth,
  ),
  chainHead: chainHead,
);

void main() {
  final head = Uint8List.fromList(List.generate(kChainHashBytes, (i) => i));
  final otherHead = Uint8List.fromList(
    List.generate(kChainHashBytes, (i) => 255 - i),
  );
  late Uint8List k1;
  late Uint8List k2;
  late Uint8List k3;

  setUp(() {
    k1 = _bytes(kKeyBytes);
    k2 = _bytes(kKeyBytes);
    k3 = _bytes(kKeyBytes);
  });

  test('an epoch whose auth the chain commits to is accepted', () async {
    final auth2 = await epochAuth(
      app: _app,
      poolId: _pool,
      epoch: 2,
      key: k2,
      previousKey: k1,
      chainHead: head,
    );
    final held = <int, Uint8List>{1: k1};
    await acceptEpoch(
      app: _app,
      poolId: _pool,
      held: held,
      wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k2, auth: auth2),
      binding: await _binding(epoch: 2, key: k2, auth: auth2, chainHead: head),
    );
    expect(held[2], k2);
  });

  group('the naming key', () {
    late Uint8List auth2;
    setUp(() async {
      auth2 = await epochAuth(
        app: _app,
        poolId: _pool,
        epoch: 2,
        key: k2,
        previousKey: k1,
        chainHead: head,
      );
    });

    Future<bool> accept(
      Uint8List naming,
      Uint8List authHash, {
      bool requireBound = false,
    }) => acceptEpoch(
      app: _app,
      poolId: _pool,
      held: {1: k1},
      wrap: EpochKey(naming: naming, epoch: 2, key: k2, auth: auth2),
      binding: EpochBinding(
        actor: 'alice',
        authHash: authHash,
        chainHead: head,
      ),
      requireBound: requireBound,
    );

    test('another than the rotation committed to is refused', () async {
      final bound = await epochCommitment(
        epoch: 2,
        key: k2,
        naming: Uint8List(64),
        auth: auth2,
      );
      expect(await accept(Uint8List(64), bound), isTrue);
      await expectLater(
        accept(Uint8List(64)..[0] = 1, bound),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a rotation of 1.5.0, which does not commit to it, is accepted, but '
        'not after one that does', () async {
      final legacy = await sha512(cat([u32(2), k2, auth2]));
      expect(await accept(Uint8List(64), legacy), isFalse);
      await expectLater(
        accept(Uint8List(64), legacy, requireBound: true),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  test('an epoch with no rotate entry in the chain is refused', () async {
    final auth2 = await epochAuth(
      app: _app,
      poolId: _pool,
      epoch: 2,
      key: k2,
      previousKey: k1,
      chainHead: head,
    );
    await expectLater(
      acceptEpoch(
        app: _app,
        poolId: _pool,
        held: {1: k1},
        wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k2, auth: auth2),
        binding: null,
      ),
      throwsA(isA<IntegrityException>()),
    );
  });

  test('auth made for another predecessor does not verify', () async {
    final auth2 = await epochAuth(
      app: _app,
      poolId: _pool,
      epoch: 2,
      key: k2,
      previousKey: k1,
      chainHead: otherHead,
    );
    await expectLater(
      acceptEpoch(
        app: _app,
        poolId: _pool,
        held: {1: k1},
        wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k2, auth: auth2),
        binding: await _binding(
          epoch: 2,
          key: k2,
          auth: auth2,
          chainHead: head,
        ),
      ),
      throwsA(isA<IntegrityException>()),
    );
  });

  test('auth the chain did not commit to is refused', () async {
    final auth2 = await epochAuth(
      app: _app,
      poolId: _pool,
      epoch: 2,
      key: k2,
      previousKey: k1,
      chainHead: head,
    );
    final committedTo = _bytes(kAuthBytes);
    await expectLater(
      acceptEpoch(
        app: _app,
        poolId: _pool,
        held: {1: k1},
        wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k2, auth: auth2),
        binding: await _binding(
          epoch: 2,
          key: k2,
          auth: committedTo,
          chainHead: head,
        ),
      ),
      throwsA(isA<IntegrityException>()),
    );
  });

  test(
    'a removed device holding the current key cannot forge the next epoch',
    () async {
      // The removed device holds k1 and k2, so it can compute a valid auth for
      // epoch 3 from k2. Without a rotate entry for epoch 3 in the chain, the
      // epoch is still refused.
      final auth2 = await epochAuth(
        app: _app,
        poolId: _pool,
        epoch: 2,
        key: k2,
        previousKey: k1,
        chainHead: head,
      );
      final forgedAuth3 = await epochAuth(
        app: _app,
        poolId: _pool,
        epoch: 3,
        key: k3,
        previousKey: k2,
        chainHead: head,
      );
      final held = <int, Uint8List>{1: k1, 2: k2};
      await acceptEpoch(
        app: _app,
        poolId: _pool,
        held: held,
        wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k2, auth: auth2),
        binding: await _binding(
          epoch: 2,
          key: k2,
          auth: auth2,
          chainHead: head,
        ),
      );
      await expectLater(
        acceptEpoch(
          app: _app,
          poolId: _pool,
          held: held,
          wrap: EpochKey(
            naming: Uint8List(64),
            epoch: 3,
            key: k3,
            auth: forgedAuth3,
          ),
          binding: null,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(held.containsKey(3), isFalse);
    },
  );

  test('a joiner with no predecessor key refuses an epoch key the chain does not bind', () async {
    final auth2 = await epochAuth(
      app: _app,
      poolId: _pool,
      epoch: 2,
      key: k2,
      previousKey: k1,
      chainHead: head,
    );
    final binding = await _binding(
      epoch: 2,
      key: k2,
      auth: auth2,
      chainHead: head,
    );
    // The auth is the one the chain committed to, but the key is not: a
    // joiner cannot recompute the auth, so only the commitment can refuse it.
    await expectLater(
      acceptEpoch(
        app: _app,
        poolId: _pool,
        held: {},
        wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k3, auth: auth2),
        binding: binding,
      ),
      throwsA(isA<IntegrityException>()),
    );
    final held = <int, Uint8List>{};
    await acceptEpoch(
      app: _app,
      poolId: _pool,
      held: held,
      wrap: EpochKey(naming: Uint8List(64), epoch: 2, key: k2, auth: auth2),
      binding: binding,
    );
    expect(held[2], k2);
  });

  test('epoch 1 needs no rotate entry: its auth is the zero value', () async {
    final held = <int, Uint8List>{};
    await acceptEpoch(
      app: _app,
      poolId: _pool,
      held: held,
      wrap: EpochKey(
        naming: Uint8List(64),
        epoch: 1,
        key: k1,
        auth: Uint8List(kAuthBytes),
      ),
      binding: null,
    );
    expect(held[1], k1);
  });
}
