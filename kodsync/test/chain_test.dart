import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:test/test.dart';

const _app = 'notes';
const _pool = 'K7M2XD4RTPV9QW3H';

SignKey _key(int seedByte) =>
    SignKey.fromSeed(Uint8List.fromList(List.filled(32, seedByte)));

/// Whether [bytes] parse as an entry of app [_app] and pool [_pool] that
/// [signPub] signed. A structure that no longer parses does not verify.
Future<bool> _verifies(Uint8List bytes, Uint8List signPub) async {
  try {
    return await ChainEntry.parse(bytes)
        .verify(app: _app, poolId: _pool, actorSignPub: signPub);
  } on FormatException {
    return false;
  }
}

Uint8List _prev(int fill) => Uint8List.fromList(List.filled(64, fill));

/// A complete entry, with the raw bytes it was built from.
Future<Uint8List> _entry({
  required SignKey signer,
  required ChainKind kind,
  required Uint8List payload,
  String actor = 'DEVICE-A',
  int seq = 1,
  Uint8List? prev,
  String app = _app,
  String pool = _pool,
}) => buildChainEntry(
  app: app,
  poolId: pool,
  seq: seq,
  prev: prev ?? _prev(9),
  kind: kind,
  actor: actor,
  payload: payload,
  signer: signer,
  random: Random(7),
);

void main() {
  test('an unknown chain entry type code is refused', () {
    expect(() => ChainKind.fromCode(99), throwsFormatException);
  });

  // Code 6 was the owner entry. Nothing reads it any more, so it is refused as
  // any number outside the frozen set is.
  test('the former owner type code 6 is refused', () {
    expect(() => ChainKind.fromCode(6), throwsFormatException);
  });

  late SignKey alice;
  late SignKey bob;
  late Uint8List addPayload;
  late Uint8List raw;

  setUpAll(() async {
    alice = _key(1);
    bob = _key(2);
    addPayload = ChainPayload.add(
      deviceId: 'DEVICE-B',
      signPub: bob.publicKey,
      boxPub: Uint8List(kKemPubBytes),
    );
    raw = await _entry(signer: alice, kind: ChainKind.add, payload: addPayload);
  });

  group('format', () {
    test('parses back the fields it was built from', () {
      final e = ChainEntry.parse(raw);
      expect(e.seq, 1);
      expect(e.prev, _prev(9));
      expect(e.kind, ChainKind.add);
      expect(e.actor, 'DEVICE-A');
      expect(e.payload, addPayload);
      expect(e.raw, raw);
    });

    test('hashes the exact bytes received', () async {
      final e = ChainEntry.parse(raw);
      expect(await e.hash(), await sha512(raw));
    });

    test('refuses anything that is not exactly one entry', () {
      final versionTwo = Uint8List.fromList(raw)..[0] = 2;
      expect(() => ChainEntry.parse(versionTwo), throwsFormatException);
      expect(
        () => ChainEntry.parse(raw.sublist(0, raw.length - 1)),
        throwsFormatException,
      );
      expect(
        () => ChainEntry.parse(Uint8List.fromList([...raw, 0])),
        throwsFormatException,
      );
      // Kind 99 is not one of the frozen numbers.
      final unknownKind = Uint8List.fromList(raw)..[1 + 8 + 64] = 99;
      expect(() => ChainEntry.parse(unknownKind), throwsFormatException);
      final formerOwner = Uint8List.fromList(raw)..[1 + 8 + 64] = 6;
      expect(() => ChainEntry.parse(formerOwner), throwsFormatException);
    });

    test(
      'a genesis is sequence 0 with a zero predecessor, and only that',
      () async {
        final genesis = await _entry(
          signer: alice,
          kind: ChainKind.genesis,
          payload: Uint8List(0),
          seq: 0,
          prev: Uint8List(64),
        );
        expect(ChainEntry.parse(genesis).kind, ChainKind.genesis);
        final notZero = await _entry(
          signer: alice,
          kind: ChainKind.genesis,
          payload: Uint8List(0),
          seq: 0,
          prev: _prev(1),
        );
        expect(() => ChainEntry.parse(notZero), throwsFormatException);
        final late = await _entry(
          signer: alice,
          kind: ChainKind.genesis,
          payload: Uint8List(0),
          seq: 4,
          prev: Uint8List(64),
        );
        expect(() => ChainEntry.parse(late), throwsFormatException);
        final zeroAdd = await _entry(
          signer: alice,
          kind: ChainKind.add,
          payload: addPayload,
          seq: 0,
          prev: Uint8List(64),
        );
        expect(() => ChainEntry.parse(zeroAdd), throwsFormatException);
      },
    );
  });

  group('signatures', () {
    test('verify with the actor key', () async {
      final e = ChainEntry.parse(raw);
      expect(
        await e.verify(app: _app, poolId: _pool, actorSignPub: alice.publicKey),
        isTrue,
      );
    });

    test('refuse another key, app, pool or position', () async {
      final e = ChainEntry.parse(raw);
      expect(
        await e.verify(app: _app, poolId: _pool, actorSignPub: bob.publicKey),
        isFalse,
      );
      expect(
        await e.verify(
          app: 'photos',
          poolId: _pool,
          actorSignPub: alice.publicKey,
        ),
        isFalse,
      );
      expect(
        await e.verify(
          app: _app,
          poolId: 'AAAAAAAAAAAAAAAA',
          actorSignPub: alice.publicKey,
        ),
        isFalse,
      );
      final moved = await _entry(
        signer: alice,
        kind: ChainKind.add,
        payload: addPayload,
        seq: 2,
      );
      final forged = Uint8List.fromList(moved)..[8] = 1; // seq 2 read as 1
      expect(await _verifies(forged, alice.publicKey), isFalse);
    });

    test('refuse a changed byte anywhere before the signature', () async {
      for (final at in [9, 20, 80, 90, raw.length - 1]) {
        final bent = Uint8List.fromList(raw)..[at] ^= 1;
        expect(
          await _verifies(bent, alice.publicKey),
          isFalse,
          reason: 'byte $at',
        );
      }
    });
  });

  group('payloads', () {
    test('every kind reads back the fields it was built with', () {
      final box = Uint8List(kKemPubBytes);
      final add = ChainBody.parse(
        ChainKind.add,
        ChainPayload.add(
          deviceId: 'DEVAAAAAAAAAAAAAAAAAAA',
          signPub: alice.publicKey,
          boxPub: box,
        ),
      );
      expect(add.deviceId, 'DEVAAAAAAAAAAAAAAAAAAA');
      expect(add.signPub, alice.publicKey);
      expect(add.boxPub, box);

      final rotate = ChainBody.parse(
        ChainKind.rotate,
        ChainPayload.rotate(epoch: 3, authHash: _prev(5)),
      );
      expect(rotate.epoch, 3);
      expect(rotate.authHash, _prev(5));

      final genesis = ChainBody.parse(
        ChainKind.genesis,
        ChainPayload.genesis(
          kitPackage: Uint8List(366),
          deviceId: 'OWNERAAAAAAAAAAAAAAAAA',
          signPub: alice.publicKey,
          boxPub: box,
          kitSignPub: bob.publicKey,
          kitId: Uint8List(32),
          kitBoxPub: box,
          kitWrapCommit: Uint8List(kChainHashBytes),
        ),
      );
      expect(genesis.kitSignPub, bob.publicKey);

      for (final kind in [ChainKind.remove, ChainKind.recoverCancel]) {
        final b = ChainBody.parse(kind, lpStr('DEVAAAAAAAAAAAAAAAAAAA'));
        expect(b.deviceId, 'DEVAAAAAAAAAAAAAAAAAAA', reason: kind.name);
      }
      final complete = ChainBody.parse(
        ChainKind.recoverComplete,
        ChainPayload.recoverComplete(
          deviceId: 'DEVAAAAAAAAAAAAAAAAAAA',
          attester: 'MEMAAAAAAAAAAAAAAAAAAA',
          attestSig: Uint8List(64),
        ),
      );
      expect(complete.deviceId, 'DEVAAAAAAAAAAAAAAAAAAA');
      expect(complete.attester, 'MEMAAAAAAAAAAAAAAAAAAA');
      expect(complete.attestSig, Uint8List(64));
    });

    test('a recover-complete reads its device and countersign fields', () {
      final hosted = ChainBody.parse(
        ChainKind.recoverComplete,
        ChainPayload.recoverComplete(deviceId: 'DEVAAAAAAAAAAAAAAAAAAA'),
      );
      expect(
        (hosted.deviceId, hosted.attester, hosted.attestSig!.length),
        ('DEVAAAAAAAAAAAAAAAAAAA', '', 0),
      );
      final countersigned = ChainBody.parse(
        ChainKind.recoverComplete,
        cat([
          lpStr('DEVAAAAAAAAAAAAAAAAAAA'),
          lpStr('MEMBERAAAAAAAAAAAAAAAA'),
          lp(Uint8List(64)),
        ]),
      );
      expect(countersigned.attester, 'MEMBERAAAAAAAAAAAAAAAA');
      expect(countersigned.attestSig, Uint8List(64));
    });

    test('refuse a recover-complete whose countersign names no member', () {
      // The bare entry is the only encoding of an entry with no countersign.
      expect(
        () => ChainBody.parse(
          ChainKind.recoverComplete,
          cat([lpStr('DEVAAAAAAAAAAAAAAAAAAA'), lpStr(''), lp(Uint8List(0))]),
        ),
        throwsFormatException,
      );
    });

    test('refuse trailing bytes and short payloads', () {
      expect(
        () => ChainBody.parse(
          ChainKind.remove,
          Uint8List.fromList([...lpStr('D'), 0]),
        ),
        throwsFormatException,
      );
      expect(
        () => ChainBody.parse(ChainKind.rotate, Uint8List(10)),
        throwsFormatException,
      );
    });

    test('rekey carries a new-key signature over its position', () async {
      final fresh = _key(3);
      final box = Uint8List(kKemPubBytes);
      final payload = await ChainPayload.rekey(
        app: _app,
        poolId: _pool,
        seq: 5,
        prev: _prev(4),
        actor: 'DEVICE-A',
        newSigner: fresh,
        signPub: fresh.publicKey,
        boxPub: box,
        fromSeq: 0,
        random: Random(3),
      );
      final body = ChainBody.parse(ChainKind.rekey, payload);
      final message = await chainRekeyMessage(
        app: _app,
        poolId: _pool,
        seq: 5,
        prev: _prev(4),
        actor: 'DEVICE-A',
        signPub: fresh.publicKey,
        boxPub: box,
        fromSeq: 0,
      );
      expect(
        await wireVerifies(body.signPub!, message, body.newSignature!),
        isTrue,
      );
      final elsewhere = await chainRekeyMessage(
        app: _app,
        poolId: _pool,
        seq: 6,
        prev: _prev(4),
        actor: 'DEVICE-A',
        signPub: fresh.publicKey,
        boxPub: box,
        fromSeq: 0,
      );
      expect(
        await wireVerifies(body.signPub!, elsewhere, body.newSignature!),
        isFalse,
      );
    });
  });
}
