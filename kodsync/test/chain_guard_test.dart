import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

typedef _Json = Map<String, Object?>;

const _app = 'app';
final _rand = Random(11);

Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rand.nextInt(256)));

/// A person with a device key pair; the kit uses one too, under a fixed id.
class _Person {
  _Person(this.id, this.sign, this.box);

  static Future<_Person> make() async => _Person(
    b64u(_bytes(16)),
    SignKey.fromSeed(_bytes(32)),
    KemKey.fromSeed(_bytes(64)),
  );

  final String id;
  final SignKey sign;
  final KemKey box;
  String token = '';

  Uint8List get signPub => sign.publicKey;
  Uint8List get boxPub => box.publicKey;

  _Json get device => {
    'id': id,
    'signPub': b64u(signPub),
    'boxPub': b64u(boxPub),
    'platform': 'test',
    'client': 'app/1',
    'library': 'test',
    'protocolMin': 1,
    'protocolMax': 1,
  };
}

class _Pool {
  _Pool(this.server, this.id, this.owner, this.kit);

  final FakeServer server;
  final String id;
  final _Person owner;
  final _Person kit;

  List<FakeChainEntry> get chain => server.pools[id]!.chain;
}

Future<(int, _Json)> _send(
  FakeServer server,
  String method,
  String path, {
  String? token,
  _Json? body,
}) async {
  final request = http.Request(method, Uri.parse('https://sync.test$path'));
  if (token != null) request.headers['Authorization'] = 'Bearer $token';
  if (body != null) {
    request.headers['Content-Type'] = 'application/json';
    request.body = jsonEncode(body);
  }
  final response = await http.Response.fromStream(
    await server.client.send(request),
  );
  final j = response.body.isEmpty
      ? <String, Object?>{}
      : jsonDecode(response.body) as _Json;
  return (response.statusCode, j);
}

String _code(_Json j) => ((j['error'] as _Json?)?['code'] as String?) ?? '';

Future<ChainHead> _head(FakeServer server, String poolId) async {
  final (_, j) = await _send(server, 'GET', '/v1/pools/$poolId/chain/head');
  return ChainHead(j['seq']! as int, unb64u(j['hash']! as String));
}

/// An entry after the current head, or after [at] when a test wants a stale
/// or skipped one.
Future<Uint8List> _entry(
  _Pool p,
  ChainKind kind,
  Uint8List payload, {
  required _Person actor,
  SignKey? signer,
  String? actorId,
  ChainHead? at,
}) async {
  final head = at ?? await _head(p.server, p.id);
  return buildChainEntry(
    app: _app,
    poolId: p.id,
    seq: head.nextSeq,
    prev: head.nextPrev,
    kind: kind,
    actor: actorId ?? actor.id,
    payload: payload,
    signer: signer ?? actor.sign,
    random: _rand,
  );
}

Future<_Pool> _createPool(FakeServer server) async {
  final owner = await _Person.make();
  final kit = await _Person.make();
  final poolId = b64u(_bytes(12));
  final genesis = await buildChainEntry(
    app: _app,
    poolId: poolId,
    seq: 0,
    prev: ChainHead.zeroHash,
    kind: ChainKind.genesis,
    actor: owner.id,
    payload: ChainPayload.genesis(
      kitPackage: Uint8List(366),
      deviceId: owner.id,
      signPub: owner.signPub,
      boxPub: owner.boxPub,
      kitSignPub: kit.signPub,
      kitId: Uint8List(32),
      kitBoxPub: kit.boxPub,
      kitWrapCommit: Uint8List(kChainHashBytes),
    ),
    signer: owner.sign,
    random: _rand,
  );
  final (status, j) = await _send(
    server,
    'POST',
    '/v1/pools',
    body: {
      'poolId': poolId,
      'app': _app,
      'protocol': 1,
      'recovery': {
        'signPub': b64u(kit.signPub),
        'boxPub': b64u(kit.boxPub),
        'kdf': 1,
        'wraps': [
          {'epoch': 1, 'blob': b64u(_bytes(8))},
        ],
      },
      'device': owner.device,
      'chain': b64u(genesis),
    },
  );
  expect(status, 201, reason: _code(j));
  owner.token = (j['session']! as _Json)['token']! as String;
  return _Pool(server, poolId, owner, kit);
}

/// Admits a new member through an offer, the way the server expects: the
/// owner's add entry, then the new device's session.
Future<_Person> _join(_Pool p) async {
  final b = await _Person.make();
  final offerId = b64u(_bytes(16));
  final owner = b64u(_bytes(64));
  await _send(
    p.server,
    'PUT',
    '/v1/offers/$offerId',
    token: owner,
    body: {'app': _app, 'hello': b64u(_bytes(8))},
  );
  // The digits step: the member answers, the new device reveals.
  await _send(
    p.server,
    'PUT',
    '/v1/pools/${p.id}/offers/$offerId/answer',
    token: p.owner.token,
    body: {'answer': b64u(_bytes(8))},
  );
  await _send(
    p.server,
    'PUT',
    '/v1/offers/$offerId/reveal',
    token: owner,
    body: {'reveal': b64u(_bytes(8))},
  );
  final add = await _entry(
    p,
    ChainKind.add,
    ChainPayload.add(deviceId: b.id, signPub: b.signPub, boxPub: b.boxPub),
    actor: p.owner,
  );
  final (welcome, body) = await _send(
    p.server,
    'PUT',
    '/v1/pools/${p.id}/offers/$offerId',
    token: p.owner.token,
    body: {
      'device': b.device,
      'welcome': b64u(_bytes(8)),
      'epoch': 1,
      'chain': b64u(add),
    },
  );
  expect(welcome, 201, reason: _code(body));
  final (_, challenge) = await _send(p.server, 'POST', '/v1/challenges');
  final ch = challenge['challenge']! as String;
  final signature = await wireSign(
    b.sign,
    challengeMessage(
      purpose: 'session',
      app: _app,
      challenge: ch,
      poolId: p.id,
      deviceId: b.id,
    ),
    _rand,
  );
  final (session, grant) = await _send(
    p.server,
    'POST',
    '/v1/sessions',
    body: {
      'poolId': p.id,
      'deviceId': b.id,
      'challenge': ch,
      'signature': b64u(signature),
      'client': 'app/1',
      'library': 'test',
      'protocolMin': 1,
      'protocolMax': 1,
    },
  );
  expect(session, 200, reason: _code(grant));
  b.token = (grant['session']! as _Json)['token']! as String;
  return b;
}

Future<(int, _Json)> _removeDevice(
  _Pool p,
  _Person actor,
  String targetId,
  Uint8List chain,
) => _send(
  p.server,
  'DELETE',
  '/v1/pools/${p.id}/devices/$targetId',
  token: actor.token,
  body: {'chain': b64u(chain)},
);

Future<(int, _Json)> _transfer(_Pool p, _Person actor, Uint8List chain) =>
    _send(
      p.server,
      'POST',
      '/v1/pools/${p.id}/owner',
      token: actor.token,
      body: {'chain': b64u(chain)},
    );

Future<(int, _Json)> _putKit(_Pool p, _Person by, Uint8List chain) => _send(
  p.server,
  'PUT',
  '/v1/pools/${p.id}/recovery',
  token: by.token,
  body: {
    'signPub': b64u(p.kit.signPub),
    'boxPub': b64u(p.kit.boxPub),
    'kdf': 1,
    // The pool is still at epoch 1, and a kit carries one wrap per epoch from the floor up.
    'wraps': [
      {'epoch': 1, 'blob': b64u(Uint8List(1))},
    ],
    'chain': b64u(chain),
  },
);

void main() {
  group('membership chain on the server', () {
    test('each change appends one entry and advances the head', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      expect((await _head(server, p.id)).seq, 0);
      await _join(p);
      expect(p.chain.map((e) => e.seq).toList(), [0, 1]);
      expect((await _head(server, p.id)).seq, 1);
      final (status, j) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}/chain?after=0',
        token: p.owner.token,
      );
      expect(status, 200);
      expect((j['entries']! as List<Object?>).length, 1);
    });

    test(
      'a stale, skipped or mis-linked entry is refused with the head',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        await _join(p);
        final genesisHash = p.chain.first.hash;
        final head = await _head(server, p.id);
        expect(head.seq, 1);
        final payload = ChainPayload.kit(
          kitPackage: Uint8List(366),
          signPub: p.kit.signPub,
          kitId: Uint8List(32),
          boxPub: p.kit.boxPub,
          wrapCommit: Uint8List(kChainHashBytes),
        );

        // Stale: the entry after genesis, sent when the head is already seq 1.
        final stale = await _entry(
          p,
          ChainKind.kit,
          payload,
          actor: p.owner,
          at: ChainHead(0, genesisHash),
        );
        var (status, j) = await _putKit(p, p.owner, stale);
        expect(status, 409);
        expect(_code(j), 'chain_conflict');
        expect(((j['error']! as _Json)['head']! as _Json)['seq'], head.seq);

        // Skipped: seq two past the head.
        final skipped = await _entry(
          p,
          ChainKind.kit,
          payload,
          actor: p.owner,
          at: ChainHead(head.seq + 1, head.hash),
        );
        (status, j) = await _putKit(p, p.owner, skipped);
        expect(status, 409);
        expect(_code(j), 'chain_conflict');

        // Right seq, wrong prev.
        final wrongPrev = await _entry(
          p,
          ChainKind.kit,
          payload,
          actor: p.owner,
          at: ChainHead(head.seq, ChainHead.zeroHash),
        );
        (status, j) = await _putKit(p, p.owner, wrongPrev);
        expect(status, 409);
        expect(_code(j), 'chain_conflict');
        expect(p.chain.length, 2);

        final good = await _entry(p, ChainKind.kit, payload, actor: p.owner);
        (status, j) = await _putKit(p, p.owner, good);
        expect(status, 204, reason: _code(j));
        expect(p.chain.length, 3);
      },
    );

    test(
      'a malformed entry or the wrong kind is refused as chain_invalid',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        final garbage = _bytes(50);
        var (status, j) = await _putKit(p, p.owner, garbage);
        expect(status, 400);
        expect(_code(j), 'chain_invalid');

        final good = await _entry(
          p,
          ChainKind.remove,
          ChainPayload.remove(deviceId: p.owner.id),
          actor: p.owner,
        );
        (status, j) = await _putKit(p, p.owner, good);
        expect(status, 400);
        expect(_code(j), 'chain_invalid');

        final truncated = good.sublist(0, good.length - 1);
        (status, j) = await _putKit(p, p.owner, truncated);
        expect(status, 400);
        expect(_code(j), 'chain_invalid');
        expect(p.chain.length, 1);
      },
    );

    test('only the owner writes a recovery kit', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final payload = ChainPayload.kit(
        kitPackage: Uint8List(366),
        signPub: p.kit.signPub,
        kitId: Uint8List(32),
        boxPub: p.kit.boxPub,
        wrapCommit: Uint8List(kChainHashBytes),
      );
      final byMember = await _entry(p, ChainKind.kit, payload, actor: b);
      var (status, j) = await _putKit(p, b, byMember);
      expect(status, 403);
      expect(_code(j), 'not_permitted');
      expect(p.chain.length, 2);

      final byOwner = await _entry(p, ChainKind.kit, payload, actor: p.owner);
      (status, j) = await _putKit(p, p.owner, byOwner);
      expect(status, 204, reason: _code(j));
      expect(p.chain.length, 3);
    });

    test('only the owner removes another device; a device may leave', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final c = await _join(p);
      final removeC = await _entry(
        p,
        ChainKind.remove,
        ChainPayload.remove(deviceId: c.id),
        actor: b,
      );
      var (status, j) = await _removeDevice(p, b, c.id, removeC);
      expect(status, 403);
      expect(_code(j), 'not_permitted');
      expect(server.pools[p.id]!.devices[c.id]!.status, 'active');

      final leave = await _entry(
        p,
        ChainKind.remove,
        ChainPayload.remove(deviceId: b.id),
        actor: b,
      );
      (status, j) = await _removeDevice(p, b, b.id, leave);
      expect(status, 204, reason: _code(j));
      expect(server.pools[p.id]!.devices[b.id]!.status, 'removed');
    });

    test('a removed device cannot write', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final removeB = await _entry(
        p,
        ChainKind.remove,
        ChainPayload.remove(deviceId: b.id),
        actor: p.owner,
      );
      final (ownerStatus, ownerJ) = await _removeDevice(
        p,
        p.owner,
        b.id,
        removeB,
      );
      expect(ownerStatus, 204, reason: _code(ownerJ));
      final before = p.chain.length;

      final leave = await _entry(
        p,
        ChainKind.remove,
        ChainPayload.remove(deviceId: b.id),
        actor: b,
      );
      final (status, j) = await _removeDevice(p, b, b.id, leave);
      expect(status, 410);
      expect(_code(j), 'device_removed');
      expect(p.chain.length, before);

      // A rotation reaches the chain's own status check, past the token check.
      final rotate = await _entry(
        p,
        ChainKind.rotate,
        ChainPayload.rotate(epoch: 2, authHash: ChainHead.zeroHash),
        actor: b,
      );
      final (rs, rj) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/epochs',
        token: b.token,
        body: {
          'epoch': 2,
          'wraps': [
            {'recipient': p.owner.id, 'blob': b64u(_bytes(8))},
            {'recipient': 'recovery', 'blob': b64u(_bytes(8))},
          ],
          'recoveryBoxPub': b64u(p.kit.boxPub),
          'chain': b64u(rotate),
        },
      );
      expect(rs, 410);
      expect(_code(rj), 'device_removed');
      expect(p.chain.length, before);
    });

    test('a rekey must carry the new key signature', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final fresh = await _Person.make();
      final head = await _head(server, p.id);

      Future<Uint8List> rekeyWith(SignKey newSigner) async {
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: p.id,
          seq: head.nextSeq,
          prev: head.nextPrev,
          actor: b.id,
          newSigner: newSigner,
          signPub: fresh.signPub,
          boxPub: fresh.boxPub,
          fromSeq: 0,
          random: _rand,
        );
        return buildChainEntry(
          app: _app,
          poolId: p.id,
          seq: head.nextSeq,
          prev: head.nextPrev,
          kind: ChainKind.rekey,
          actor: b.id,
          payload: payload,
          signer: b.sign,
          random: _rand,
        );
      }

      Future<(int, _Json)> post(Uint8List chain) => _send(
        server,
        'POST',
        '/v1/pools/${p.id}/devices/${b.id}/keys',
        token: b.token,
        body: {'chain': b64u(chain)},
      );

      // The new key's signature is missing: the old key signs it instead.
      var (status, j) = await post(await rekeyWith(b.sign));
      expect(status, 401);
      expect(_code(j), 'signature_invalid');
      expect(p.chain.length, 2);

      (status, j) = await post(await rekeyWith(fresh.sign));
      expect(status, 204, reason: _code(j));
      expect(
        server.pools[p.id]!.devices[b.id]!.json['signPub'],
        b64u(fresh.signPub),
      );
    });

    test('a rotation must name the epoch it wraps', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      Future<(int, _Json)> rotate(int epoch, int claimed) async {
        final chain = await _entry(
          p,
          ChainKind.rotate,
          ChainPayload.rotate(epoch: claimed, authHash: ChainHead.zeroHash),
          actor: p.owner,
        );
        return _send(
          server,
          'POST',
          '/v1/pools/${p.id}/epochs',
          token: p.owner.token,
          body: {
            'epoch': epoch,
            'wraps': [
              {'recipient': p.owner.id, 'blob': b64u(_bytes(8))},
              {'recipient': 'recovery', 'blob': b64u(_bytes(8))},
            ],
            'recoveryBoxPub': b64u(p.kit.boxPub),
            'chain': b64u(chain),
          },
        );
      }

      // The rotation is due first: the server checks the chain's epoch only
      // after the pool says a rotation is owed.
      server.pools[p.id]!.rotationDue = true;
      var (status, j) = await rotate(2, 3);
      expect(status, 400);
      expect(_code(j), 'chain_invalid');
      expect(p.chain.length, 1);

      (status, j) = await rotate(2, 2);
      expect(status, 201, reason: _code(j));
      expect(p.chain.length, 2);
    });

    test('only the owner deletes the pool', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);

      Future<(int, _Json)> deleteAs(_Person who) async {
        final (_, ch) = await _send(server, 'POST', '/v1/challenges');
        final challenge = ch['challenge']! as String;
        final signature = await wireSign(
          who.sign,
          challengeMessage(
            purpose: 'delete-pool',
            app: _app,
            challenge: challenge,
            poolId: p.id,
            deviceId: who.id,
          ),
          _rand,
        );
        return _send(
          server,
          'DELETE',
          '/v1/pools/${p.id}',
          token: who.token,
          body: {'challenge': challenge, 'signature': b64u(signature)},
        );
      }

      var (status, j) = await deleteAs(b);
      expect(status, 403);
      expect(_code(j), 'not_permitted');
      expect(server.pools.containsKey(p.id), isTrue);

      (status, j) = await deleteAs(p.owner);
      expect(status, 204, reason: _code(j));
      expect(server.pools.containsKey(p.id), isFalse);
    });

    test('only the owner transfers, and only to an active device', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final c = await _join(p);
      final gone = await _join(p);
      final removeGone = await _entry(
        p,
        ChainKind.remove,
        ChainPayload.remove(deviceId: gone.id),
        actor: p.owner,
      );
      expect((await _removeDevice(p, p.owner, gone.id, removeGone)).$1, 204);

      final byMember = await _entry(
        p,
        ChainKind.owner,
        ChainPayload.owner(deviceId: c.id),
        actor: b,
      );
      var (status, j) = await _transfer(p, b, byMember);
      expect(status, 403);
      expect(_code(j), 'not_permitted');
      expect(server.pools[p.id]!.owner, p.owner.id);

      final targets = [b64u(_bytes(16)), gone.id, p.owner.id];
      for (final target in targets) {
        final entry = await _entry(
          p,
          ChainKind.owner,
          ChainPayload.owner(deviceId: target),
          actor: p.owner,
        );
        (status, j) = await _transfer(p, p.owner, entry);
        expect(status, 409, reason: target);
        expect(_code(j), 'owner_target_invalid');
      }
      expect(server.pools[p.id]!.owner, p.owner.id);

      final toC = await _entry(
        p,
        ChainKind.owner,
        ChainPayload.owner(deviceId: c.id),
        actor: p.owner,
      );
      (status, j) = await _transfer(p, p.owner, toC);
      expect(status, 204, reason: _code(j));
      expect(server.pools[p.id]!.owner, c.id);
    });

    test('a transfer must extend the head', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final payload = ChainPayload.owner(deviceId: b.id);
      final stale = await _entry(
        p,
        ChainKind.owner,
        payload,
        actor: p.owner,
        at: ChainHead(7, ChainHead.zeroHash),
      );
      final (status, j) = await _transfer(p, p.owner, stale);
      expect(status, 409);
      expect(_code(j), 'chain_conflict');
      expect(p.chain.length, 2);

      final good = await _entry(p, ChainKind.owner, payload, actor: p.owner);
      expect((await _transfer(p, p.owner, good)).$1, 204);
      expect(p.chain.length, 3);
    });

    test('after a transfer only the new owner replaces the kit or deletes '
        'the pool', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final toB = await _entry(
        p,
        ChainKind.owner,
        ChainPayload.owner(deviceId: b.id),
        actor: p.owner,
      );
      expect((await _transfer(p, p.owner, toB)).$1, 204);

      final oldKit = await _entry(
        p,
        ChainKind.kit,
        ChainPayload.kit(
          kitPackage: Uint8List(366),
          signPub: p.kit.signPub,
          kitId: Uint8List(32),
          boxPub: p.kit.boxPub,
          wrapCommit: Uint8List(kChainHashBytes),
        ),
        actor: p.owner,
      );
      var (status, j) = await _putKit(p, p.owner, oldKit);
      expect(status, 403);
      expect(_code(j), 'not_permitted');

      Future<(int, _Json)> deleteAs(_Person who) async {
        final (_, ch) = await _send(server, 'POST', '/v1/challenges');
        final challenge = ch['challenge']! as String;
        final signature = await wireSign(
          who.sign,
          challengeMessage(
            purpose: 'delete-pool',
            app: _app,
            challenge: challenge,
            poolId: p.id,
            deviceId: who.id,
          ),
          _rand,
        );
        return _send(
          server,
          'DELETE',
          '/v1/pools/${p.id}',
          token: who.token,
          body: {'challenge': challenge, 'signature': b64u(signature)},
        );
      }

      (status, j) = await deleteAs(p.owner);
      expect(status, 403);
      expect(_code(j), 'not_permitted');
      expect(server.pools.containsKey(p.id), isTrue);

      final newKit = await _entry(
        p,
        ChainKind.kit,
        ChainPayload.kit(
          kitPackage: Uint8List(366),
          signPub: p.kit.signPub,
          kitId: Uint8List(32),
          boxPub: p.kit.boxPub,
          wrapCommit: Uint8List(kChainHashBytes),
        ),
        actor: b,
      );
      final (kitStatus, kitJ) = await _send(
        server,
        'PUT',
        '/v1/pools/${p.id}/recovery',
        token: b.token,
        body: {
          'signPub': b64u(p.kit.signPub),
          'boxPub': b64u(p.kit.boxPub),
          'kdf': 1,
          'wraps': [
            {'epoch': 1, 'blob': b64u(_bytes(8))},
          ],
          'chain': b64u(newKit),
        },
      );
      expect(kitStatus, 204, reason: _code(kitJ));

      (status, j) = await deleteAs(b);
      expect(status, 204, reason: _code(j));
      expect(server.pools.containsKey(p.id), isFalse);
    });

    test(
      'the owner leaves only after transferring, or as the last device',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        final b = await _join(p);
        final before = p.chain.length;
        final leave = await _entry(
          p,
          ChainKind.remove,
          ChainPayload.remove(deviceId: p.owner.id),
          actor: p.owner,
        );
        var (status, j) = await _removeDevice(p, p.owner, p.owner.id, leave);
        expect(status, 409);
        expect(_code(j), 'owner_transfer_first');
        expect(p.chain.length, before);
        expect(server.pools[p.id]!.devices[p.owner.id]!.status, 'active');

        final toB = await _entry(
          p,
          ChainKind.owner,
          ChainPayload.owner(deviceId: b.id),
          actor: p.owner,
        );
        expect((await _transfer(p, p.owner, toB)).$1, 204);
        final leaveNow = await _entry(
          p,
          ChainKind.remove,
          ChainPayload.remove(deviceId: p.owner.id),
          actor: p.owner,
        );
        (status, j) = await _removeDevice(p, p.owner, p.owner.id, leaveNow);
        expect(status, 204, reason: _code(j));
        expect(server.pools[p.id]!.devices[p.owner.id]!.status, 'removed');

        final solo = await _createPool(server);
        final soloLeave = await _entry(
          solo,
          ChainKind.remove,
          ChainPayload.remove(deviceId: solo.owner.id),
          actor: solo.owner,
        );
        (status, j) = await _removeDevice(
          solo,
          solo.owner,
          solo.owner.id,
          soloLeave,
        );
        expect(status, 204, reason: _code(j));
      },
    );

    test('the chain reads a page at a time, at most 50 entries', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      var owner = p.owner;
      var other = b;
      for (var i = 0; i < 24; i++) {
        final entry = await _entry(
          p,
          ChainKind.owner,
          ChainPayload.owner(deviceId: other.id),
          actor: owner,
        );
        expect((await _transfer(p, owner, entry)).$1, 204);
        (owner, other) = (other, owner);
      }
      final uri = '/v1/pools/${p.id}/chain';
      Future<(int, _Json)> page(String query) =>
          _send(server, 'GET', '$uri$query', token: p.owner.token);
      List<int> seqs(_Json j) => [
        for (final e in (j['entries']! as List<Object?>).cast<_Json>())
          e['seq']! as int,
      ];

      final (s1, first) = await page('');
      expect(s1, 200);
      expect(seqs(first), [for (var i = 0; i < 20; i++) i]);
      expect(first['more'], isTrue);
      expect((first['head']! as _Json)['seq'], 25);

      final (_, rest) = await page('?after=19');
      expect(seqs(rest), [for (var i = 20; i <= 25; i++) i]);
      expect(rest['more'], isFalse);

      final (_, slice) = await page('?after=2&limit=3');
      expect(seqs(slice), [3, 4, 5]);
      expect(slice['more'], isTrue);

      final (_, whole) = await page('?limit=50');
      expect(seqs(whole), [for (var i = 0; i <= 25; i++) i]);
      expect(whole['more'], isFalse);

      for (final bad in ['?limit=0', '?limit=51', '?limit=x', '?after=-1']) {
        final (status, j) = await page(bad);
        expect(status, 400, reason: bad);
        expect(_code(j), 'invalid_request');
      }
    });
  });
}
