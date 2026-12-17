import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/src/blobs.dart' show kBlobSealedBytes;
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/cms.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

typedef _Json = Map<String, Object?>;

const _app = 'app';
final _rand = Random(23);

Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => _rand.nextInt(256)));

/// A person with a device key pair. The kit uses one too, under the kit actor.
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

  FakePool get state => server.pools[id]!;
}

Future<(int, _Json)> _send(
  FakeServer server,
  String method,
  String path, {
  String? token,
  _Json? body,
  Map<String, String> headers = const {},
}) async {
  final request = http.Request(method, Uri.parse('https://kodsync.test$path'));
  if (token != null) request.headers['Authorization'] = 'Bearer $token';
  request.headers.addAll(headers);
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

/// An entry on the current head, signed by [signer] (the actor's key by
/// default).
Future<Uint8List> _entry(
  _Pool p,
  ChainKind kind,
  Uint8List payload, {
  required _Person actor,
  SignKey? signer,
  String? actorId,
}) async {
  final head = await _head(p.server, p.id);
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

Future<(int, _Json)> _postPool(
  FakeServer server,
  String poolId,
  _Person owner,
  _Person kit,
) async {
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
  return _send(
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
}

Future<_Pool> _createPool(FakeServer server) async {
  final owner = await _Person.make();
  final kit = await _Person.make();
  final poolId = b64u(_bytes(12));
  final (status, j) = await _postPool(server, poolId, owner, kit);
  expect(status, 201, reason: _code(j));
  owner.token = (j['session']! as _Json)['token']! as String;
  return _Pool(server, poolId, owner, kit);
}

/// One sign-in request for [deviceId], signed by [signer]. The pool, device and
/// signature are the caller's to vary.
Future<(int, _Json)> _sessionRequest(
  FakeServer server,
  String poolId,
  String deviceId, {
  required SignKey signer,
  required String app,
}) async {
  final (_, c) = await _send(server, 'POST', '/v1/challenges');
  final ch = c['challenge']! as String;
  final signature = await wireSign(
    signer,
    challengeMessage(
      purpose: 'session',
      app: app,
      challenge: ch,
      poolId: poolId,
      deviceId: deviceId,
    ),
    _rand,
  );
  return _send(
    server,
    'POST',
    '/v1/sessions',
    body: {
      'poolId': poolId,
      'deviceId': deviceId,
      'challenge': ch,
      'signature': b64u(signature),
      'client': 'app/1',
      'library': 'test',
      'protocolMin': 1,
      'protocolMax': 1,
    },
  );
}

Future<String> _signIn(_Pool p, _Person who) async {
  final (status, j) = await _sessionRequest(
    p.server,
    p.id,
    who.id,
    signer: who.sign,
    app: _app,
  );
  expect(status, 200, reason: _code(j));
  return (j['session']! as _Json)['token']! as String;
}

/// Admits a new device through an offer, then signs it in.
Future<_Person> _join(_Pool p) async {
  final b = await _Person.make();
  final offerId = b64u(_bytes(16));
  final (offer, _) = await _putOffer(p.server, offerId, b64u(_bytes(64)));
  expect(offer, 201);
  final (welcome, body) = await _welcome(p, offerId, b);
  expect(welcome, 201, reason: _code(body));
  b.token = await _signIn(p, b);
  return b;
}

Future<(int, _Json)> _putOffer(
  FakeServer server,
  String offerId,
  String bearer,
) => _send(
  server,
  'PUT',
  '/v1/offers/$offerId',
  token: bearer,
  body: {'app': _app, 'hello': b64u(_bytes(8))},
);

/// The owner's add entry for [device], and its welcome to [offerId]. A live,
/// unanswered offer first goes through the digits step, as the server
/// requires: the owner answers and the offer's bearer reveals.
Future<(int, _Json)> _welcome(
  _Pool p,
  String offerId,
  _Person device, {
  int welcomeBytes = 8,
}) async {
  final offer = p.server.offers[offerId];
  if (offer != null && offer.answer == null && !offer.collected) {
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
      token: offer.owner,
      body: {'reveal': b64u(_bytes(8))},
    );
  }
  final add = await _entry(
    p,
    ChainKind.add,
    ChainPayload.add(
      deviceId: device.id,
      signPub: device.signPub,
      boxPub: device.boxPub,
    ),
    actor: p.owner,
  );
  return _send(
    p.server,
    'PUT',
    '/v1/pools/${p.id}/offers/$offerId',
    token: p.owner.token,
    body: {
      'device': device.device,
      'welcome': b64u(_bytes(welcomeBytes)),
      'epoch': 1,
      'chain': b64u(add),
    },
  );
}

Future<(int, _Json)> _removeDevice(
  _Pool p,
  _Person actor,
  _Person target,
) async {
  final entry = await _entry(
    p,
    ChainKind.remove,
    ChainPayload.remove(deviceId: target.id),
    actor: actor,
  );
  return _send(
    p.server,
    'DELETE',
    '/v1/pools/${p.id}/devices/${target.id}',
    token: actor.token,
    body: {'chain': b64u(entry)},
  );
}

/// A recovery start for [device], signed by the kit. [signer] replaces the kit
/// key to test a forged start.
Future<(int, _Json)> _startRecovery(
  _Pool p,
  _Person device, {
  SignKey? signer,
  _Json? deviceJson,
}) async {
  final entry = await _entry(
    p,
    ChainKind.recoverStart,
    ChainPayload.recoverStart(
      deviceId: device.id,
      signPub: device.signPub,
      boxPub: device.boxPub,
    ),
    actor: p.kit,
    actorId: kKitActor,
    signer: signer,
  );
  return _send(
    p.server,
    'POST',
    '/v1/pools/${p.id}/recover',
    body: {'device': deviceJson ?? device.device, 'chain': b64u(entry)},
  );
}

Future<(int, _Json)> _completeRecovery(_Pool p, _Person device) async {
  final entry = await _entry(
    p,
    ChainKind.recoverComplete,
    ChainPayload.recoverComplete(deviceId: device.id),
    actor: p.kit,
    actorId: kKitActor,
  );
  return _send(
    p.server,
    'POST',
    '/v1/pools/${p.id}/recover/complete',
    body: {'chain': b64u(entry)},
  );
}

Future<(int, _Json)> _veto(_Pool p, _Person member, String deviceId) async {
  final entry = await _entry(
    p,
    ChainKind.recoverCancel,
    ChainPayload.recoverCancel(deviceId: deviceId),
    actor: member,
  );
  return _send(
    p.server,
    'POST',
    '/v1/pools/${p.id}/recover/$deviceId/cancel',
    token: member.token,
    body: {'chain': b64u(entry)},
  );
}

/// A kit replacement carrying [wraps] for the recovery key.
Future<(int, _Json)> _putKit(_Pool p, List<_Json> wraps) async {
  final entry = await _entry(
    p,
    ChainKind.kit,
    ChainPayload.kit(
      signPub: p.kit.signPub,
      kitId: _bytes(32),
      kitPackage: Uint8List(366),
      boxPub: p.kit.boxPub,
      wrapCommit: Uint8List(kChainHashBytes),
    ),
    actor: p.owner,
  );
  return _send(
    p.server,
    'PUT',
    '/v1/pools/${p.id}/recovery',
    token: p.owner.token,
    body: {
      'signPub': b64u(p.kit.signPub),
      'boxPub': b64u(p.kit.boxPub),
      'kdf': 1,
      'wraps': wraps,
      'chain': b64u(entry),
    },
  );
}

/// A rekey of [actor]'s keys to [next]'s, signed by the old key and by the new.
Future<Uint8List> _rekeyEntry(
  _Pool p,
  _Person actor, {
  required _Person next,
  int fromSeq = 0,
  Uint8List? signPub,
  Uint8List? boxPub,
}) async {
  final head = await _head(p.server, p.id);
  final payload = await ChainPayload.rekey(
    app: _app,
    poolId: p.id,
    seq: head.nextSeq,
    prev: head.nextPrev,
    actor: actor.id,
    newSigner: next.sign,
    signPub: signPub ?? next.signPub,
    boxPub: boxPub ?? next.boxPub,
    fromSeq: fromSeq,
    random: _rand,
  );
  return buildChainEntry(
    app: _app,
    poolId: p.id,
    seq: head.nextSeq,
    prev: head.nextPrev,
    kind: ChainKind.rekey,
    actor: actor.id,
    payload: payload,
    signer: actor.sign,
    random: _rand,
  );
}

/// Adds [count] active devices with no keys to the pool. Only the device
/// count matters to the refusals that read it.
void _seedDevices(_Pool p, int count) {
  for (var i = 0; i < count; i++) {
    final id = b64u(_bytes(16));
    p.state.devices[id] = FakeDevice({'id': id}, 'active');
  }
}

/// A sealed record whose envelope names [epoch], padded to [size] bytes.
String _record({
  int version = 1,
  int flags = 0,
  int epoch = 1,
  int size = 330,
}) {
  final bytes = Uint8List(size)
    ..[0] = version
    ..[1] = flags;
  ByteData.sublistView(bytes, 2, 6).setUint32(0, epoch);
  return b64u(bytes);
}

_Json _rec(String data, {String? id, int baseRev = 0, bool deleted = false}) =>
    {
      'id': id ?? b64u(_bytes(16)),
      'baseRev': baseRev,
      'deleted': deleted,
      'data': data,
    };

Future<(int, _Json)> _push(
  _Pool p,
  List<_Json> records, {
  Map<String, String> headers = const {'Kodsync-Protocol': '1'},
}) => _send(
  p.server,
  'POST',
  '/v1/pools/${p.id}/records',
  token: p.owner.token,
  headers: headers,
  body: {'records': records},
);

Future<(int, _Json)> _pull(_Pool p, String query) => _send(
  p.server,
  'GET',
  '/v1/pools/${p.id}/records?$query',
  token: p.owner.token,
);

Future<int> _putChunk(
  _Pool p,
  String blobId,
  int index,
  Uint8List bytes,
) async {
  final request =
      http.Request(
          'PUT',
          Uri.parse(
            'https://kodsync.test/v1/pools/${p.id}/blobs/$blobId/chunks/$index',
          ),
        )
        ..headers['Authorization'] = 'Bearer ${p.owner.token}'
        ..headers['Kodsync-Protocol'] = '1'
        ..bodyBytes = bytes;
  final response = await http.Response.fromStream(
    await p.server.client.send(request),
  );
  return response.statusCode;
}

void main() {
  group('rekey (SRV6-13, SRV6-14, SRV6-23, SRV6-24)', () {
    test('a rekey refused for the backlog writes no key', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      p.state.epoch = 17;
      final next = await _Person.make();
      final entry = await _rekeyEntry(p, p.owner, next: next);

      final (status, j) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
        token: p.owner.token,
        body: {'chain': b64u(entry)},
      );

      expect(status, 409);
      expect(_code(j), 'rotation_pending');
      expect(
        p.state.devices[p.owner.id]!.json['signPub'],
        b64u(p.owner.signPub),
        reason: 'the refused rekey must not replace the stored key',
      );
    });

    test('a rekey clears the device ack and its signature', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final owner = p.state.devices[p.owner.id]!
        ..acked = 1
        ..ackSig = Uint8List.fromList([1, 2, 3]);
      final next = await _Person.make();
      final entry = await _rekeyEntry(p, p.owner, next: next);

      final (status, _) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
        token: p.owner.token,
        body: {'chain': b64u(entry)},
      );

      expect(status, 204);
      expect(owner.acked, 0);
      expect(owner.ackSig, isNull);
    });

    test('a rekey ends the device other sessions, not its own', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final other = await _signIn(p, p.owner);
      final next = await _Person.make();
      final entry = await _rekeyEntry(p, p.owner, next: next);

      final (status, _) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
        token: p.owner.token,
        body: {'chain': b64u(entry)},
      );
      final (ended, ej) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}',
        token: other,
      );
      final (kept, _) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}',
        token: p.owner.token,
      );

      expect(status, 204);
      expect(ended, 401, reason: _code(ej));
      expect(kept, 200);
    });

    test('a rekey with fromSeq other than 0 is chain_invalid', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final next = await _Person.make();
      final entry = await _rekeyEntry(p, p.owner, next: next, fromSeq: 1);

      final (status, j) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
        token: p.owner.token,
        body: {'chain': b64u(entry)},
      );

      expect(status, 400);
      expect(_code(j), 'chain_invalid');
      expect(p.state.chain.length, 1, reason: 'no entry may be appended');
    });

    test('a rekey with a key of the wrong length is chain_invalid', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final next = await _Person.make();
      final short = await _rekeyEntry(
        p,
        p.owner,
        next: next,
        signPub: Uint8List(2591),
      );
      final shortBox = await _rekeyEntry(
        p,
        p.owner,
        next: next,
        boxPub: Uint8List(1567),
      );

      for (final entry in [short, shortBox]) {
        final (status, j) = await _send(
          server,
          'POST',
          '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
          token: p.owner.token,
          body: {'chain': b64u(entry)},
        );
        expect(status, 400);
        expect(_code(j), 'chain_invalid');
      }
    });

    test('a rekey is not refused by the 60-a-minute key budget', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final dummy = b64u(Uint8List(4));
      for (var i = 0; i < 60; i++) {
        final (status, j) = await _send(
          server,
          'POST',
          '/v1/pools/${p.id}/epochs/99/ack',
          token: p.owner.token,
          body: {'signature': dummy},
        );
        expect(status, 409, reason: _code(j));
      }
      final (spent, sj) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/epochs/99/ack',
        token: p.owner.token,
        body: {'signature': dummy},
      );
      expect(spent, 429, reason: 'the key budget is exhausted');
      expect(_code(sj), 'rate_limited');

      final next = await _Person.make();
      final entry = await _rekeyEntry(p, p.owner, next: next);
      final (status, j) = await _send(
        server,
        'POST',
        '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
        token: p.owner.token,
        body: {'chain': b64u(entry)},
      );
      expect(status, 204, reason: _code(j));
    });
  });

  group('removal (SRV6-19)', () {
    test('a repeat removal by a stranger is not_permitted', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final c = await _join(p);
      final (first, _) = await _removeDevice(p, p.owner, b);
      expect(first, 204);

      final (status, j) = await _removeDevice(p, c, b);

      expect(status, 403);
      expect(_code(j), 'not_permitted');
    });

    test('a repeat removal by the owner is still 204', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final (first, _) = await _removeDevice(p, p.owner, b);
      expect(first, 204);

      final (status, _) = await _removeDevice(p, p.owner, b);

      expect(status, 204);
    });
  });

  group('sign-in (SRV6-18)', () {
    test('an unknown pool is refused as signature_invalid', () async {
      final server = FakeServer();
      final signer = await _Person.make();

      final (status, j) = await _sessionRequest(
        server,
        b64u(_bytes(12)),
        signer.id,
        signer: signer.sign,
        app: _app,
      );

      expect(status, 401);
      expect(_code(j), 'signature_invalid');
    });

    test('an unknown device is refused as signature_invalid', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final stranger = await _Person.make();

      final (status, j) = await _sessionRequest(
        server,
        p.id,
        stranger.id,
        signer: stranger.sign,
        app: _app,
      );

      expect(status, 401);
      expect(_code(j), 'signature_invalid');
    });

    test(
      'a removed device learns its removal only with a valid signature',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        final b = await _join(p);
        final (removed, _) = await _removeDevice(p, p.owner, b);
        expect(removed, 204);
        final forger = await _Person.make();

        final (forged, fj) = await _sessionRequest(
          server,
          p.id,
          b.id,
          signer: forger.sign,
          app: _app,
        );
        final (real, rj) = await _sessionRequest(
          server,
          p.id,
          b.id,
          signer: b.sign,
          app: _app,
        );

        expect(forged, 401, reason: _code(fj));
        expect(_code(fj), 'signature_invalid');
        expect(real, 410, reason: _code(rj));
        expect(_code(rj), 'device_removed');
      },
    );
  });

  group('pool ids (SRV6-25)', () {
    test('a deleted pool id stays taken', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final (_, c) = await _send(server, 'POST', '/v1/challenges');
      final ch = c['challenge']! as String;
      final signature = await wireSign(
        p.owner.sign,
        challengeMessage(
          purpose: 'delete-pool',
          app: _app,
          challenge: ch,
          poolId: p.id,
          deviceId: p.owner.id,
        ),
        _rand,
      );
      final (deleted, _) = await _send(
        server,
        'DELETE',
        '/v1/pools/${p.id}',
        token: p.owner.token,
        body: {'challenge': ch, 'signature': b64u(signature)},
      );
      expect(deleted, 204);

      final (status, j) = await _postPool(server, p.id, p.owner, p.kit);

      expect(status, 409);
      expect(_code(j), 'pool_exists');
    });
  });

  group('welcome (SRV6-20, SRV6-26)', () {
    test('a welcome for an active device is device_exists', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));

      final (status, j) = await _welcome(p, offerId, b);

      expect(status, 409);
      expect(_code(j), 'device_exists');
      expect(p.state.devices[b.id]!.status, 'active');
    });

    test('a welcome over 64 KiB is refused as invalid', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));

      final (status, j) = await _welcome(
        p,
        offerId,
        await _Person.make(),
        welcomeBytes: 65537,
      );

      expect(status, 400);
      expect(_code(j), 'invalid_request');
      expect(server.offers[offerId]!.welcome, isNull);
    });

    test('an answer from a pool of another app is app_mismatch', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      await _send(
        server,
        'PUT',
        '/v1/offers/$offerId',
        token: b64u(_bytes(64)),
        body: {'app': 'photos', 'hello': b64u(_bytes(8))},
      );

      final (status, j) = await _send(
        server,
        'PUT',
        '/v1/pools/${p.id}/offers/$offerId/answer',
        token: p.owner.token,
        body: {'answer': b64u(_bytes(8))},
      );

      expect(status, 409);
      expect(_code(j), 'app_mismatch');
    });

    test('a welcome to a full pool is pool_full', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      _seedDevices(p, 30);
      final x = await _Person.make();
      final y = await _Person.make();
      final xOffer = b64u(_bytes(16));
      final yOffer = b64u(_bytes(16));
      await _putOffer(server, xOffer, b64u(_bytes(64)));
      await _putOffer(server, yOffer, b64u(_bytes(64)));

      final (fits, fj) = await _welcome(p, xOffer, x);
      expect(fits, 201, reason: _code(fj));
      final (status, j) = await _welcome(p, yOffer, y);

      expect(status, 409);
      expect(_code(j), 'pool_full');
    });

    test('a welcome to a collected offer is offer_taken', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      final bearer = b64u(_bytes(64));
      await _putOffer(server, offerId, bearer);
      final b = await _Person.make();
      await _welcome(p, offerId, b);
      final (collected, _) = await _send(
        server,
        'GET',
        '/v1/offers/$offerId/welcome',
        token: bearer,
      );
      expect(collected, 200);

      final c = await _Person.make();
      final (status, j) = await _welcome(p, offerId, c);

      expect(status, 409);
      expect(_code(j), 'offer_taken');
    });

    test('a welcome names the stored invite expiry', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      final bearer = b64u(_bytes(64));
      await _putOffer(server, offerId, bearer);
      final b = await _Person.make();
      final before = DateTime.now().millisecondsSinceEpoch ~/ 1000;

      final (status, j) = await _welcome(p, offerId, b);
      final after = DateTime.now().millisecondsSinceEpoch ~/ 1000;

      expect(status, 201, reason: _code(j));
      expect(
        j['inviteExpiresAt'],
        allOf(
          greaterThanOrEqualTo(before + 900),
          lessThanOrEqualTo(after + 900),
        ),
      );
    });

    test('a collect names the invite expiry from the welcome', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      final bearer = b64u(_bytes(64));
      await _putOffer(server, offerId, bearer);
      final b = await _Person.make();
      final (_, welcomed) = await _welcome(p, offerId, b);
      final stamped = welcomed['inviteExpiresAt'];
      server.advanceClock(const Duration(seconds: 100));

      final (status, j) = await _send(
        server,
        'GET',
        '/v1/offers/$offerId/welcome',
        token: bearer,
      );

      expect(status, 200);
      expect(j['inviteExpiresAt'], stamped);
    });

    test(
      'a PUT with a bearer of the wrong length is invalid_request',
      () async {
        final server = FakeServer();

        final (status, j) = await _putOffer(
          server,
          b64u(_bytes(16)),
          b64u(_bytes(63)),
        );

        expect(status, 400);
        expect(_code(j), 'invalid_request');
      },
    );

    test('a PUT with a bearer that is not base64 is invalid_request', () async {
      final server = FakeServer();

      final (status, j) = await _putOffer(
        server,
        b64u(_bytes(16)),
        'not base64!',
      );

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test('a DELETE with no bearer is token_invalid, not 204', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));

      final (status, j) = await _send(server, 'DELETE', '/v1/offers/$offerId');

      expect(status, 401);
      expect(_code(j), 'token_invalid');
      expect(server.offers.containsKey(offerId), isTrue);
    });

    test(
      'a DELETE with a bearer of the wrong length is invalid_request',
      () async {
        final server = FakeServer();
        final offerId = b64u(_bytes(16));
        await _putOffer(server, offerId, b64u(_bytes(64)));

        final (status, j) = await _send(
          server,
          'DELETE',
          '/v1/offers/$offerId',
          token: b64u(_bytes(63)),
        );

        expect(status, 400);
        expect(_code(j), 'invalid_request');
      },
    );

    test('a DELETE with another bearer leaves the offer in place', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));

      final (status, _) = await _send(
        server,
        'DELETE',
        '/v1/offers/$offerId',
        token: b64u(_bytes(64)),
      );

      expect(status, 204);
      expect(server.offers.containsKey(offerId), isTrue);
    });

    test('a collect with no bearer is token_invalid', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));

      final (status, j) = await _send(
        server,
        'GET',
        '/v1/offers/$offerId/welcome',
      );

      expect(status, 401);
      expect(_code(j), 'token_invalid');
    });

    test('a reveal with no bearer is token_invalid', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      final bearer = b64u(_bytes(64));
      await _putOffer(server, offerId, bearer);
      await _welcome(p, offerId, await _Person.make());
      await _send(server, 'GET', '/v1/offers/$offerId/welcome', token: bearer);

      final (status, j) = await _send(
        server,
        'PUT',
        '/v1/offers/$offerId/reveal',
        body: {'reveal': b64u(_bytes(8))},
      );

      expect(status, 401);
      expect(_code(j), 'token_invalid');
    });

    test('a collect or reveal with another bearer is offer_gone', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      final bearer = b64u(_bytes(64));
      await _putOffer(server, offerId, bearer);
      await _welcome(p, offerId, await _Person.make());
      final stranger = b64u(_bytes(64));

      final (collect, cj) = await _send(
        server,
        'GET',
        '/v1/offers/$offerId/welcome',
        token: stranger,
      );
      final (reveal, rj) = await _send(
        server,
        'PUT',
        '/v1/offers/$offerId/reveal',
        token: stranger,
        body: {'reveal': b64u(_bytes(8))},
      );

      expect(collect, 404);
      expect(_code(cj), 'offer_gone');
      expect(reveal, 404);
      expect(_code(rj), 'offer_gone');
    });

    test('an offer is gone once its ttl has passed', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      final bearer = b64u(_bytes(64));
      final (put, _) = await _putOffer(server, offerId, bearer);
      expect(put, 201);
      server.advanceClock(const Duration(seconds: 601));

      final (status, j) = await _send(server, 'GET', '/v1/offers/$offerId');

      expect(status, 404);
      expect(_code(j), 'offer_gone');
    });

    test('a GET keeps the expiry the PUT stamped', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      final (_, pj) = await _putOffer(server, offerId, b64u(_bytes(64)));
      final stamped = pj['expiresAt'];
      server.advanceClock(const Duration(seconds: 100));

      final (_, gj) = await _send(server, 'GET', '/v1/offers/$offerId');

      expect(gj['expiresAt'], stamped);
    });

    test('a PUT over an expired offer id replaces it', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));
      server.advanceClock(const Duration(seconds: 601));
      final bearer = b64u(_bytes(64));
      final hello = b64u(_bytes(8));

      final (status, _) = await _send(
        server,
        'PUT',
        '/v1/offers/$offerId',
        token: bearer,
        body: {'app': _app, 'hello': hello},
      );

      expect(status, 201);
      expect(server.offers[offerId]!.hello, hello);
    });

    test('a welcome to an expired offer is offer_gone', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final offerId = b64u(_bytes(16));
      await _putOffer(server, offerId, b64u(_bytes(64)));
      server.advanceClock(const Duration(seconds: 601));

      final (status, j) = await _welcome(p, offerId, await _Person.make());

      expect(status, 404);
      expect(_code(j), 'offer_gone');
    });
  });

  group('recovery (SRV6-15, SRV6-21, SRV6-22)', () {
    test('a veto with no open recovery is no_recovery', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);

      final (status, j) = await _veto(p, p.owner, b.id);

      expect(status, 409);
      expect(_code(j), 'no_recovery');
    });

    test('a recovery start for an active device is device_exists', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final b = await _join(p);

      final (status, j) = await _startRecovery(p, b);

      expect(status, 409);
      expect(_code(j), 'device_exists');
      expect(p.state.recovering, isNull);
    });

    test(
      'a recovery start outside the pool protocol is protocol_unsupported',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        final d = await _Person.make();
        final deviceJson = {...d.device, 'protocolMin': 2, 'protocolMax': 2};

        final (status, j) = await _startRecovery(p, d, deviceJson: deviceJson);

        expect(status, 426);
        expect(_code(j), 'protocol_unsupported');
      },
    );

    test('a forged recovery start uses none of the pool budget', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final d = await _Person.make();
      for (var i = 0; i < 10; i++) {
        final (status, j) = await _startRecovery(p, d, signer: p.owner.sign);
        expect(status, 401, reason: _code(j));
      }

      final (status, j) = await _startRecovery(p, d);

      expect(status, 201, reason: _code(j));
    });

    test('the 11th recovery start in an hour is rate_limited', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final d = await _Person.make();
      for (var i = 0; i < 10; i++) {
        final (status, j) = await _startRecovery(p, d);
        expect(status, 201, reason: _code(j));
        // Closes the open recovery as a veto would, without its kit entry.
        p.state.recovering = null;
      }

      final (status, j) = await _startRecovery(p, d);

      expect(status, 429);
      expect(_code(j), 'rate_limited');
    });

    test('a completion over the device limit is pool_full', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final d = await _Person.make();
      final (started, sj) = await _startRecovery(p, d);
      expect(started, 201, reason: _code(sj));
      _seedDevices(p, 31);

      final (status, j) = await _completeRecovery(p, d);

      expect(status, 409);
      expect(_code(j), 'pool_full');
      expect(p.state.devices.containsKey(d.id), isFalse);
    });

    test('a kit carries one wrap per epoch from the floor up', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final wrap = {'epoch': 1, 'blob': b64u(_bytes(8))};

      final (none, nj) = await _putKit(p, []);
      final (twice, tj) = await _putKit(p, [wrap, wrap]);

      expect(none, 409);
      expect(_code(nj), 'recipients_mismatch');
      expect((nj['error']! as _Json)['expected'], [1]);
      expect(twice, 409);
      expect(_code(tj), 'recipients_mismatch');

      final (status, j) = await _putKit(p, [wrap]);
      expect(status, 204, reason: _code(j));
    });
  });

  group('records (SRV6-17)', () {
    test('an empty push is invalid_request', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, []);

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test('more than 200 records is batch_too_large', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final records = [for (var i = 0; i < 201; i++) _rec(_record())];

      final (status, j) = await _push(p, records);

      expect(status, 413);
      expect(_code(j), 'batch_too_large');
    });

    test('a record over 262144 bytes is record_too_large', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final big = b64u(Uint8List(262145));

      final (status, j) = await _push(p, [_rec(big)]);

      expect(status, 413);
      expect(_code(j), 'record_too_large');
    });

    test('a record under 330 bytes is invalid_request', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, [_rec(_record(size: 329))]);

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test(
      'an envelope version other than the pool protocol is refused',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);

        final (status, j) = await _push(p, [_rec(_record(version: 2))]);

        expect(status, 400);
        expect(_code(j), 'invalid_request');
      },
    );

    test('an envelope flag the protocol does not define is refused', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, [_rec(_record(flags: 8))]);

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test('a tombstone flag that disagrees with deleted is refused', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, [_rec(_record(flags: 2))]);

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test('a tombstone flag that matches deleted is accepted', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, [
        _rec(_record(flags: 2), deleted: true),
      ]);

      expect(status, 200, reason: _code(j));
      expect((j['accepted']! as List<Object?>).length, 1);
    });

    test('an epoch above the pool epoch is epoch_conflict', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, [_rec(_record(epoch: 2))]);

      expect(status, 409);
      expect(_code(j), 'epoch_conflict');
      expect((j['error']! as _Json)['currentEpoch'], 1);
    });

    test('a push with no protocol header is invalid_request', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(p, [_rec(_record())], headers: const {});

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test('a push over the record limit is quota_exceeded', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      for (var i = 0; i < 200000; i++) {
        p.state.records['seed$i'] = FakeRec(1, i + 1, false, 'AA');
      }

      final (status, j) = await _push(p, [_rec(_record())]);

      expect(status, 507);
      expect(_code(j), 'quota_exceeded');
      expect((j['error']! as _Json)['limit'], 200000);
    });

    test('a push over the byte limit is quota_exceeded', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      // 262144 bytes as unpadded base64url, shared by every seeded record.
      final full = 'A' * 349526;
      for (var i = 0; i < 1024; i++) {
        p.state.records['seed$i'] = FakeRec(1, i + 1, false, full);
      }

      final (status, j) = await _push(p, [_rec(_record())]);

      expect(status, 507);
      expect(_code(j), 'quota_exceeded');
      expect((j['error']! as _Json)['limit'], 268435456);
    });

    test('a blob chunk over the byte limit is quota_exceeded', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final blobId = b64u(_bytes(16));
      final chunk = Uint8List(kBlobSealedBytes);
      p.state.blobs[blobId] = {for (var i = 0; i < 63; i++) i: chunk};

      final refused = await _putChunk(p, blobId, 63, chunk);
      final replaced = await _putChunk(p, blobId, 0, chunk);

      expect(refused, 507);
      expect(replaced, 204, reason: 'a replaced chunk adds no bytes');
    });

    test('the pool info reports the server limits', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (_, j) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}',
        token: p.owner.token,
      );

      expect(j['limits'], {
        'poolBytes': 268435456,
        'poolRecords': 200000,
        'poolDevices': 32,
        'recordBytes': 262144,
        'batchRecords': 200,
      });
    });

    test(
      'bytes counts every stored byte and recordCount counts rows',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        await _push(p, [
          _rec(_record()),
          _rec(_record(size: 400)),
          _rec(_record(flags: 2), deleted: true),
        ]);

        final (_, j) = await _send(
          server,
          'GET',
          '/v1/pools/${p.id}',
          token: p.owner.token,
        );

        expect(j['bytes'], 330 + 400 + 330);
        expect(j['recordCount'], 3);
      },
    );
  });

  group('reads (SRV6-27, chain page)', () {
    test('a non-numeric after is invalid_request, not a crash', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _pull(p, 'after=abc');

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });

    test('a negative after or a limit outside 1..1000 is refused', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (negative, nj) = await _pull(p, 'after=-1');
      final (zero, zj) = await _pull(p, 'limit=0');
      final (big, bj) = await _pull(p, 'limit=1001');

      expect(negative, 400);
      expect(_code(nj), 'invalid_request');
      expect(zero, 400);
      expect(_code(zj), 'invalid_request');
      expect(big, 400);
      expect(_code(bj), 'invalid_request');
    });

    test('a limit of 1000 is accepted', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, _) = await _pull(p, 'limit=1000');

      expect(status, 200);
    });

    test(
      'a signed or zero-padded number is read as the server reads it',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        for (var i = 0; i < 3; i++) {
          p.state.records['seed$i'] = FakeRec(1, i + 1, false, 'AA');
        }

        final (status, j) = await _pull(p, 'limit=%2B2&after=00');

        expect(status, 200);
        expect((j['records']! as List<Object?>).length, 2);
      },
    );

    test(
      'a pull with no limit returns 500 records and says more follow',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        for (var i = 0; i < 501; i++) {
          p.state.records['seed$i'] = FakeRec(1, i + 1, false, 'AA');
        }

        final (_, j) = await _pull(p, '');

        expect((j['records']! as List<Object?>).length, 500);
        expect(j['more'], isTrue);
      },
    );

    test('the chain page refuses a non-canonical after or limit', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (plus, pj) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}/chain?after=%2B5',
        token: p.owner.token,
      );
      final (padded, dj) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}/chain?limit=007',
        token: p.owner.token,
      );
      final (canonical, _) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}/chain?after=0&limit=5',
        token: p.owner.token,
      );

      expect(plus, 400);
      expect(_code(pj), 'invalid_request');
      expect(padded, 400);
      expect(_code(dj), 'invalid_request');
      expect(canonical, 200);
    });

    test('a number past 64 bits is invalid_request', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _pull(p, 'after=9223372036854775808');

      expect(status, 400);
      expect(_code(j), 'invalid_request');
    });
  });

  group('record checks the batch and the epoch floor (SRV6-17)', () {
    test('a malformed record refuses the batch as invalid_request', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final good = _record();
      final cases = <String, _Json>{
        'id not 22 characters': _rec(good, id: 'short'),
        'base revision below 0': _rec(good, baseRev: -1),
        'data not base64url': _rec('not base64!'),
      };
      final duplicate = b64u(_bytes(16));

      for (final entry in cases.entries) {
        final (status, j) = await _push(p, [entry.value]);
        expect(status, 400, reason: entry.key);
        expect(_code(j), 'invalid_request', reason: entry.key);
      }
      final (twice, tj) = await _push(p, [
        _rec(good, id: duplicate),
        _rec(good, id: duplicate),
      ]);

      expect(twice, 400, reason: 'a duplicate id in one batch');
      expect(_code(tj), 'invalid_request');
      expect(p.state.records, isEmpty, reason: 'nothing is stored');
    });

    test('a push under another protocol is protocol_mismatch', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _push(
        p,
        [_rec(_record())],
        headers: const {'Kodsync-Protocol': '2'},
      );

      expect(status, 409);
      expect(_code(j), 'protocol_mismatch');
      expect((j['error']! as _Json)['poolProtocol'], 1);
    });

    test(
      'a record under an epoch the pool no longer keeps is epoch_retired',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        p.state
          ..epoch = 2
          ..floor = 2;

        final (status, j) = await _push(p, [_rec(_record(epoch: 1))]);

        expect(status, 409);
        expect(_code(j), 'epoch_retired');
        expect((j['error']! as _Json)['recordFloor'], 2);
      },
    );
  });

  group('records and rekey, remaining branches', () {
    test(
      'a stale base revision comes back as a conflict with the current record',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        final id = b64u(_bytes(16));
        await _push(p, [_rec(_record(), id: id)]);

        final (status, j) = await _push(p, [_rec(_record(), id: id)]);

        expect(status, 200, reason: _code(j));
        expect(j['accepted'], isEmpty);
        final conflict = (j['conflicts']! as List<Object?>).single! as _Json;
        expect(conflict['id'], id);
        expect((conflict['current']! as _Json)['rev'], 1);
      },
    );

    test(
      'a rekey whose new signature does not verify is signature_invalid',
      () async {
        final server = FakeServer();
        final p = await _createPool(server);
        final next = await _Person.make();
        final stranger = await _Person.make();
        final head = await _head(server, p.id);
        final payload = await ChainPayload.rekey(
          app: _app,
          poolId: p.id,
          seq: head.nextSeq,
          prev: head.nextPrev,
          actor: p.owner.id,
          newSigner: stranger.sign,
          signPub: next.signPub,
          boxPub: next.boxPub,
          fromSeq: 0,
          random: _rand,
        );
        final entry = await buildChainEntry(
          app: _app,
          poolId: p.id,
          seq: head.nextSeq,
          prev: head.nextPrev,
          kind: ChainKind.rekey,
          actor: p.owner.id,
          payload: payload,
          signer: p.owner.sign,
          random: _rand,
        );

        final (status, j) = await _send(
          server,
          'POST',
          '/v1/pools/${p.id}/devices/${p.owner.id}/keys',
          token: p.owner.token,
          body: {'chain': b64u(entry)},
        );

        expect(status, 401);
        expect(_code(j), 'signature_invalid');
        expect(p.state.chain.length, 1);
      },
    );

    test('a completion with no open recovery is no_recovery', () async {
      final server = FakeServer();
      final p = await _createPool(server);
      final d = await _Person.make();

      final (status, j) = await _completeRecovery(p, d);

      expect(status, 409);
      expect(_code(j), 'no_recovery');
    });

    test('a completion before the wait is recovery_waiting when the clock does not advance', () async {
      final server = FakeServer()..advanceToCompletion = false;
      final p = await _createPool(server);
      final d = await _Person.make();
      final (started, sj) = await _startRecovery(p, d);
      expect(started, 201, reason: _code(sj));

      final (status, j) = await _completeRecovery(p, d);

      expect(status, 409);
      expect(_code(j), 'recovery_waiting');
      expect(j['error'], containsPair('completesAt', isA<int>()));
    });

    test('the chain page with no after reads from genesis', () async {
      final server = FakeServer();
      final p = await _createPool(server);

      final (status, j) = await _send(
        server,
        'GET',
        '/v1/pools/${p.id}/chain',
        token: p.owner.token,
      );

      expect(status, 200);
      final entries = j['entries']! as List<Object?>;
      expect(entries.length, 1);
      expect((entries.single! as _Json)['seq'], 0);
    });
  });

  group('offers held (SRV6-26)', () {
    test('a second post for a live offer id is offer_exists', () async {
      final server = FakeServer();
      final offerId = b64u(_bytes(16));
      final (first, _) = await _putOffer(server, offerId, b64u(_bytes(64)));
      expect(first, 201);

      final (status, j) = await _putOffer(server, offerId, b64u(_bytes(64)));

      expect(status, 409);
      expect(_code(j), 'offer_exists');
    });
  });
}
