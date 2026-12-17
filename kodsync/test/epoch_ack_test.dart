import 'dart:typed_data';
import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

final _server = Uri.parse('https://sync.test');

/// Forwards to the fake server and may rewrite a 200 JSON answer, so a test can
/// play a server that lies about one answer.
class _Edit extends http.BaseClient {
  _Edit(this.inner);

  final http.Client inner;
  FutureOr<Map<String, Object?>?> Function(
    http.BaseRequest r,
    Map<String, Object?> body,
  )?
  edit;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final resp = await inner.send(request);
    var bytes = await resp.stream.toBytes();
    final rewrite = edit;
    if (rewrite != null && resp.statusCode == 200 && bytes.isNotEmpty) {
      final decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<String, Object?>) {
        final out = await rewrite(request, decoded);
        if (out != null) bytes = utf8.encode(jsonEncode(out));
      }
    }
    final headers = {...resp.headers}..remove('content-length');
    return http.StreamedResponse(
      http.ByteStream.fromBytes(bytes),
      resp.statusCode,
      headers: headers,
      request: request,
    );
  }
}

/// The epoch keys a device keeps in its secret store, as they stand now.
Future<List<int>> _heldEpochs(TestDevice d, String poolId) async {
  // The pool key holds a pointer to the slot with the current body.
  String read(Uint8List? b) => utf8.decode(b!);
  final pointer = jsonDecode(
    read(await d.secrets.read('kodsync.notes.pool')),
  ) as Map<String, Object?>;
  final j = jsonDecode(
    read(await d.secrets.read('kodsync.notes.pool.${pointer['slot']}')),
  ) as Map<String, Object?>;
  final epochs = j['epochs']! as Map<String, Object?>;
  return [for (final e in epochs.keys) int.parse(e)]..sort();
}

/// Two devices on one pool, [a] and [b]. The server answers honestly until
/// [forgedFloor] is set, and then reports it as the pool's record floor.
class _Setup {
  late final FakeServer server;
  late final _Edit hook;
  late final TestDevice a;
  late final TestDevice b;
  late final String poolId;
  int? forgedFloor;

  FakePool get pool => server.pools[poolId]!;

  void lieAbout(int? floor) => forgedFloor = floor;

  static Future<_Setup> create() async {
    final s = _Setup();
    s.server = FakeServer();
    s.hook = _Edit(s.server.client);
    s.hook.edit = (r, body) {
      final floor = s.forgedFloor;
      if (floor != null &&
          r.method == 'GET' &&
          r.url.path == '/v1/pools/${s.poolId}') {
        return {...body, 'recordFloor': floor};
      }
      return null;
    };
    final env = Env(_server, s.hook);
    s.a = await TestDevice.create(env, 'A');
    await s.a.sync.createPool();
    s.poolId = s.a.sync.pool!.poolId;
    s.a.adapter.put('notes', 'n1', 'secret one', modifiedMs: 1);
    await s.a.sync.sync(s.a.adapter);
    s.b = await TestDevice.create(env, 'B');
    await s.b.joinThrough(s.a);
    await s.b.sync.sync(s.b.adapter);
    return s;
  }

  /// Makes a rotation due: [remover] removes a third device while the server
  /// refuses the rotation, so the next sync of [remover] runs it.
  Future<void> dueRotation(TestDevice remover) async {
    final c = await TestDevice.create(Env(_server, server.client), 'C');
    await c.joinThrough(remover);
    await removeWithRotationRefused(server, remover, c);
  }
}

void main() {
  test('honest acks drop the old key once the floor is proven', () async {
    final s = await _Setup.create();
    await s.dueRotation(s.a);
    expect((await s.a.sync.sync(s.a.adapter)).rotated, isTrue);
    await s.b.sync.sync(s.b.adapter);
    expect(s.pool.floor, 2);

    // B's floor read came before its ack, so the drop waits for the next sync.
    await s.b.sync.sync(s.b.adapter);
    expect(await _heldEpochs(s.b, s.poolId), [2]);
  });

  test('a record floor no ack proves is ignored and reported', () async {
    final s = await _Setup.create();
    s.lieAbout(99);
    final r = await s.b.sync.sync(s.b.adapter);
    expect(await _heldEpochs(s.b, s.poolId), [1]);
    expect(r.serverWarnings, contains('recordFloor'));
  });

  test(
    'a kit made under a floor below the held keys covers the held epochs',
    () async {
      final s = await _Setup.create();
      await s.dueRotation(s.a);
      await s.a.sync.sync(s.a.adapter);
      await s.b.sync.sync(s.b.adapter);
      await s.a.sync.sync(s.a.adapter);
      expect(s.pool.floor, 2);
      expect(await _heldEpochs(s.a, s.poolId), [2]);

      s.lieAbout(1);
      final kit = await s.a.sync.newRecoveryKit();
      await s.a.sync.confirmRecoveryKit();

      final c = await TestDevice.create(Env(_server, s.hook), 'D');
      await recoverPool(
        c.sync,
        poolId: s.poolId,
        words: kit.words.join(' '),
        adapter: c.adapter,
      );
      expect(await _heldEpochs(c, s.poolId), [2]);
    },
  );

  test('one active device without an ack keeps the old keys', () async {
    final s = await _Setup.create();
    await s.dueRotation(s.a);
    // A rotates and acks; B never syncs again, so the server holds no ack from B.
    await s.a.sync.sync(s.a.adapter);
    expect(s.pool.floor, 1);

    s.lieAbout(2);
    final r = await s.a.sync.sync(s.a.adapter);
    expect(await _heldEpochs(s.a, s.poolId), [1, 2]);
    expect(r.serverWarnings, contains('recordFloor'));
  });

  test('an incomplete own re-seal keeps the old keys', () async {
    final s = await _Setup.create();
    await s.dueRotation(s.a);
    // A rotates, but an edit waiting on a record under epoch 1 keeps its re-seal
    // pass from finishing, so it posts no ack. The server then claims the floor.
    s.a.adapter.put('notes', 'n1', 'edited while rotating', modifiedMs: 2);
    s.lieAbout(2);
    final r = await s.a.sync.sync(s.a.adapter);
    expect(s.pool.devices[s.a.sync.device.id]!.acked, 1);
    expect(await _heldEpochs(s.a, s.poolId), [1, 2]);
    expect(r.serverWarnings, contains('recordFloor'));

    // Once the pass completes and A acks, the honest floor drops the old key.
    s.lieAbout(null);
    await s.a.sync.sync(s.a.adapter);
    await s.b.sync.sync(s.b.adapter);
    await s.a.sync.sync(s.a.adapter);
    expect(await _heldEpochs(s.a, s.poolId), [2]);
  });
}
