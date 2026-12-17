import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';
import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';

/// Forwards every request to the server, but for the first one [lose]
/// matches, throws away the response after the server handled it: a
/// connection that drops on the way back.
class _LossyClient extends http.BaseClient {
  _LossyClient(this._inner);

  final http.Client _inner;
  bool Function(http.BaseRequest request)? lose;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final response = await _inner.send(request);
    final drop = lose;
    if (drop != null && drop(request)) {
      lose = null;
      await response.stream.drain<void>();
      throw http.ClientException('connection reset', request.url);
    }
    return response;
  }
}

bool _put(http.BaseRequest r, String suffix) =>
    r.method == 'PUT' && r.url.path.endsWith(suffix);

void main() {
  group('a folder admission retried', _folderRetryTests);

  group('a hosted join whose response is lost', () {
    late FakeServer server;
    late _LossyClient wire;
    late Env env;
    late TestDevice a;
    late TestDevice b;
    late JoinOffer offer;

    setUp(() async {
      server = FakeServer();
      wire = _LossyClient(server.client);
      env = Env(Uri.parse('https://sync.test'), wire);
      a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      b = await TestDevice.create(env, 'B');
      offer = await b.sync.openOffer(adapter: b.adapter);
    });

    Future<void> finish(OfferApproval approval) async {
      final (welcome, digits) = await admitOffer(
        a.sync,
        approval,
        b.sync,
        offer,
      );
      await b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    }

    test('completes when the answer is sent again', () async {
      final preview = await a.sync.readOffer(offer.qrText);
      wire.lose = (r) => _put(r, '/answer');
      await expectLater(
        a.sync.approveOffer(preview),
        throwsA(isA<http.ClientException>()),
      );
      await finish(await a.sync.approveOffer(preview));
    });

    test('completes when the reveal is sent again', () async {
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      wire.lose = (r) => _put(r, '/reveal');
      await expectLater(
        b.sync.waitForWelcome(offer),
        throwsA(isA<http.ClientException>()),
      );
      await finish(approval);
    });

    test('completes when the admission is sent again', () async {
      final approval = await a.sync.approveOffer(
        await a.sync.readOffer(offer.qrText),
      );
      final digits = await revealOffer(a.sync, approval, b.sync, offer);
      wire.lose = (r) =>
          _put(r, '/offers/${offer.offerId}') &&
          !r.url.path.contains('/v1/offers/');
      await expectLater(
        a.sync.admitDevice(approval),
        throwsA(isA<http.ClientException>()),
      );
      await a.sync.admitDevice(approval);
      final welcome = await b.sync.waitForWelcome(offer);
      await b.sync.acceptWelcome(welcome!, digits: digits, adapter: b.adapter);
      expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    });
  });

  test(
    'a folder admission that failed after its welcome completes on retry',
    () async {
      final store = _FailingFolder();
      final g = await folderGroup(1, folder: store);
      final joiner = folderDevice('joiner', 9);
      await joiner.open();
      final offer = await joiner.openOffer(
        adapter: MemoryAdapter(),
        folder: FolderMode(store: store, archive: MemoryFeedArchive()),
      );
      final approval = await g.owner.approveOffer(
        await g.owner.readOffer(offer.qrText),
      );
      final digits = await revealOffer(g.owner, approval, joiner, offer);

      // The welcome lands, then the segment carrying the admission fails.
      store.failSegmentsOf = g.owner.device.id;
      await expectLater(
        g.owner.admitDevice(approval),
        throwsA(isA<StateError>()),
      );
      expect(
        store.files.keys.where((k) => k.endsWith('${offer.offerId}.welcome')),
        hasLength(1),
      );

      await g.owner.admitDevice(approval);
      final welcome = await joiner.waitForWelcome(offer);
      await joiner.acceptWelcome(
        welcome!,
        digits: digits,
        adapter: MemoryAdapter(),
      );
      expect(joiner.pool!.poolId, g.owner.pool!.poolId);
    },
  );
}

void _folderRetryTests() {
  Future<
    ({
      FolderGroup g,
      Kodsync joiner,
      JoinOffer offer,
      OfferApproval approval,
      String digits,
    })
  >
  admitting(_FailingArchive archive, {int devices = 1}) async {
    final g = await folderGroup(devices, ownerArchive: archive);
    final joiner = folderDevice('joiner', 9);
    await joiner.open();
    final offer = await joiner.openOffer(
      adapter: MemoryAdapter(),
      folder: FolderMode(store: g.folder, archive: MemoryFeedArchive()),
    );
    final approval = await g.owner.approveOffer(
      await g.owner.readOffer(offer.qrText),
    );
    final digits = await revealOffer(g.owner, approval, joiner, offer);
    archive.failWhen = () =>
        g.folder.files.keys.any((k) => k.endsWith('${offer.offerId}.welcome'));
    await expectLater(
      g.owner.admitDevice(approval),
      throwsA(isA<StateError>()),
    );
    return (
      g: g,
      joiner: joiner,
      offer: offer,
      approval: approval,
      digits: digits,
    );
  }

  test(
    'an admission whose segment was never stored is appended on retry',
    () async {
      final r = await admitting(_FailingArchive());
      await r.g.owner.admitDevice(r.approval);
      final welcome = await r.joiner.waitForWelcome(r.offer);
      await r.joiner.acceptWelcome(
        welcome!,
        digits: r.digits,
        adapter: MemoryAdapter(),
      );
      expect(r.joiner.pool!.poolId, r.g.owner.pool!.poolId);
      // A further call finds the admission in the chain and writes nothing.
      final files = Map.of(r.g.folder.files);
      await r.g.owner.admitDevice(r.approval);
      expect(r.g.folder.files, files);
    },
  );

  test('a retry after another change took the seq refuses, and the new '
      'device must make a new offer', () async {
    final r = await admitting(_FailingArchive(), devices: 2);
    await r.g.devices[1].rotateDeviceKeys();
    await expectLater(
      r.g.owner.admitDevice(r.approval),
      throwsA(
        isA<KodsyncException>().having(
          (e) => e.message,
          'message',
          contains('new offer'),
        ),
      ),
    );
  });
}

/// A folder where one device's first segment write after a welcome lands
/// fails once.
class _FailingFolder extends MemoryFolderStore {
  String? failSegmentsOf;

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final device = failSegmentsOf;
    if (device != null &&
        path.startsWith('feeds/$device/') &&
        files.keys.any((k) => k.endsWith('.welcome'))) {
      failSegmentsOf = null;
      throw StateError('the provider refused the write');
    }
    return super.writeOnce(path, bytes);
  }
}

/// An archive whose next store fails once, after the welcome landed: the
/// segment then reaches neither the archive nor the folder.
class _FailingArchive extends MemoryFeedArchive {
  bool Function()? failWhen;

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) async {
    final when = failWhen;
    if (when != null && when()) {
      failWhen = null;
      throw StateError('the archive refused the write');
    }
    return super.store(deviceId, seq, raw);
  }
}
