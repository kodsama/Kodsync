import 'dart:async';
import 'dart:io';

import 'package:http/testing.dart';
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/rendezvous.dart' show kPresenceEndpointsMax;
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

/// One local network: what each device advertises, seen on loopback.
class _Lan implements LocalDiscovery {
  _Lan(this.adverts);

  final Map<String, int> adverts;

  @override
  Future<void> advertise(String name, int port) async => adverts[name] = port;

  @override
  Future<void> withdraw(String name) async => adverts.remove(name);

  @override
  Future<Map<String, List<String>>> browse(Duration wait) async => {
    for (final e in adverts.entries) e.key: ['127.0.0.1:${e.value}'],
  };
}

FolderMode _peerFolder() {
  final dir = Directory.systemTemp.createTempSync('kodsync-lan-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return FolderMode(
    store: DirectoryStore(dir.path),
    archive: MemoryFeedArchive(),
  );
}

/// A local network where anyone can advertise under any name. Every name it
/// lists is answered with endpoints nothing listens on, as an attacker would
/// answer for a member's name.
class _ForgedLan implements LocalDiscovery {
  final Set<String> names = {};

  @override
  Future<void> advertise(String name, int port) async => names.add(name);

  @override
  Future<void> withdraw(String name) async => names.remove(name);

  @override
  Future<Map<String, List<String>>> browse(Duration wait) async => {
    for (final n in names)
      n: [
        for (var port = 1; port <= kPresenceEndpointsMax; port++)
          '127.0.0.1:$port',
      ],
  };
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  // No server answers: the devices meet on the local network or not at all.
  final env = Env(
    Uri.parse('https://sync.test'),
    MockClient((_) async => throw const SocketException('no route to host')),
  );
  late Map<String, int> adverts;
  late TestDevice a;

  setUp(() async {
    adverts = {};
    a = await TestDevice.create(
      env,
      'A',
      deviceFolder: _peerFolder(),
      localDiscovery: _Lan(adverts),
    );
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
  });

  Future<TestDevice> device(String name, {bool lan = true}) =>
      TestDevice.create(
        env,
        name,
        deviceFolder: _peerFolder(),
        peerHosts: const ['127.0.0.1'],
        localDiscovery: lan ? _Lan(adverts) : null,
      );

  /// The QR text with an address that answers nothing in place of the ones it
  /// names, as when none of them is on the member's network.
  String noEndpoints(String qr) {
    var first = true;
    return qr.replaceAllMapped(RegExp('&e=[^&]*'), (_) {
      if (!first) return '';
      first = false;
      return '&e=${Uri.encodeQueryComponent('127.0.0.1:1')}';
    });
  }

  test('a member finds a new device the QR gives no address for on the '
      'local network, and the advert ends with the join', () async {
    final b = await device('B');
    final qr = Completer<String>();
    final joined = b.sync.joinPool(
      adapter: b.adapter,
      viaServer: false,
      showQr: qr.complete,
      confirmDigits: (_) => true,
    );
    final text = await qr.future;
    expect(adverts, hasLength(1));
    expect(
      adverts.keys.single,
      isNot(contains(b.sync.device.id)),
      reason: 'the name links to nothing an observer knows',
    );
    expect(
      await a.sync.addDevice(noEndpoints(text), confirmDigits: (_) => true),
      isTrue,
    );
    expect(await joined, isNotNull);
    expect(b.sync.pool!.poolId, a.sync.pool!.poolId);
    expect(adverts, isEmpty);
  });

  test('without discovery that offer cannot be reached', () async {
    final b = await device('B', lan: false);
    final offer = await b.sync.openOffer(adapter: b.adapter, viaServer: false);
    await expectLater(
      a.sync.readOffer(noEndpoints(offer.qrText)),
      throwsA(isA<DeviceUnreachableException>()),
    );
    await b.sync.cancelOffer(offer);
  });

  test('members sync on the local network after one moved to a port the '
      'other does not know', () async {
    final b = await device('B');
    await pairDevices(a, b);
    // A port no member remembers, and no server to post it.
    final served = await b.sync.servePeers(
      adapter: b.adapter,
      host: '127.0.0.1',
      port: 0,
    );
    expect(adverts, hasLength(1));
    b.adapter.put('notes', 'n1', 'over the LAN', modifiedMs: 1);
    await b.sync.sync(b.adapter);

    final report = await a.sync.sync(a.adapter);
    expect(report.peers.single.error, isNull);
    expect(a.adapter.text('notes', 'n1'), 'over the LAN');

    await served.close();
    await Future<void>.delayed(Duration.zero);
    expect(adverts, isEmpty);
  });

  test('a member is reached at its presence address when forged local '
      'adverts fill the dial cap under its name', () async {
    final forged = _ForgedLan();
    final owner = await TestDevice.create(
      env,
      'A',
      deviceFolder: _peerFolder(),
      localDiscovery: forged,
    );
    await owner.sync.createPool(routes: const [PoolRoute.peers()]);
    final c = await TestDevice.create(
      env,
      'C',
      deviceFolder: _peerFolder(),
      peerHosts: const ['127.0.0.1'],
      localDiscovery: forged,
    );
    await pairDevices(owner, c);
    final served = await c.sync.servePeers(
      adapter: c.adapter,
      host: '127.0.0.1',
    );
    try {
      await c.sync.sync(c.adapter);
      final report = await owner.sync.sync(owner.adapter);
      expect(report.peers.single.error, isNull);
      expect(report.peers.single.report, isNotNull);
    } finally {
      await served.close();
    }
  });
}
