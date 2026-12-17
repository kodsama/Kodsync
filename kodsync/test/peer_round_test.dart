import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/rendezvous.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'package:kodsync/testing.dart';

import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerTesting;

import 'support/admit.dart';

PresenceRound _round(Map<String, List<String>> peers) =>
    PresenceRound(observed: null, peers: peers, dropped: const []);

/// A port nothing listens on: bound, then released.
Future<int> _deadPort() async {
  final l = await listenPeer('127.0.0.1', 0);
  final port = l.port;
  await l.close();
  return port;
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  late Kodsync a;
  late Kodsync b;
  late MemoryAdapter adA;
  late MemoryAdapter adB;

  setUp(() async {
    final folder = MemoryFolderStore();
    a = folderDevice('AAAAAAAAAAAAAAAAAAAAAA', 1);
    await a.open();
    await a.createPool(
      mode: PoolMode.folder,
      folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
    );
    b = folderDevice('BAAAAAAAAAAAAAAAAAAAAA', 2);
    await b.open();
    adA = MemoryAdapter();
    adB = MemoryAdapter();
    final offer = await b.openOffer(
      adapter: adB,
      folder: FolderMode(store: folder, archive: MemoryFeedArchive()),
    );
    final approval = await a.approveOffer(await a.readOffer(offer.qrText));
    final (incoming, _) = await admitOffer(a, approval, b, offer);
    await b.acceptWelcome(incoming!, digits: incoming.digits, adapter: adB);
    await a.sync(adA);
  });

  group('a peer round', () {
    test('dials the peer its presence names; the record arrives', () async {
      adA.put('notes', 'n1', 'hello', modifiedMs: 1);
      await a.sync(adA);
      final listener = await listenPeer('127.0.0.1', 0);
      try {
        final endpoint = '127.0.0.1:${listener.port}';
        final accepted = listener.connections.first.then(
          (c) => b.acceptPeer(c, adB, endpoint: endpoint),
        );
        final outcomes = await a.dialPeers(
          _round({
            b.device.id: [endpoint],
          }),
          adA,
          ownEndpoint: '127.0.0.1:0',
        );
        final served = await accepted;
        expect(outcomes.single.error, isNull);
        expect(outcomes.single.report!.applied, 0);
        expect(served.applied, 1);
        expect(adB.text('notes', 'n1'), 'hello');
      } finally {
        await listener.close();
      }
    });

    test(
      'a peer no endpoint reaches is reported and the round goes on',
      () async {
        adA.put('notes', 'n1', 'hello', modifiedMs: 1);
        await a.sync(adA);
        final listener = await listenPeer('127.0.0.1', 0);
        try {
          final endpoint = '127.0.0.1:${listener.port}';
          final accepted = listener.connections.first.then(
            (c) => b.acceptPeer(c, adB, endpoint: endpoint),
          );
          final outcomes = await a.dialPeers(
            _round({
              '0-unreachable': ['127.0.0.1:${await _deadPort()}'],
              b.device.id: [endpoint],
            }),
            adA,
            ownEndpoint: '127.0.0.1:0',
          );
          await accepted;
          final lost = outcomes.firstWhere(
            (o) => o.deviceId == '0-unreachable',
          );
          final got = outcomes.firstWhere((o) => o.deviceId == b.device.id);
          expect(lost.error, isNotNull);
          expect(lost.report, isNull);
          expect(got.report!.applied, 0);
          expect(adB.text('notes', 'n1'), 'hello');
        } finally {
          await listener.close();
        }
      },
    );

    test('dials at most the cap, in device id order', () async {
      final outcomes = await a.dialPeers(
        _round({
          '0-first': ['127.0.0.1:${await _deadPort()}'],
          '1-second': ['127.0.0.1:${await _deadPort()}'],
        }),
        adA,
        ownEndpoint: '127.0.0.1:0',
        cap: 1,
      );
      expect(outcomes.map((o) => o.deviceId), ['0-first']);
    });

    test('an endpoint without a port is reported, not dialed', () async {
      final outcomes = await a.dialPeers(
        _round({
          '0-bad': ['no-port'],
        }),
        adA,
        ownEndpoint: '127.0.0.1:0',
      );
      expect(outcomes.single.error, isA<PeerException>());
    });
  });
}
