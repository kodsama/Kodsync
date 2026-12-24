import 'dart:async';
import 'dart:io';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/memory_feed_archive.dart';
import 'support/scenarios.dart';
import 'tls/support/tls_support.dart';

late PeerServer _serve;
final List<Socket> _dialed = [];

Future<Socket> _dial() async {
  final socket = await Socket.connect(
    '127.0.0.1',
    int.parse(_serve.endpoint.split(':').last),
  );
  _dialed.add(socket);
  return socket;
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  setUp(() async {
    final fake = FakeServer();
    final env = Env(Uri.parse('https://sync.test'), fake.client);
    final dir = Directory.systemTemp.createTempSync('kodsync-source-cap-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final a = await TestDevice.create(
      env,
      'A',
      deviceFolder: FolderMode(
        store: DirectoryStore(dir.path),
        archive: MemoryFeedArchive(),
      ),
    );
    await a.sync.createPool(routes: const [PoolRoute.peers()]);
    _serve = await a.sync.servePeers(adapter: a.adapter, host: '127.0.0.1');
    addTearDown(() async {
      for (final s in _dialed) {
        s.destroy();
      }
      _dialed.clear();
      await _serve.close();
    });
  });

  test('one source address holds two silent dialers, not a third', () async {
    // Every loopback dialer shares one source address, as a LAN host would.
    // A silent dialer is closed when its first-flight window ends, so the
    // refused third is checked against a window well inside that one.
    final first = await _dial();
    final second = await _dial();
    final third = await _dial();
    await expectLater(
      third.drain<void>().timeout(const Duration(milliseconds: 400)),
      completes,
      reason: 'the third connection from one address was closed at once',
    );
    for (final held in [first, second]) {
      await expectLater(
        held.drain<void>().timeout(const Duration(milliseconds: 200)),
        throwsA(isA<TimeoutException>()),
        reason: 'the first two stay open until their window ends',
      );
    }
  });
}
