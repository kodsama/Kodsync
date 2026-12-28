import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/tls/relay.dart';
import 'package:test/test.dart';

import 'tls/support/tls_support.dart';

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  test(
    'a relay on loopback is not dialed unless the caller allows it',
    () async {
      final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(server.close);
      var connected = false;
      server.listen((socket) {
        connected = true;
        socket.destroy();
      });
      await expectLater(
        dialRelay(
          Uri(scheme: 'https', host: '127.0.0.1', port: server.port),
          Uint8List(32),
          timeout: const Duration(seconds: 1),
        ),
        throwsA(isA<PeerException>()),
      );
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(connected, isFalse);
    },
  );

  test('a relay whose TLS handshake trickles bytes is cut off at its budget', () async {
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(server.close);
    // A record header promising 16 KiB, then one byte every 200 ms. Each byte
    // comes within the timeout, so only the bring-up's total can end the wait.
    unawaited(() async {
      final client = await server.first;
      // The dialer resets the socket when it gives up: that is the cut.
      unawaited(client.done.then<void>((_) {}, onError: (Object _) {}));
      try {
        client.add([0x16, 0x03, 0x03, 0x40, 0x00]);
        for (var i = 0; i < 150; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 200));
          client.add([0]);
        }
      } on Object {
        // The dialer gave up and closed the socket.
      } finally {
        client.destroy();
      }
    }());
    final watch = Stopwatch()..start();
    await expectLater(
      dialRelay(
        Uri(scheme: 'https', host: '127.0.0.1', port: server.port),
        Uint8List(32),
        timeout: const Duration(seconds: 1),
        allowLoopback: true,
      ),
      throwsA(isA<PeerException>()),
    );
    // The trickle runs 30 s; the bound leaves room for a loaded machine.
    expect(watch.elapsed, lessThan(const Duration(seconds: 15)));
  }, skip: openSslSkip);
}
