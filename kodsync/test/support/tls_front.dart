import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/tls_session.dart';

import '../tls/support/tls_support.dart';

/// Ends TLS for a plain loopback server, as the bundled proxy does for the
/// sync server: the library speaks https only, so a test server behind this
/// front is reached at [url] and trusted through [anchors].
final class TlsFront {
  TlsFront._(this._server, this._identity, this.anchors);

  final ServerSocket _server;
  final TlsIdentity _identity;
  final Set<Socket> _open = {};
  final Map<int, int> _clientPorts = {};

  /// The front's certificate, for `SyncConfig.trustAnchorsPem` or a client's
  /// `anchorsPem`.
  final List<String> anchors;

  int get port => _server.port;

  /// The client's source port for a connection the backend sees coming from
  /// [frontPort], the front's own outbound port: a rendezvous answers with
  /// the port the client posted from, which the front would otherwise hide.
  int sourcePortOf(int frontPort) => _clientPorts[frontPort] ?? frontPort;

  /// `https://localhost:<port>`: the certificate names localhost.
  Uri get url => Uri.parse('https://localhost:$port');

  /// Forwards each connection to [target] on 127.0.0.1. Listens on [port], or
  /// on any free port when it is 0.
  static Future<TlsFront> start(int target, {int port = 0}) async {
    loadOpenSsl();
    final identity = TlsIdentity.fromSeed(
      seedOf(0x5f),
      commonName: 'localhost',
    );
    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
    final front = TlsFront._(server, identity, [certificatePemOf(identity)]);
    server.listen((raw) => front._serve(raw, target));
    return front;
  }

  Future<void> _serve(Socket raw, int target) async {
    _open.add(raw);
    Socket? plain;
    int? via;
    try {
      final tls = await TlsSession.accept(
        socketChannel(raw),
        identity: _identity,
        timeout: const Duration(seconds: 10),
      );
      plain = await Socket.connect(InternetAddress.loopbackIPv4, target);
      _open.add(plain);
      via = plain.port;
      _clientPorts[via] = raw.remotePort;
      // One TLS write at a time: the next chunk waits for the last to flush.
      late final StreamSubscription<Uint8List> back;
      back = plain.listen(
        (bytes) async {
          back.pause();
          try {
            await tls.write(Uint8List.fromList(bytes));
          } on Object {
            raw.destroy();
          }
          back.resume();
        },
        onDone: () => tls.close(),
        onError: (_) => raw.destroy(),
      );
      while (true) {
        final bytes = await tls.readSome(const Duration(minutes: 10));
        if (bytes == null) break;
        plain.add(bytes);
      }
      await back.cancel();
    } on Object {
      // A client that went away mid-stream ends its own connection only.
    } finally {
      plain?.destroy();
      raw.destroy();
      _open
        ..remove(plain)
        ..remove(raw);
      _clientPorts.remove(via);
    }
  }

  Future<void> close() async {
    await _server.close();
    for (final s in _open.toList()) {
      s.destroy();
    }
    _identity.close();
  }
}
