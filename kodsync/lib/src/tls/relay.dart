import 'dart:math';
import 'dart:typed_data';

import '../codec.dart';
import '../peer_session.dart';
import 'https_client.dart';
import 'websocket.dart';

/// How long a relay listen waits for a dialer. The server ends an idle listen
/// itself; a listener that sees the end opens another at once.
const Duration kRelayPairWait = Duration(hours: 1);

/// The relay path of [token] for a `listen` or a `dial`. The server pairs the
/// two sockets and forwards their bytes unread.
String _relayPath(Uint8List token, String role) =>
    '/v1/relay/${b64u(token)}?role=$role';

/// The relay's byte stream over TLS to [server]: the peer's own TLS session
/// runs inside it, so the server forwards ciphertext only. The TCP, TLS and
/// upgrade share one budget of [timeout] in all, so a server that trickles its
/// bytes cannot hold the bring-up, which runs under the sync lane. Once the
/// upgrade is done the stream may run for [afterUpgrade] more.
Future<WebSocketChannel> _openRelay(
  Uri server,
  Uint8List token,
  String role, {
  required Duration afterUpgrade,
  List<String>? anchorsPem,
  required Duration timeout,
  required bool allowLoopback,
}) async {
  final tcp = await openProfileTcp(
    server,
    timeout: timeout,
    allowLoopback: allowLoopback,
  );
  final bounded = DeadlineChannel(tcp, timeout);
  final transport = await secureProfileChannel(
    server,
    bounded,
    anchorsPem: anchorsPem,
    timeout: timeout,
  );
  final socket = await WebSocketChannel.connect(
    transport,
    host: hostHeader(server),
    path: _relayPath(token, role),
    timeout: timeout,
  );
  bounded.reset(afterUpgrade);
  return socket;
}

/// Dials the peer that listens on [token] at the relay of [server]. The relay
/// pairs it with that listener; the peer's TLS session starts on the channel.
Future<PeerChannel> dialRelay(
  Uri server,
  Uint8List token, {
  List<String>? anchorsPem,
  Duration timeout = kPeerTimeout,
  bool allowLoopback = false,
}) => _openRelay(
  server,
  token,
  'dial',
  afterUpgrade: kPeerConnectionMax,
  anchorsPem: anchorsPem,
  timeout: timeout,
  allowLoopback: allowLoopback,
);

/// Waits on the relay of [server] for a dialer that names [token]. The channel
/// has no bytes until a dialer pairs; await [RelayListenChannel.awaitPairing]
/// before use.
Future<RelayListenChannel> listenRelay(
  Uri server,
  Uint8List token, {
  List<String>? anchorsPem,
  Duration timeout = kPeerTimeout,
  bool allowLoopback = false,
}) async => RelayListenChannel(
  await _openRelay(
    server,
    token,
    'listen',
    afterUpgrade: kRelayPairWait + kPeerConnectionMax,
    anchorsPem: anchorsPem,
    timeout: timeout,
    allowLoopback: allowLoopback,
  ),
);

/// A relay listener's channel, before and after its dialer pairs.
class RelayListenChannel implements PeerChannel {
  RelayListenChannel(this._socket);

  final WebSocketChannel _socket;

  /// A byte the wait read ahead, handed to the first [read] after it.
  Uint8List _head = Uint8List(0);

  /// Completes when a dialer pairs with this listener: its first byte is the
  /// start of the peer's TLS handshake.
  Future<void> awaitPairing() async {
    _head = await _socket.read(1, kRelayPairWait);
  }

  @override
  Future<void> write(Uint8List bytes) => _socket.write(bytes);

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    if (_head.isEmpty) return _socket.read(count, timeout);
    final head = _head;
    final take = min(count, head.length);
    _head = Uint8List.sublistView(head, take);
    if (take == count) return Uint8List.sublistView(head, 0, take);
    return cat([
      Uint8List.sublistView(head, 0, take),
      await _socket.read(count - take, timeout),
    ]);
  }

  @override
  Future<void> close() => _socket.close();
}
