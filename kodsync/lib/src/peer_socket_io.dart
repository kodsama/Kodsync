import 'dart:async';
import 'dart:collection';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'errors.dart';
import 'peer_session.dart';

/// A [PeerChannel] over a TCP socket.
class StreamPeerChannel implements PeerChannel {
  StreamPeerChannel({
    required Stream<List<int>> input,
    required this._send,
    required this._closeOutput,
  }) : _chunks = StreamIterator(input);

  final StreamIterator<List<int>> _chunks;
  final Future<void> Function(Uint8List bytes) _send;
  final Future<void> Function() _closeOutput;

  /// Received chunks not yet read. The first one is read from [_offset].
  /// Chunks are queued, not joined, so a read costs its own bytes however
  /// the socket split them.
  final Queue<List<int>> _queue = Queue<List<int>>();
  int _offset = 0;
  int _available = 0;

  @override
  Future<void> write(Uint8List bytes) => _send(bytes);

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    await _fill(count, timeout);
    final out = Uint8List(count);
    var filled = 0;
    while (filled < count) {
      final head = _queue.first;
      final take = min(head.length - _offset, count - filled);
      out.setRange(filled, filled + take, head, _offset);
      filled += take;
      _offset += take;
      if (_offset == head.length) {
        _queue.removeFirst();
        _offset = 0;
      }
    }
    _available -= count;
    return out;
  }

  Future<void> _fill(int count, Duration timeout) async {
    while (_available < count) {
      final bool more;
      try {
        more = await _chunks.moveNext().timeout(timeout);
      } on TimeoutException {
        throw const PeerException('peer timed out');
      }
      if (!more) throw const PeerException('peer closed the connection');
      final current = _chunks.current;
      if (current.isEmpty) continue;
      _queue.add(current);
      _available += current.length;
    }
  }

  @override
  Future<void> close() async {
    await _chunks.cancel();
    await _closeOutput();
  }
}

/// A [PeerChannel] over a connected socket. A close waits for queued bytes to
/// leave, and a peer that stopped reading holds it forever; a close with a write
/// still pending throws instead. Either way the socket is destroyed.
StreamPeerChannel socketChannel(Socket socket) => StreamPeerChannel(
  input: socket,
  send: (bytes) async {
    socket.add(bytes);
    await socket.flush();
  },
  closeOutput: () async {
    try {
      await socket.close().timeout(kCloseWait);
    } on Object {
      socket.destroy();
    }
  },
);

/// Connects to a peer at [host] and [port]. A host that names no peer address
/// is refused before any packet is sent.
Future<PeerChannel> dialPeer(
  String host,
  int port, {
  Duration timeout = kPeerTimeout,
}) async {
  _requireDialable(host);
  final connect = Socket.connect(host, port);
  final socket = await connect.timeout(
    timeout,
    onTimeout: () {
      // The connect keeps running after the deadline. Its socket has no other
      // owner, so it is destroyed here when it lands.
      connect.then((late) => late.destroy(), onError: (_) {});
      throw const PeerException('connect timed out');
    },
  );
  return socketChannel(socket);
}

/// Accepts peers on one TCP port.
class PeerListener {
  PeerListener._(this._server);

  final ServerSocket _server;

  int get port => _server.port;

  Stream<PeerChannel> get connections => _server.map(socketChannel);

  Future<void> close() => _server.close();
}

/// Listens on [host] and [port]. Port 0 picks a free port. With no [host],
/// on every interface: IPv6 and IPv4 on one socket, or IPv4 alone where the
/// system has no IPv6.
Future<PeerListener> listenPeer(String? host, int port) async {
  if (host != null) return PeerListener._(await ServerSocket.bind(host, port));
  try {
    return PeerListener._(
      await ServerSocket.bind(InternetAddress.anyIPv6, port),
    );
    // Unreachable: the bind fails only on a host with IPv6 disabled, and test
    // hosts have it.
    // coverage:ignore-start
  } on SocketException {
    return PeerListener._(
      await ServerSocket.bind(InternetAddress.anyIPv4, port),
    );
    // coverage:ignore-end
  }
}

/// The addresses of this device that another device on one of its networks
/// can dial, IPv4 first: each interface address that routes to a peer.
/// Loopback, link-local and multicast addresses are left out.
Future<List<String>> localPeerHosts() async {
  final v4 = <String>[];
  final v6 = <String>[];
  for (final interface in await NetworkInterface.list()) {
    for (final address in interface.addresses) {
      if (address.isLoopback || !_routesToPeer(address)) continue;
      (address.type == InternetAddressType.IPv4 ? v4 : v6).add(address.address);
    }
  }
  return [...v4, ...v6];
}

/// Opens a TCP connection from [sourcePort] to [host] and [port]. A punch uses
/// it: both sides connect from the port their presence names, so each SYN
/// opens the other side's NAT mapping for the simultaneous open.
Future<PeerChannel> dialPeerFrom(
  String host,
  int port,
  int sourcePort, {
  Duration timeout = kPunchAttemptTimeout,
}) async {
  _requireDialable(host);
  final socket = await Socket.connect(
    host,
    port,
    sourcePort: sourcePort,
    timeout: timeout,
  );
  return socketChannel(socket);
}

/// Whether a punch may target [host]: an IP address that routes to a peer.
/// Unspecified, loopback, link-local and multicast addresses do not.
bool isPunchTarget(String host) {
  final address = _literal(host);
  return address != null && !address.isLoopback && _routesToPeer(address);
}

/// Refuses an IP literal that names no peer address. Loopback is not refused:
/// it reaches only this device, and same-device peers depend on it.
void _requireDialable(String host) {
  final address = _literal(host);
  if (address != null && !_routesToPeer(address)) {
    throw PeerException('not a peer address: $host');
  }
}

bool _routesToPeer(InternetAddress address) =>
    !address.isLinkLocal &&
    !address.isMulticast &&
    address.rawAddress.any((b) => b != 0);

/// The address [host] names, with an IPv4-mapped IPv6 form read as the IPv4
/// address inside it. Null when [host] is not an IP literal.
InternetAddress? _literal(String host) {
  final address = InternetAddress.tryParse(host);
  if (address == null || address.type != InternetAddressType.IPv6) {
    return address;
  }
  final raw = address.rawAddress;
  final mapped =
      raw[10] == 0xff &&
      raw[11] == 0xff &&
      raw.sublist(0, 10).every((b) => b == 0);
  return mapped
      ? InternetAddress.fromRawAddress(Uint8List.sublistView(raw, 12))
      : address;
}
