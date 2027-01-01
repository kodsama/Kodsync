import 'dart:async';
import 'dart:collection';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'codec.dart';
import 'errors.dart';
import 'peer_session.dart';

/// The bucket a socket from [address] counts against while its handshake runs.
/// An IPv6 source counts by its /64, since a host holds a whole prefix and a
/// per-address cap would stop nothing. An IPv4-mapped IPv6 address counts as
/// the IPv4 address it carries, so it cannot sidestep the IPv4 bucket.
String inboundBucket(String address) {
  final parsed = InternetAddress.tryParse(address);
  if (parsed == null || parsed.type == InternetAddressType.IPv4) {
    return address;
  }
  final raw = parsed.rawAddress;
  final mapped =
      raw.sublist(0, 10).every((b) => b == 0) &&
      raw[10] == 0xff &&
      raw[11] == 0xff;
  if (mapped) return InternetAddress.fromRawAddress(raw.sublist(12)).address;
  final prefix = raw
      .sublist(0, 8)
      .map((b) => b.toRadixString(16).padLeft(2, '0'));
  return 'ipv6:${prefix.join()}';
}

/// A [PeerChannel] over a TCP socket.
class StreamPeerChannel implements PeerChannel {
  StreamPeerChannel({
    required Stream<List<int>> input,
    required this._send,
    required this._closeOutput,
    this.remoteAddress,
  }) : _chunks = StreamIterator(input);

  /// The address the peer connected from, when the socket has one.
  final String? remoteAddress;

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
  Future<void> write(Uint8List bytes) async {
    try {
      await _send(bytes);
    } on SocketException catch (e) {
      throw _socketFailed(e);
    } on OSError catch (e) {
      throw _socketFailed(e);
    } on StateError catch (e) {
      // A write after close: the socket's sink refuses bytes once it is closed.
      throw _socketFailed(e);
    }
  }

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

  /// Waits for [count] bytes within [timeout] in all, not per chunk: a peer
  /// that sends a byte at a time, each within the timeout, would otherwise hold
  /// the read until the connection's budget ran out.
  Future<void> _fill(int count, Duration timeout) async {
    final watch = Stopwatch()..start();
    while (_available < count) {
      final bool more;
      try {
        more = await _chunks.moveNext().timeout(timeLeft(watch, timeout));
      } on TimeoutException {
        throw const PeerUnreachableException('peer timed out');
      } on SocketException catch (e) {
        throw _socketFailed(e);
      } on OSError catch (e) {
        throw _socketFailed(e);
      }
      if (!more) {
        throw const PeerUnreachableException('peer closed the connection');
      }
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

/// A socket failure as a peer session sees it: a [PeerException], so the
/// session closes and the caller meets one error type for a peer.
PeerUnreachableException _socketFailed(Object error) =>
    PeerUnreachableException('the socket failed: $error');

/// A [PeerChannel] over a connected socket. A close waits up to [kCloseWait]
/// for queued bytes to leave, since a peer that stopped reading would hold it
/// forever. A close that waits too long, or fails, destroys the socket and
/// throws nothing.
StreamPeerChannel socketChannel(Socket socket) => StreamPeerChannel(
  input: socket,
  remoteAddress: socket.remoteAddress.address,
  send: (bytes) async {
    socket.add(bytes);
    // A peer that stopped reading, or closed while bytes were queued, leaves
    // the flush pending for good; the sender would wait with it.
    try {
      await socket.flush().timeout(kPeerTimeout);
    } on TimeoutException {
      socket.destroy();
      throw const PeerUnreachableException('the peer stopped reading');
    }
  },
  closeOutput: () async {
    try {
      await socket.close().timeout(kCloseWait);
    } on Object {
      // Destroyed below with the rest.
    }
    // close() ends the write side only. When the peer has closed first, the
    // descriptor then stays held for good, in state CLOSED.
    socket.destroy();
  },
);

/// Connects to a peer at [host] and [port]. A host that names no peer address
/// is refused before any packet is sent. With no [allowLoopback], a host that
/// resolves to a loopback address is refused too: a peer's endpoint that
/// another member supplied must not make this device probe its own machine.
Future<PeerChannel> dialPeer(
  String host,
  int port, {
  Duration timeout = kPeerTimeout,
  bool allowLoopback = false,
  @visibleForTesting Lookup? lookup,
}) async {
  final socket = await _connectAny(
    await _dialable(
      host,
      allowLoopback: allowLoopback,
      timeout: timeout,
      lookup: lookup,
    ),
    (address) {
      final connect = Socket.connect(address, port);
      return connect.timeout(
        timeout,
        onTimeout: () {
          // The connect keeps running after the deadline. Its socket has no
          // other owner, so it is destroyed here when it lands.
          connect.then((late) => late.destroy(), onError: (_) {});
          throw const PeerUnreachableException('connect timed out');
        },
      );
    },
  );
  return socketChannel(socket);
}

/// The first of [addresses] that [connect] reaches, in order, as a resolver
/// lists IPv6 and IPv4 forms of one name. Throws the last failure.
Future<Socket> _connectAny(
  List<InternetAddress> addresses,
  Future<Socket> Function(InternetAddress) connect,
) async {
  Object? failure;
  StackTrace? stack;
  for (final address in addresses) {
    try {
      return await connect(address);
    } on Object catch (e, st) {
      failure = e;
      stack = st;
    }
  }
  Error.throwWithStackTrace(failure!, stack!);
}

/// Accepts peers on one TCP port.
class PeerListener {
  PeerListener._(ServerSocket server)
    : port = server.port,
      connections = server.map(socketChannel),
      _closeFn = (() => server.close().then((_) {}));

  /// A listener over [connections] that stands in for a socket, for a test of
  /// what the server does when its listening fails.
  @visibleForTesting
  PeerListener.fake({
    required this.port,
    required this.connections,
    required Future<void> Function() close,
  }) : _closeFn = close;

  final int port;
  final Stream<PeerChannel> connections;
  final Future<void> Function() _closeFn;

  Future<void> close() => _closeFn();
}

/// Opens a listening socket on an address and port, as [ServerSocket.bind]
/// does. [listenPeer] takes one so a test can fail the IPv6 bind.
/// Resolves a host name to its addresses, as [InternetAddress.lookup] does.
typedef Lookup = Future<List<InternetAddress>> Function(String host);

typedef ServerBind = Future<ServerSocket> Function(Object address, int port);

/// Opens a [PeerListener] on [host] and [port], as [listenPeer] does.
typedef ListenPeer = Future<PeerListener> Function(String? host, int port);

/// Listens on [host] and [port]. Port 0 picks a free port. With no [host],
/// on every interface: IPv6 and IPv4 on one socket, or IPv4 alone where the
/// system has no IPv6.
Future<PeerListener> listenPeer(
  String? host,
  int port, {
  ServerBind bind = ServerSocket.bind,
}) async {
  if (host != null) return PeerListener._(await bind(host, port));
  try {
    return PeerListener._(await bind(InternetAddress.anyIPv6, port));
  } on SocketException {
    // Some hosts have IPv6 off, and the IPv4 bind serves them. A taken port
    // fails this bind too, and the IPv4 bind then reports it.
    return PeerListener._(await bind(InternetAddress.anyIPv4, port));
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
  bool allowLoopback = false,
}) async {
  final socket = await _connectAny(
    await _dialable(host, allowLoopback: allowLoopback, timeout: timeout),
    (address) =>
        Socket.connect(address, port, sourcePort: sourcePort, timeout: timeout),
  );
  return socketChannel(socket);
}

/// Whether a punch may target [host]: an IP address that routes to a peer.
/// Unspecified, loopback, link-local and multicast addresses do not.
bool isPunchTarget(String host) {
  final address = InternetAddress.tryParse(host);
  if (address == null) return false;
  final judged = _judged(address);
  return !judged.isLoopback && _routesToPeer(judged);
}

/// The addresses to connect to for [host], refused when one names no peer
/// address. A name, or an IPv4 form such as `0xa9.0xfe.0xa9.0xfe` that the
/// parser does not take as a literal, is resolved first and each address it
/// gives is checked, so none reaches a link-local or multicast address.
/// Loopback is refused only with [allowLoopback] false, and it is judged after
/// the name is resolved, so a name that resolves to loopback is refused too.
Future<List<InternetAddress>> _dialable(
  String host, {
  bool allowLoopback = false,
  required Duration timeout,
  Lookup? lookup,
}) async {
  final literal = InternetAddress.tryParse(host);
  final List<InternetAddress> found;
  try {
    // A resolver that never answers would hold the dial past its own timeout,
    // so the lookup is bounded by the same time the connect is.
    found = literal != null
        ? [literal]
        : await (lookup ?? InternetAddress.lookup)(host).timeout(timeout);
  } on SocketException {
    throw PeerUnreachableException('no address for ${shown(host)}');
  } on TimeoutException {
    throw PeerUnreachableException('no address for ${shown(host)}');
  }
  if (found.isEmpty || !found.every((a) => _routesToPeer(_judged(a)))) {
    throw PeerException('not a peer address: ${shown(host)}');
  }
  if (!allowLoopback && found.any((a) => _judged(a).isLoopback)) {
    throw PeerException(
      'loopback is not a peer address for this device: $host',
    );
  }
  return [for (final a in found) _dialTarget(a)];
}

bool _routesToPeer(InternetAddress address) =>
    !address.isLinkLocal &&
    !address.isMulticast &&
    address.rawAddress.any((b) => b != 0);

/// The address an IPv6 form that carries an IPv4 address is judged by: the
/// IPv4 address inside it, so each refusal that applies to IPv4 applies to it
/// too. Any other address is judged as it is.
InternetAddress _judged(InternetAddress address) {
  if (address.type != InternetAddressType.IPv6 || address.isLoopback) {
    return address;
  }
  final raw = address.rawAddress;
  return _isMapped(raw) || _isNat64(raw) || _isCompatible(raw)
      ? _carried(raw)
      : address;
}

/// The address a connection is made to. An IPv4-mapped address is dialed as
/// the IPv4 address it names. A NAT64 or IPv4-compatible address is dialed as
/// written: a NAT64 network resolves names to those forms and has no IPv4 route.
InternetAddress _dialTarget(InternetAddress address) =>
    address.type == InternetAddressType.IPv6 && _isMapped(address.rawAddress)
    ? _carried(address.rawAddress)
    : address;

/// IPv4-mapped, `::ffff:a.b.c.d`.
bool _isMapped(Uint8List raw) =>
    _zeros(raw, 0, 10) && raw[10] == 0xff && raw[11] == 0xff;

/// NAT64, `64:ff9b::a.b.c.d`, from the well-known prefix `64:ff9b::/96`.
bool _isNat64(Uint8List raw) =>
    raw[0] == 0x00 &&
    raw[1] == 0x64 &&
    raw[2] == 0xff &&
    raw[3] == 0x9b &&
    _zeros(raw, 4, 12);

/// IPv4-compatible, `::a.b.c.d`, the form RFC 4291 retired. Loopback `::1` is
/// checked before this, since it reads as the compatible form of 0.0.0.1.
bool _isCompatible(Uint8List raw) => _zeros(raw, 0, 12);

bool _zeros(Uint8List raw, int from, int to) =>
    raw.sublist(from, to).every((b) => b == 0);

/// The IPv4 address in the last four bytes of [raw].
InternetAddress _carried(Uint8List raw) =>
    InternetAddress.fromRawAddress(Uint8List.sublistView(raw, 12));
