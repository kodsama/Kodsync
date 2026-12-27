import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'codec.dart';
import 'errors.dart';
import 'folder_store.dart' show kMaxFileBytes;
import 'tls/identity.dart';
import 'tls/openssl.dart' show TlsIntegrityFailure;
import 'tls/tls_session.dart';

/// Largest wire body one frame may carry. The header is read first, so an
/// oversize frame is refused before its body is read.
const int kPeerWireMax = 256 * 1024;

/// Largest body one chunk of a message carries, so a chunk and its flag byte
/// fit one frame of [kPeerWireMax].
const int kPeerChunkMax = 192 * 1024;

/// Largest message a session accepts: a feed segment or a blob, as the folder
/// reads cap them. A longer message is refused before its chunks are kept.
const int kPeerMessageMax = kMaxFileBytes;

/// How long one read may wait before the session is refused. A message gets
/// this plus the time its bytes so far take at [kPeerMinBytesPerSecond].
const Duration kPeerTimeout = Duration(seconds: 20);

/// Slowest rate a message may arrive at. A message that arrives slower is cut
/// off, so a peer cannot hold a read open by trickling bytes, while a large
/// message on a slow link still has time to finish.
const int kPeerMinBytesPerSecond = 16 * 1024;

/// The time [bytes] may take to arrive at [kPeerMinBytesPerSecond].
Duration transferTime(int bytes) => Duration(
  microseconds:
      bytes * Duration.microsecondsPerSecond ~/ kPeerMinBytesPerSecond,
);

/// The time left of a read loop's [total], counted by [watch]. A loop that
/// reads chunk by chunk waits this long for each one, so the loop as a whole
/// never waits past [total], however many chunks arrive.
Duration timeLeft(Stopwatch watch, Duration total) {
  final left = total - watch.elapsed;
  if (left <= Duration.zero) {
    throw const PeerUnreachableException('peer timed out');
  }
  return left;
}

/// Connect timeout for a direct address. Short, so a dead address does not hold
/// up the relay, which is the fallback.
const Duration kPeerDirectTimeout = Duration(seconds: 5);

/// How long a punch keeps trying after the relay session has exchanged the
/// endpoints. Both sides start within one relay round trip, so the window only
/// has to cover their clock-free skew and the NAT mapping's first packets.
const Duration kPunchWindow = Duration(seconds: 10);

/// Gap between punch attempts. A SYN that a NAT drops before the peer's mapping
/// exists is retried on the next one.
const Duration kPunchEvery = Duration(milliseconds: 250);

/// How long after a failed punch a peer's relayed syncs skip the punch. The
/// window costs seconds on every sync, and a NAT that refused once rarely
/// opens within the hour.
const Duration kPunchRetryAfter = Duration(hours: 1);

/// Connect timeout for one punch attempt. Short, so a refused or unanswered
/// SYN frees the source port for the next attempt.
const Duration kPunchAttemptTimeout = Duration(seconds: 1);

/// Longest a close waits for queued bytes to leave. A peer that has stopped
/// reading would otherwise hold the close, and the failure that caused it,
/// forever.
const Duration kCloseWait = Duration(seconds: 2);

/// Most time one accepted connection may take in all: its handshake and its
/// exchange. A peer that trickles bytes past it is cut off.
const Duration kPeerConnectionMax = Duration(minutes: 10);

/// Most time an offer's joiner may take to finish the handshake. The offer
/// session after it gets the invite window.
const Duration kPeerHandshakeMax = Duration(seconds: 30);

/// A byte stream to one peer. Implementations own the socket; the session
/// closes the channel on any failure.
abstract class PeerChannel {
  /// Writes all of [bytes].
  Future<void> write(Uint8List bytes);

  /// Reads exactly [count] bytes. Throws [PeerException] when the peer closes
  /// or [timeout] passes first. The timeout covers the whole read, not each
  /// chunk that arrives.
  Future<Uint8List> read(int count, Duration timeout);

  Future<void> close();
}

/// Frames a message on the wire: a u32be length, then the body.
Uint8List _framed(Uint8List body) {
  if (body.length > kPeerWireMax) {
    throw const PeerException('frame too large');
  }
  return cat([u32(body.length), body]);
}

Future<Uint8List> _readFramed(PeerChannel channel, Duration timeout) async {
  final header = ByteData.sublistView(await channel.read(4, timeout));
  final length = header.getUint32(0);
  if (length > kPeerWireMax) throw const PeerException('frame too large');
  return channel.read(length, timeout + transferTime(length));
}

/// A session over one authenticated TLS connection. Its messages are
/// length-prefixed frames, each a flag byte then a chunk: 0 for a chunk that is
/// followed by more, 1 for the last. The TLS layer has authenticated [peerKey];
/// nothing here is sealed again.
class PeerSession {
  PeerSession(this._channel, {required this.peerKey, this.peerDeviceId = ''});

  final PeerChannel _channel;

  /// The member on the other end, when it is one. Empty for a joiner.
  final String peerDeviceId;

  /// The ML-DSA-87 key the TLS handshake proved, raw, as the peer presented it.
  final Uint8List peerKey;

  /// Sends [payload] as one message: one frame, or ordered chunks when it is
  /// longer than [kPeerChunkMax].
  Future<void> send(Uint8List payload) async {
    var offset = 0;
    do {
      final end = min(payload.length, offset + kPeerChunkMax);
      final last = end == payload.length;
      await _channel.write(
        _framed(
          cat([
            [last ? 1 : 0],
            Uint8List.sublistView(payload, offset, end),
          ]),
        ),
      );
      offset = end;
    } while (offset < payload.length);
  }

  /// Receives one message, reassembled from its chunks. A message over
  /// [kPeerMessageMax] is refused as its chunks arrive.
  Future<Uint8List> receive({Duration timeout = kPeerTimeout}) async {
    final out = BytesBuilder(copy: false);
    final watch = Stopwatch()..start();
    while (true) {
      // Per read, a peer that sends one chunk at a time, each within the
      // timeout, would hold the message for the connection's whole budget.
      final total = timeout + transferTime(out.length);
      final body = await _readFramed(_channel, timeLeft(watch, total));
      // A chunk that carries nothing and ends nothing only keeps the session,
      // and the device's queue with it, busy.
      if (body.isEmpty || body[0] > 1 || (body[0] == 0 && body.length == 1)) {
        throw const PeerException('malformed chunk');
      }
      out.add(Uint8List.sublistView(body, 1));
      if (out.length > kPeerMessageMax) {
        throw const PeerException('message too large');
      }
      if (body[0] == 1) return out.takeBytes();
    }
  }

  Future<void> close() => _channel.close();
}

/// Runs the TLS client side against a member: the expected member's key is
/// pinned, and [identity] is this device's certificate. Any other key is refused.
Future<TlsSession> dialMemberTls(
  PeerChannel channel, {
  required Uint8List memberKey,
  required TlsIdentity identity,
  Duration timeout = kPeerTimeout,
}) => _tls(
  channel,
  () => _dialBounded(
    channel,
    timeout,
    (bounded) => TlsSession.connectPinned(
      bounded,
      pin: (key) => constantTimeEquals(key, memberKey),
      identity: identity,
      timeout: timeout,
    ),
  ),
);

/// Opens an outbound session on [channel]. The handshake gets [timeout] in
/// all, so a peer that trickles bytes cannot hold it, and the session after it
/// gets the connection's total budget.
Future<TlsSession> _dialBounded(
  PeerChannel channel,
  Duration timeout,
  Future<TlsSession> Function(PeerChannel bounded) open,
) async {
  final bounded = DeadlineChannel(channel, timeout);
  final tls = await open(bounded);
  bounded.reset(kPeerConnectionMax);
  return tls;
}

/// Runs the TLS server side for a member or a kit holder. [admit] takes the
/// presented key and refuses any key it does not know. The caller learns which
/// key came from [TlsSession.peerPublicKey].
Future<TlsSession> acceptPeerTls(
  PeerChannel channel, {
  required TlsIdentity identity,
  required bool Function(Uint8List key) admit,
  Duration timeout = kPeerTimeout,
}) => _tls(
  channel,
  () => TlsSession.accept(
    channel,
    identity: identity,
    requirePeer: admit,
    timeout: timeout,
  ),
);

/// Runs the TLS client side for a recovering joiner. It presents the kit
/// identity and accepts any server key: the member's key is checked against
/// the chain the snapshot brings, before anything is sent back.
Future<TlsSession> dialKitTls(
  PeerChannel channel, {
  required TlsIdentity identity,
  Duration timeout = kPeerTimeout,
}) => _tls(
  channel,
  () => _dialBounded(
    channel,
    timeout,
    (bounded) => TlsSession.connectPinned(
      bounded,
      pin: (_) => true,
      identity: identity,
      timeout: timeout,
    ),
  ),
);

/// The offer's member side: pins the joiner's certificate to the QR's
/// [fingerprint], then sends the offer proof as its first bytes.
Future<TlsSession> dialOfferTls(
  PeerChannel channel, {
  required Uint8List fingerprint,
  required Uint8List secret,
  Duration timeout = kPeerTimeout,
}) => _tls(
  channel,
  () => _dialBounded(channel, timeout, (bounded) async {
    final tls = await TlsSession.connectPinned(
      bounded,
      pin: pinFingerprint(fingerprint),
      timeout: timeout,
    );
    try {
      await sendOfferProof(tls, secret);
    } on Object {
      // _tls closes the channel only for errors that are not PeerException.
      await tls.close();
      rethrow;
    }
    return tls;
  }),
);

/// The offer's joiner side: presents [identity] to any member and accepts the
/// session only when the member's proof under [secret] matches.
Future<TlsSession> acceptOfferTls(
  PeerChannel channel, {
  required TlsIdentity identity,
  required Uint8List secret,
  Duration timeout = kPeerTimeout,
}) => _tls(channel, () async {
  final tls = await TlsSession.accept(
    channel,
    identity: identity,
    timeout: timeout,
  );
  try {
    if (!await checkOfferProof(tls, secret, timeout: timeout)) {
      throw const PeerException('offer proof refused');
    }
  } on Object {
    await tls.close();
    rethrow;
  }
  return tls;
});

/// Closes [channel] as cleanup. A failure here must not hide the one that
/// reached the caller.
Future<void> closeQuietly(PeerChannel channel) async {
  try {
    await channel.close();
  } catch (_) {
    // Closing is cleanup; the failure that reached the caller matters.
  }
}

/// Closes [channel] and throws a refusal of its TLS session. An integrity
/// refusal, such as a pin that does not match, keeps its type, so it reaches
/// the caller; any other failure to set the session up is a route that is down.
Future<TlsSession> _tls(
  PeerChannel channel,
  Future<TlsSession> Function() open,
) async {
  try {
    return await open();
  } on PeerException {
    rethrow;
  } on TlsIntegrityFailure {
    await channel.close();
    rethrow;
  } on Object catch (error) {
    await channel.close();
    throw PeerUnreachableException('TLS session refused: $error');
  }
}

/// Gives the first read of a connection [within] time at most, and later reads
/// the caller's timeout. A punched acceptor waits on its peer's first flight
/// this way.
class FirstFlightChannel implements PeerChannel {
  FirstFlightChannel(this._inner, this._within);

  final PeerChannel _inner;
  final Duration _within;
  bool _first = true;

  @override
  Future<void> write(Uint8List bytes) => _inner.write(bytes);

  @override
  Future<Uint8List> read(int count, Duration timeout) {
    final wait = _first && _within < timeout ? _within : timeout;
    _first = false;
    return _inner.read(count, wait);
  }

  @override
  Future<void> close() => _inner.close();
}

/// The channel of an inbound connection until it is admitted: its first read
/// is due within kPunchAttemptTimeout, and the handshake within [within]. A
/// socket that sends nothing, or trickles bytes, is cut before it can hold a
/// slot. The caller resets the budget once the connection is admitted.
DeadlineChannel boundInbound(PeerChannel channel, Duration within) =>
    DeadlineChannel(FirstFlightChannel(channel, kPunchAttemptTimeout), within);

/// Bounds a connection in total. A read or write waits no longer than the time
/// left, so a peer that trickles bytes cannot hold the connection past its
/// budget. The budget runs from construction until [reset] gives it more.
class DeadlineChannel implements PeerChannel {
  DeadlineChannel(this._inner, Duration within) {
    _watch.start();
    reset(within);
  }

  final PeerChannel _inner;
  final Stopwatch _watch = Stopwatch();
  late Duration _deadline;

  /// Gives the connection [within] more time, counted from now.
  void reset(Duration within) => _deadline = _watch.elapsed + within;

  Duration get _left => _deadline - _watch.elapsed;

  static final _outOfTime = PeerUnreachableException(
    'connection ran out of time',
  );

  @override
  Future<void> write(Uint8List bytes) {
    if (_left <= Duration.zero) return Future.error(_outOfTime);
    return _inner
        .write(bytes)
        .timeout(_left, onTimeout: () => throw _outOfTime);
  }

  @override
  Future<Uint8List> read(int count, Duration timeout) {
    if (_left <= Duration.zero) return Future.error(_outOfTime);
    return _inner
        .read(count, timeout)
        .timeout(_left, onTimeout: () => throw _outOfTime);
  }

  @override
  Future<void> close() => _inner.close();
}
