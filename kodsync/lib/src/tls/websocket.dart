import 'dart:convert';
import 'dart:typed_data';

import '../crypto.dart';
import '../errors.dart';
import '../peer_session.dart';
import 'https_client.dart';

/// RFC 6455 handshake GUID.
const String _handshakeGuid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const int _opContinuation = 0x0;
const int _opBinary = 0x2;
const int _opClose = 0x8;
const int _opPing = 0x9;
const int _opPong = 0xA;

/// Largest payload one frame may carry. Writes are split well below this.
const int kMaxWebSocketFrameBytes = 16 * 1024 * 1024;

/// Largest payload one write puts in a frame.
const int _writeFrameBytes = 64 * 1024;

/// A minimal RFC 6455 client over any [PeerChannel]. Its byte stream is the
/// concatenated payload of binary frames; each write is sent as binary frames
/// masked by this client. Pings are answered inside [read].
///
/// One reader at a time: [read] answers pings and reads frames in turn.
final class WebSocketChannel implements PeerChannel {
  WebSocketChannel._(this._transport);

  final PeerChannel _transport;
  final BytesBuilder _pending = BytesBuilder(copy: false);

  /// The payload of a fragmented message, while its frames arrive.
  final BytesBuilder _partial = BytesBuilder(copy: false);
  bool _inMessage = false;
  bool _closed = false;

  /// Sends the upgrade request on [transport] and checks the 101 answer.
  static Future<WebSocketChannel> connect(
    PeerChannel transport, {
    required String host,
    required String path,
    Duration timeout = kPeerTimeout,
  }) async {
    final key = base64.encode(const OpenSslRandom().bytes(16));
    final request = StringBuffer(
      'GET $path HTTP/1.1\r\n'
      'Host: $host\r\n'
      'Upgrade: websocket\r\n'
      'Connection: Upgrade\r\n'
      'Sec-WebSocket-Key: $key\r\n'
      'Sec-WebSocket-Version: 13\r\n',
    );
    request.write('\r\n');
    try {
      await transport.write(
        Uint8List.fromList(utf8.encode(request.toString())),
      );
      final head = await readHttpHead(transport, timeout);
      final expected = base64.encode(
        sha1Sync(utf8.encode('$key$_handshakeGuid')),
      );
      if (head.status != 101) {
        throw PeerUnreachableException(
          'websocket upgrade refused: ${head.status}',
        );
      }
      if (head['sec-websocket-accept'] != expected) {
        throw const PeerException('websocket accept key mismatch');
      }
    } catch (_) {
      await transport.close();
      rethrow;
    }
    return WebSocketChannel._(transport);
  }

  @override
  Future<void> write(Uint8List bytes) async {
    if (_closed) throw const PeerUnreachableException('websocket is closed');
    var offset = 0;
    do {
      final end = offset + _writeFrameBytes < bytes.length
          ? offset + _writeFrameBytes
          : bytes.length;
      await _transport.write(
        _frame(_opBinary, Uint8List.sublistView(bytes, offset, end)),
      );
      offset = end;
    } while (offset < bytes.length);
  }

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    final watch = Stopwatch()..start();
    while (_pending.length < count) {
      if (_closed) throw const PeerUnreachableException('websocket is closed');
      final (fin, opcode, payload) = await _readFrame(timeLeft(watch, timeout));
      switch (opcode) {
        case _opBinary:
        case _opContinuation:
          _addFragment(opcode, fin, payload);
        case _opPing:
          await _transport.write(_frame(_opPong, payload));
        case _opPong:
          break;
        case _opClose:
          _closed = true;
          await _transport.write(_frame(_opClose, Uint8List(0)));
          throw const PeerUnreachableException('websocket closed by peer');
        default:
          throw PeerException('unsupported websocket opcode $opcode');
      }
    }
    final all = _pending.takeBytes();
    if (all.length > count) _pending.add(Uint8List.sublistView(all, count));
    return Uint8List.fromList(all.sublist(0, count));
  }

  /// Sends a close frame, then closes the transport.
  @override
  Future<void> close() async {
    if (!_closed) {
      _closed = true;
      try {
        await _transport.write(_frame(_opClose, Uint8List(0)));
      } catch (_) {
        // The transport may be gone; the close is then only local.
      }
    }
    await _transport.close();
  }

  /// Adds one data frame to its message. A message is delivered once its last
  /// frame arrives; a frame that does not continue the open message is refused.
  void _addFragment(int opcode, bool fin, Uint8List payload) {
    if (opcode == _opContinuation) {
      if (!_inMessage) {
        throw const PeerException('websocket continuation without a message');
      }
    } else if (_inMessage) {
      throw const PeerException('websocket message began inside a message');
    }
    if (_partial.length + payload.length > kMaxWebSocketFrameBytes) {
      throw const PeerException('websocket message is too large');
    }
    _partial.add(payload);
    _inMessage = !fin;
    if (fin) _pending.add(_partial.takeBytes());
  }

  Future<(bool, int, Uint8List)> _readFrame(Duration timeout) async {
    final head = await _transport.read(2, timeout);
    final fin = head[0] & 0x80 != 0;
    if (head[0] & 0x70 != 0) {
      throw const PeerException('websocket reserved bits are set');
    }
    final opcode = head[0] & 0x0f;
    if (head[1] & 0x80 != 0) {
      throw const PeerException('server frame is masked');
    }
    var length = head[1] & 0x7f;
    if (length == 126) {
      final ext = await _transport.read(2, timeout);
      length = ByteData.sublistView(ext).getUint16(0);
    } else if (length == 127) {
      final ext = await _transport.read(8, timeout);
      length = ByteData.sublistView(ext).getUint64(0);
    }
    if (length < 0 || length > kMaxWebSocketFrameBytes) {
      throw const PeerException('websocket frame is too large');
    }
    if (opcode >= 0x8 && (!fin || length > 125)) {
      throw const PeerException('bad websocket control frame');
    }
    final payload = length == 0
        ? Uint8List(0)
        : await _transport.read(length, timeout);
    return (fin, opcode, payload);
  }

  /// One masked frame, FIN set. RFC 6455 §5.1 requires client masking.
  Uint8List _frame(int opcode, Uint8List payload) {
    final n = payload.length;
    final headerLength = n < 126
        ? 2
        : n <= 0xffff
        ? 4
        : 10;
    final out = Uint8List(headerLength + 4 + n);
    out[0] = 0x80 | opcode;
    if (n < 126) {
      out[1] = 0x80 | n;
    } else if (n <= 0xffff) {
      out[1] = 0x80 | 126;
      ByteData.sublistView(out, 2, 4).setUint16(0, n);
    } else {
      out[1] = 0x80 | 127;
      ByteData.sublistView(out, 2, 10).setUint64(0, n);
    }
    final mask = const OpenSslRandom().bytes(4);
    out.setRange(headerLength, headerLength + 4, mask);
    final body = headerLength + 4;
    for (var i = 0; i < n; i++) {
      out[body + i] = payload[i] ^ mask[i & 3];
    }
    return out;
  }
}
