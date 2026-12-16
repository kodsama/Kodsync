import 'dart:convert';
import 'dart:typed_data';

import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/tls/https_client.dart';

const String _guid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/// Reads an HTTP request head and returns its lines, status line first.
Future<List<String>> readRequestHead(PeerChannel conn) async {
  final lines = <String>[];
  while (true) {
    final line = await readLine(conn, const Duration(seconds: 10), 8192);
    if (line.isEmpty) return lines;
    lines.add(line);
  }
}

/// Reads the request head, answers the WebSocket upgrade and returns the
/// channel that speaks unmasked server frames. A request without the upgrade
/// headers is answered with 400 and fails.
Future<ServerFrames> upgradeWebSocket(PeerChannel conn) async {
  final lines = await readRequestHead(conn);
  final key = lines
      .firstWhere((l) => l.toLowerCase().startsWith('sec-websocket-key:'))
      .substring('sec-websocket-key:'.length)
      .trim();
  final accept = base64.encode(sha1Sync(utf8.encode('$key$_guid')));
  await conn.write(
    Uint8List.fromList(
      utf8.encode(
        'HTTP/1.1 101 Switching Protocols\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        'Sec-WebSocket-Accept: $accept\r\n\r\n',
      ),
    ),
  );
  return ServerFrames(conn);
}

/// The server side of a WebSocket: byte stream over binary frames. Client
/// frames are masked, server frames are not.
final class ServerFrames implements PeerChannel {
  ServerFrames(this._transport);

  final PeerChannel _transport;
  final BytesBuilder _pending = BytesBuilder(copy: false);

  /// Ping opcodes seen by [read], as payloads.
  final List<Uint8List> pongs = [];
  bool closedByPeer = false;

  @override
  Future<void> write(Uint8List bytes) => _transport.write(_frame(0x2, bytes));

  Future<void> ping(Uint8List payload) =>
      _transport.write(_frame(0x9, payload));

  @override
  Future<Uint8List> read(int count, Duration timeout) async {
    while (_pending.length < count) {
      final head = await _transport.read(2, timeout);
      if (head[1] & 0x80 == 0) {
        throw const PeerException('client frame unmasked');
      }
      var length = head[1] & 0x7f;
      if (length == 126) {
        length = ByteData.sublistView(await _transport.read(2, timeout))
            .getUint16(0);
      } else if (length == 127) {
        length = ByteData.sublistView(await _transport.read(8, timeout))
            .getUint64(0);
      }
      final mask = await _transport.read(4, timeout);
      final masked = length == 0
          ? Uint8List(0)
          : await _transport.read(length, timeout);
      final payload = Uint8List(masked.length);
      for (var i = 0; i < masked.length; i++) {
        payload[i] = masked[i] ^ mask[i & 3];
      }
      switch (head[0] & 0x0f) {
        case 0x2 || 0x0:
          _pending.add(payload);
        case 0x8:
          closedByPeer = true;
          await _transport.write(_frame(0x8, Uint8List(0)));
          throw const PeerException('websocket closed by peer');
        case 0xA:
          pongs.add(payload);
        case 0x9:
          await _transport.write(_frame(0xA, payload));
      }
    }
    final all = _pending.takeBytes();
    if (all.length > count) _pending.add(Uint8List.sublistView(all, count));
    return Uint8List.fromList(all.sublist(0, count));
  }

  @override
  Future<void> close() async {
    try {
      await _transport.write(_frame(0x8, Uint8List(0)));
    } catch (_) {
      // Closing a gone peer is nothing to report.
    }
    await _transport.close();
  }

  Uint8List _frame(int opcode, Uint8List payload) {
    final n = payload.length;
    final header = n < 126 ? 2 : (n <= 0xffff ? 4 : 10);
    final out = Uint8List(header + n);
    out[0] = 0x80 | opcode;
    if (n < 126) {
      out[1] = n;
    } else if (n <= 0xffff) {
      out[1] = 126;
      ByteData.sublistView(out, 2, 4).setUint16(0, n);
    } else {
      out[1] = 127;
      ByteData.sublistView(out, 2, 10).setUint64(0, n);
    }
    out.setRange(header, header + n, payload);
    return out;
  }
}
