import 'dart:async';
import 'dart:convert';
import 'dart:math';

/// What the live change stream reports. None of it is content: on any kind,
/// the app calls `sync`.
enum PoolChangeKind {
  /// Records were written to the pool.
  records,

  /// The pool's membership changed (a device joined, left or was removed, or
  /// the keys rotated).
  membership,

  /// Changes may have been missed: the stream just connected, reconnected, or
  /// the server dropped notices. Also the tick while the stream is refused
  /// and the client polls instead.
  resync,
}

/// One notice from [Kodsync.changes].
final class PoolChange {
  const PoolChange(this.kind);

  final PoolChangeKind kind;

  @override
  String toString() => 'PoolChange(${kind.name})';
}

/// Reads server-sent events from [bytes]. An event ends at a blank line,
/// comments (lines starting with `:`) carry nothing, and an event whose data
/// is not one of the server's notices reads as a resync, so nothing is lost.
///
/// A transformer, not an `async*` generator: cancelling the result closes the
/// source at once, even while no event is due.
Stream<PoolChange> parseChanges(Stream<List<int>> bytes) {
  final lines = _boundLines(bytes)
      .transform(utf8.decoder)
      .transform(const LineSplitter());
  final data = StringBuffer();
  var pending = false;
  return lines.transform(
    StreamTransformer<String, PoolChange>.fromHandlers(
      handleData: (line, sink) {
        if (line.isEmpty) {
          if (!pending) return;
          sink.add(_change(data.toString()));
          data.clear();
          pending = false;
          return;
        }
        if (!line.startsWith('data:')) return;
        if (pending) data.write('\n');
        final value = line.substring(5);
        data.write(value.startsWith(' ') ? value.substring(1) : value);
        pending = true;
        if (data.length > kMaxEventBytes) {
          sink.addError(const FormatException('The live event is too long.'));
          sink.close();
        }
      },
    ),
  );
}

/// Longest line or event the stream accepts. Notices are a few dozen bytes, so
/// a longer one is a server that is not speaking the protocol.
const int kMaxEventBytes = 4096;

/// Fails once a line runs past [kMaxEventBytes] with no newline, so a server
/// that sends endless bytes cannot grow the line buffer without limit. A
/// transformer rather than an `async*` generator, so cancelling the result
/// does not wait for the next chunk from the server.
Stream<List<int>> _boundLines(Stream<List<int>> bytes) {
  var run = 0;
  return bytes.cast<List<int>>().transform(
    StreamTransformer<List<int>, List<int>>.fromHandlers(
      handleData: (chunk, sink) {
        var start = 0;
        while (true) {
          final newline = chunk.indexOf(0x0a, start);
          run += (newline < 0 ? chunk.length : newline) - start;
          if (run > kMaxEventBytes) {
            sink.addError(
              const FormatException('The live event line is too long.'),
            );
            sink.close();
            return;
          }
          if (newline < 0) break;
          run = 0;
          start = newline + 1;
        }
        sink.add(chunk);
      },
    ),
  );
}

PoolChange _change(String data) {
  final Object? decoded;
  try {
    decoded = jsonDecode(data);
  } on FormatException {
    return const PoolChange(PoolChangeKind.resync);
  }
  if (decoded is Map<String, Object?>) {
    if (decoded.containsKey('seq')) {
      return const PoolChange(PoolChangeKind.records);
    }
    if (decoded.containsKey('chain')) {
      return const PoolChange(PoolChangeKind.membership);
    }
  }
  return const PoolChange(PoolChangeKind.resync);
}

/// Delays between reconnects: each one is a random point in the upper half of
/// an exponential ceiling, so devices that lost the server together do not
/// return together. [reset] restores the short first delay.
final class ReconnectBackoff {
  ReconnectBackoff(
    this._random, {
    this.base = const Duration(seconds: 1),
    this.cap = const Duration(seconds: 60),
  });

  final Random _random;
  final Duration base;
  final Duration cap;
  int _failures = 0;

  Duration next() {
    final ceiling = min(
      cap.inMilliseconds,
      base.inMilliseconds * (1 << min(_failures, 20)),
    );
    _failures++;
    final half = ceiling ~/ 2;
    return Duration(milliseconds: half + _random.nextInt(half + 1));
  }

  void reset() => _failures = 0;
}
