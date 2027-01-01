import 'dart:io';
import 'dart:typed_data';

import 'codec.dart';
import 'crypto.dart';
import 'directory_store.dart';
import 'errors.dart';
import 'feed_archive.dart';

/// A [FeedArchive] kept in a local directory: `<root>/<deviceId>/<seq>.seg`.
/// The archive is the device's memory of what it verified, so it must outlive
/// a restart; an in-memory one would let a rolled-back folder pass again.
/// VM only, exported from `package:kodsync/directory.dart`.
class DirectoryFeedArchive implements FeedArchive {
  DirectoryFeedArchive(String root) : _root = Directory(root);

  final Directory _root;
  static final _segName = RegExp(r'^(0|[1-9][0-9]*)\.seg$');
  static const _random = OpenSslRandom();

  @override
  Future<int?> highestSeq(String deviceId) async {
    final dir = await _dir(deviceId);
    if (!await dir.exists()) return null;
    int? high;
    await for (final e in dir.list(followLinks: false)) {
      // A link is refused when read, so the archive holds no segment under it
      // and must not report one.
      if (e is Link) continue;
      final name = e.uri.pathSegments.where((s) => s.isNotEmpty).last;
      final m = _segName.firstMatch(name);
      if (m == null) continue;
      final seq = int.parse(m.group(1)!);
      if (high == null || seq > high) high = seq;
    }
    return high;
  }

  @override
  Future<Uint8List?> segment(String deviceId, int seq) async {
    final f = await _file(deviceId, seq);
    if (!await f.exists()) return null;
    return f.readAsBytes();
  }

  /// Writes to a temp name and renames it into place, so a crash leaves either
  /// no segment under its seq or the whole one. Temp names do not match
  /// [_segName], so `highestSeq` never counts a torn write. The check and the
  /// rename run under an exclusive lock on the device's directory, so two
  /// processes of one device racing for one seq cannot overwrite each other.
  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) async {
    final f = await _file(deviceId, seq);
    await f.parent.create(recursive: true);
    final lock = await File(await locateInFolder(_root.path, '$deviceId/.lock'))
        .open(mode: FileMode.append);
    try {
      await lock.lock(FileLock.blockingExclusive);
      if (await f.exists()) {
        if (constantTimeEquals(await f.readAsBytes(), raw)) return;
        throw IntegrityException('device $deviceId signed two segments $seq');
      }
      final tmp = File('${f.path}.${_random.nextInt(1 << 32)}.tmp');
      // Owner-only before the first byte, as the directory store writes its files.
      await tmp.create(exclusive: true);
      makeOwnerOnly(tmp.path);
      await tmp.writeAsBytes(raw, flush: true);
      await tmp.rename(f.path);
    } finally {
      await lock.close();
    }
  }

  /// The device's directory, refused when a link sits on the way to it, as the
  /// directory store refuses one in a folder.
  Future<Directory> _dir(String deviceId) async {
    _checkDevice(deviceId);
    return Directory(await locateInFolder(_root.path, deviceId));
  }

  Future<File> _file(String deviceId, int seq) async {
    _checkDevice(deviceId);
    if (seq < 0) throw KodsyncException('not a seq: $seq');
    return File(await locateInFolder(_root.path, '$deviceId/$seq.seg'));
  }

  static void _checkDevice(String deviceId) {
    if (!_validDevice(deviceId)) {
      throw KodsyncException('not a device id: ${shown(deviceId)}');
    }
  }

  static bool _validDevice(String id) =>
      id.isNotEmpty && RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(id);
}
