import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'crypto.dart';
import 'errors.dart';
import 'folder_store.dart';

typedef _ChmodNative = Int32 Function(Pointer<Utf8>, Uint32);
typedef _Chmod = int Function(Pointer<Utf8>, int);

final _Chmod _chmod = DynamicLibrary.process()
    .lookupFunction<_ChmodNative, _Chmod>('chmod');

/// A [FolderStore] over a local directory: a folder the OS syncs (iCloud
/// Drive, OneDrive, Dropbox, a mounted share) or a plain folder. VM only, so
/// it is exported from `package:kodsync/directory.dart`, not from the main
/// library that web builds load.
///
/// A link inside the folder is refused when the store checks the path. Dart
/// has no O_NOFOLLOW, so a writer that swaps a checked component for a link
/// between that check and the open can still redirect one access. The folder's
/// writer is trusted not to race its own store (see modes.md).
class DirectoryStore implements FolderStore {
  DirectoryStore(String root, {this.maxEntries = kMaxListingEntries})
    : _root = Directory(root);

  final Directory _root;

  /// The most names one [list] returns before it refuses the directory.
  final int maxEntries;
  static const _random = OpenSslRandom();

  /// The absolute path of [path], refusing a link at any component. The final
  /// component may be a link only when [allowFinalLink] is set, so that delete
  /// can remove the link itself.
  Future<String> _locate(String path, {bool allowFinalLink = false}) async {
    checkFolderPath(path);
    final parts = path.split('/');
    var current = _root.path;
    for (var i = 0; i < parts.length; i++) {
      current = '$current/${parts[i]}';
      if (i == parts.length - 1 && allowFinalLink) break;
      if (await FileSystemEntity.type(current, followLinks: false) ==
          FileSystemEntityType.link) {
        throw KodsyncException('a link in the folder is refused: $path');
      }
    }
    return current;
  }

  @override
  Future<List<String>> list(String dir) async {
    final path = dir.isEmpty ? _root.path : await _locate(dir);
    final d = Directory(path);
    if (!await d.exists()) return const [];
    final names = <String>[];
    await for (final e in d.list(followLinks: false)) {
      if (names.length >= maxEntries) {
        throw FolderLimitException('$dir lists more than $maxEntries names');
      }
      names.add(e.uri.pathSegments.where((s) => s.isNotEmpty).last);
    }
    return names..sort();
  }

  @override
  Future<Uint8List?> read(String path) async {
    final p = await _locate(path);
    // A FIFO or device would block the read until a writer appears, so only a
    // regular file is read; anything else reads as absent.
    if (await FileSystemEntity.type(p, followLinks: false) !=
        FileSystemEntityType.file) {
      return null;
    }
    return readCapped(File(p).openRead(), kMaxFileBytes, 'file $path');
  }

  /// Claims the name with an exclusive create, then renames a fully written
  /// temp file over the claim. A crash leaves either the empty claim or the
  /// whole file, never a torn one, and the claim fails the signature check on
  /// read; see the limits in modes.md.
  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    final target = File(await _locate(path));
    await target.parent.create(recursive: true);
    try {
      await target.create(exclusive: true);
    } on FileSystemException {
      // Any entity holds the name, a directory included, so the claim fails.
      if (await FileSystemEntity.type(target.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        return false;
      }
      rethrow;
    }
    final tmp = File('${target.path}.${_random.nextInt(1 << 32)}.tmp');
    try {
      // Dart creates the file with the umask's default mode, so it is empty and
      // made owner-only before the first byte lands in it.
      await tmp.create(exclusive: true);
      makeOwnerOnly(tmp.path);
      await tmp.writeAsBytes(bytes, flush: true);
      await tmp.rename(target.path);
    } catch (_) {
      // The claim is ours, so removing it cannot take another writer's file.
      if (await tmp.exists()) await tmp.delete();
      if (await target.exists()) await target.delete();
      rethrow;
    }
    return true;
  }

  @override
  Future<void> delete(String path) async {
    final p = await _locate(path, allowFinalLink: true);
    switch (await FileSystemEntity.type(p, followLinks: false)) {
      case FileSystemEntityType.link:
        await Link(p).delete();
      case FileSystemEntityType.file:
        await File(p).delete();
      case FileSystemEntityType.directory:
        await Directory(p).delete(recursive: true);
      default:
    }
  }

  /// The file's modification time as this device's file system keeps it. A
  /// folder the OS syncs carries the device's clock, not the provider's.
  @override
  Future<int?> modifiedMs(String path) async {
    final f = File(await _locate(path));
    if (!await f.exists()) return null;
    return (await f.lastModified()).millisecondsSinceEpoch;
  }
}

/// Owner-only access where the platform has file modes, so another local user
/// cannot read the metadata of a folder's files. Windows has no such mode and
/// is skipped. A file system that refuses the mode, such as exFAT or some
/// network mounts, keeps its default one: every file is sealed or signed, so
/// the mode only hides metadata, and the store works there all the same.
void makeOwnerOnly(
  String path, {
  int Function(String path, int mode) chmod = _chmodPath,
}) {
  if (Platform.isWindows) return;
  chmod(path, 0x180);
}

int _chmodPath(String path, int mode) =>
    using((arena) => _chmod(path.toNativeUtf8(allocator: arena), mode));
