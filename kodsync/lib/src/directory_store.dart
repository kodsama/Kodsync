import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'codec.dart';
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
/// A link inside the folder is refused when the store checks the path, and
/// again right before each write or removal. Dart has no O_NOFOLLOW, so a
/// writer that swaps a component for a link in the gap between a check and the
/// call still redirects that call. The gap is small but not closed; the folder's
/// writer is trusted not to race its own store (see modes.md).
class DirectoryStore implements FolderStore {
  DirectoryStore(String root, {this.maxEntries = kMaxListingEntries})
    : _root = Directory(root);

  final Directory _root;

  /// The most names one [list] returns before it refuses the directory.
  final int maxEntries;
  static const _random = OpenSslRandom();

  Future<String> _locate(String path, {bool allowFinalLink = false}) =>
      locateInFolder(_root.path, path, allowFinalLink: allowFinalLink);

  static Future<FileSystemEntityType> _typeOf(String path) =>
      FileSystemEntity.type(path, followLinks: false);

  @override
  Future<List<String>> list(String dir) async {
    final path = dir.isEmpty ? _root.path : await _locate(dir);
    final d = Directory(path);
    if (!await d.exists()) return const [];
    final names = <String>[];
    await for (final e in d.list(followLinks: false)) {
      if (names.length >= maxEntries) {
        throw FolderLimitException(
          '${shown(dir)} lists more than $maxEntries names',
        );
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
    if (await _typeOf(p) != FileSystemEntityType.file) {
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
    // Located again once the parents exist, so a parent swapped for a link
    // during the create is refused before the claim is made.
    final claim = File(await _locate(path));
    try {
      await claim.create(exclusive: true);
    } on FileSystemException {
      // Any entity holds the name, a directory included, so the claim fails.
      if (await _typeOf(claim.path) != FileSystemEntityType.notFound) {
        return false;
      }
      rethrow;
    }
    final tmp = File('${claim.path}.${_random.nextInt(1 << 32)}.tmp');
    try {
      // Dart creates the file with the umask's default mode, so it is empty and
      // made owner-only before the first byte lands in it.
      await tmp.create(exclusive: true);
      makeOwnerOnly(tmp.path);
      await _locate(path);
      await tmp.writeAsBytes(bytes, flush: true);
      await _locate(path);
      await tmp.rename(claim.path);
    } catch (_) {
      // The claim is ours, so removing it cannot take another writer's file.
      if (await _typeOf(tmp.path) != FileSystemEntityType.notFound) {
        await tmp.delete();
      }
      if (await _typeOf(claim.path) != FileSystemEntityType.notFound) {
        await claim.delete();
      }
      rethrow;
    }
    return true;
  }

  @override
  Future<void> delete(String path) async {
    final p = await _locate(path, allowFinalLink: true);
    switch (await _typeOf(p)) {
      case FileSystemEntityType.link:
        await Link(p).delete();
      case FileSystemEntityType.file:
        await File(p).delete();
      case FileSystemEntityType.directory:
        await _deleteTree(p);
      default:
    }
  }

  /// Removes [dir] and what it holds. Each entry is read as a link or not right
  /// before it goes, and a link is removed itself, never entered, so a link
  /// planted in the tree cannot take another folder's files with it.
  Future<void> _deleteTree(String dir) async {
    final entries = await Directory(dir)
        .list(followLinks: false)
        .map((e) => e.path)
        .toList();
    for (final p in entries) {
      switch (await _typeOf(p)) {
        case FileSystemEntityType.directory:
          await _deleteTree(p);
        case FileSystemEntityType.link:
          await Link(p).delete();
        case FileSystemEntityType.file:
          await File(p).delete();
        default:
      }
    }
    await Directory(dir).delete();
  }

  /// The file's modification time as this device's file system keeps it. A
  /// folder the OS syncs carries the device's clock, not the provider's.
  @override
  Future<int?> modifiedMs(String path) async {
    final p = await _locate(path);
    if (await _typeOf(p) != FileSystemEntityType.file) return null;
    return (await File(p).lastModified()).millisecondsSinceEpoch;
  }
}

/// The absolute path of [path] under the folder at [root], refusing a link at
/// any component. The final component may be a link only when [allowFinalLink]
/// is set, so that delete can remove the link itself. The joined path needs no
/// containment check: [checkFolderPath] makes each segment one name, never `.`,
/// `..` or a separator, so the join stays under the root, and no link at any
/// component means the joined path is the resolved one.
Future<String> locateInFolder(
  String root,
  String path, {
  bool allowFinalLink = false,
}) async {
  checkFolderPath(path);
  final parts = path.split('/');
  var current = root;
  for (var i = 0; i < parts.length; i++) {
    current = '$current/${parts[i]}';
    if (i == parts.length - 1 && allowFinalLink) break;
    final type = await FileSystemEntity.type(current, followLinks: false);
    if (type == FileSystemEntityType.link) {
      throw KodsyncException('a link in the folder is refused: ${shown(path)}');
    }
  }
  return current;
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
  // chmod follows a link, so a temp file swapped for one would change the mode
  // of whatever it names outside the folder.
  if (FileSystemEntity.typeSync(path, followLinks: false) ==
      FileSystemEntityType.link) {
    throw KodsyncException('a link in the folder is refused: ${shown(path)}');
  }
  if (Platform.isWindows) return;
  chmod(path, 0x180);
}

int _chmodPath(String path, int mode) =>
    using((arena) => _chmod(path.toNativeUtf8(allocator: arena), mode));
