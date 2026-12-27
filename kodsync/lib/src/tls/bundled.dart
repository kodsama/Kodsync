import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:meta/meta.dart';

/// The OpenSSL the build hook bundled, as (libssl, libcrypto) file paths, or
/// null when the app bundles none. Both are the one combined library.
///
/// The bindings open libraries by path, but a bundled code asset is reachable
/// only through `@Native` by asset id. So one function of the asset is
/// resolved that way and the loader asks the system which file holds it.
(String, String)? bundledOpenSslPaths() {
  final address = _addressOf(
    () => Native.addressOf<NativeFunction<Uint32 Function()>>(_openSslVersion),
  );
  final path = (Platform.isWindows ? _windowsModulePath : libraryPathOf)(
    address,
  );
  if (!isBundledOpenSsl(path)) return null;
  return (path!, path);
}

/// Whether [path] is kodsync's own OpenSSL. With no asset bundled, the runtime
/// resolves the probe symbol in the process instead, which may find another
/// libcrypto. Only kodsync's own file counts; Apple packaging renames it
/// kodsync_openssl.framework.
@visibleForTesting
bool isBundledOpenSsl(String? path) =>
    path != null && path.contains('kodsync_openssl');

@Native<Uint32 Function()>(
  symbol: 'OpenSSL_version_num',
  assetId: 'package:kodsync/openssl',
)
external int _openSslVersion();

/// The address of a bundled function, or null when nothing provides it.
Pointer<Void>? _addressOf(Pointer<NativeFunction> Function() resolve) {
  try {
    return resolve().cast();
    // Unreachable: the suite's process always holds a libcrypto to fall back on
    // coverage:ignore-start
  } on ArgumentError {
    return null;
  }
  // coverage:ignore-end
}

final class _DlInfo extends Struct {
  external Pointer<Utf8> fileName;
  external Pointer<Void> base;
  external Pointer<Utf8> symbolName;
  external Pointer<Void> symbolAddress;
}

/// The file of the loaded library that holds [address], or null.
@visibleForTesting
String? libraryPathOf(Pointer<Void>? address) {
  if (address == null) return null;
  final dladdr = DynamicLibrary.process()
      .lookupFunction<
        Int32 Function(Pointer<Void>, Pointer<_DlInfo>),
        int Function(Pointer<Void>, Pointer<_DlInfo>)
      >('dladdr');
  return using((arena) {
    final info = arena<_DlInfo>();
    if (dladdr(address, info) == 0 || info.ref.fileName == nullptr) return null;
    return info.ref.fileName.toDartString();
  });
}

const int _fromAddress = 0x4;
const int _unchangedRefcount = 0x2;
const int _maxPath = 32768;

// Unreachable: Windows only; the suite runs on macOS and Linux
// coverage:ignore-start
String? _windowsModulePath(Pointer<Void>? address) {
  if (address == null) return null;
  final kernel32 = DynamicLibrary.open('kernel32.dll');
  final getModuleHandleEx = kernel32
      .lookupFunction<
        Int32 Function(Uint32, Pointer<Void>, Pointer<Pointer<Void>>),
        int Function(int, Pointer<Void>, Pointer<Pointer<Void>>)
      >('GetModuleHandleExW');
  final getModuleFileName = kernel32
      .lookupFunction<
        Uint32 Function(Pointer<Void>, Pointer<Utf16>, Uint32),
        int Function(Pointer<Void>, Pointer<Utf16>, int)
      >('GetModuleFileNameW');
  return using((arena) {
    final module = arena<Pointer<Void>>();
    if (getModuleHandleEx(_fromAddress | _unchangedRefcount, address, module) ==
        0) {
      return null;
    }
    final name = arena<Uint16>(_maxPath).cast<Utf16>();
    final length = getModuleFileName(module.value, name, _maxPath);
    return length == 0 ? null : name.toDartString(length: length);
  });
}
// coverage:ignore-end
