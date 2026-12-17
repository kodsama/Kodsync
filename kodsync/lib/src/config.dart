import 'dart:typed_data';

import 'crypto.dart' show kProtocolVersion;

export 'crypto.dart' show kProtocolVersion;

/// The library version, reported to the server and written to backup headers.
const String kLibraryVersion = '1.0.0';

/// Protocol 2 is the only one this build reads or writes.
const int kProtocolMin = kProtocolVersion;
const int kProtocolMax = kProtocolVersion;

/// What the app tells Kodsync about itself and this device.
///
/// The constructor throws [ArgumentError] naming the field when a value is
/// one the server or the pool format would refuse later: [appId], [server],
/// [client], [platform] or [deviceName].
class SyncConfig {
  SyncConfig({
    required this.appId,
    required this.server,
    required this.client,
    required this.platform,
    required this.deviceName,
    this.openSslLibssl,
    this.openSslLibcrypto,
    this.trustAnchorsPem,
  }) {
    if (!isValidApp(appId)) {
      throw ArgumentError.value(appId, 'appId', 'invalid app id');
    }
    checkServer(server);
    if (!_platformPattern.hasMatch(platform)) {
      throw ArgumentError.value(
        platform,
        'platform',
        'must be 1 to 32 of a-z, 0-9 and -',
      );
    }
    if (!_clientPattern.hasMatch(client)) {
      throw ArgumentError.value(
        client,
        'client',
        'must be 1 to 64 printable ASCII characters',
      );
    }
    if (deviceName.trim().isEmpty || deviceName.runes.length > 64) {
      throw ArgumentError.value(
        deviceName,
        'deviceName',
        'must be 1 to 64 characters',
      );
    }
  }

  /// 2 to 32 of `a-z0-9-`, starting with a letter.
  final String appId;

  /// The app's default server: `https`, or `http` on a loopback host, with no
  /// path. Folder-only and peer-only apps have no server, but must still pass
  /// a valid URL here; it is never contacted unless a hosted call runs.
  final Uri server;

  /// The app and its version as the server logs them, 1 to 64 printable ASCII
  /// characters, for example `notes/2.3.1`.
  final String client;

  /// 1 to 32 of `a-z0-9-`, for example `android` or `macos`.
  final String platform;

  /// What the person on another device sees for this one, 1 to 64 characters.
  /// Sealed, never seen by the server.
  final String deviceName;

  /// Path of libssl for OpenSSL 3.5 or newer, for when it is not at the
  /// platform's default name. Null uses the default name.
  final String? openSslLibssl;

  /// Path of libcrypto, paired with [openSslLibssl]. Null uses the default name.
  final String? openSslLibcrypto;

  /// PEM certificates that anchor the server's and relay's certificate chains,
  /// for a private CA. Null uses OpenSSL's default verify paths.
  final List<String>? trustAnchorsPem;
}

/// Holds the device keys, the pool and its recovery kit.
///
/// [write] must be atomic per key: a later [read] returns the old value or
/// the new one, never a partial write. The pool's crash safety depends on it.
abstract interface class SecretStore {
  /// The value stored under [key], or null when there is none.
  Future<Uint8List?> read(String key);

  /// Stores [value] under [key], replacing any earlier value.
  Future<void> write(String key, Uint8List value);

  /// Removes [key]; a missing key is not an error.
  Future<void> delete(String key);
}

/// A [SecretStore] in memory, for tests. It forgets everything on exit.
class MemorySecretStore implements SecretStore {
  final Map<String, Uint8List> _data = {};

  @override
  Future<Uint8List?> read(String key) async => _data[key];

  @override
  Future<void> write(String key, Uint8List value) async =>
      _data[key] = Uint8List.fromList(value);

  @override
  Future<void> delete(String key) async => _data.remove(key);
}

/// Holds the pull cursor and the revision of each record this device has seen.
abstract interface class SyncStateStore {
  /// The last server sequence this device has pulled; 0 before the first sync.
  Future<int> cursor();

  /// Stores the new [cursor].
  Future<void> setCursor(int seq);

  /// 0 when the record was never seen.
  Future<int> rev(String recordId);

  /// Stores the revision of each record id in [revs].
  Future<void> setRevs(Map<String, int> revs);

  /// Forgets the cursor and every revision.
  Future<void> clear();
}

/// A [SyncStateStore] in memory, for tests. It forgets everything on exit.
class MemorySyncStateStore implements SyncStateStore {
  int _cursor = 0;
  final Map<String, int> _revs = {};

  @override
  Future<int> cursor() async => _cursor;

  @override
  Future<void> setCursor(int seq) async => _cursor = seq;

  @override
  Future<int> rev(String recordId) async => _revs[recordId] ?? 0;

  @override
  Future<void> setRevs(Map<String, int> revs) async => _revs.addAll(revs);

  @override
  Future<void> clear() async {
    _cursor = 0;
    _revs.clear();
  }
}

final RegExp _platformPattern = RegExp(r'^[a-z0-9-]{1,32}$');
final RegExp _clientPattern = RegExp(r'^[\x20-\x7e]{1,64}$');

final RegExp _appPattern = RegExp(r'^[a-z][a-z0-9-]{1,31}$');

bool isValidApp(String app) => _appPattern.hasMatch(app);

final RegExp _loopbackV4 = RegExp(
  r'^127(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$',
);

bool _isLoopback(String host) =>
    host == 'localhost' ||
    host == '::1' ||
    host == '[::1]' ||
    _loopbackV4.hasMatch(host);

/// Throws [ArgumentError] unless [server] is https, or http on a loopback host.
void checkServer(Uri server) {
  // The offer QR carries only the origin, so a server under a path could
  // never be reached by the joining device. Credentials never go in a URL.
  final ok =
      server.host.isNotEmpty &&
      server.userInfo.isEmpty &&
      (server.path.isEmpty || server.path == '/') &&
      !server.hasQuery &&
      !server.hasFragment &&
      (server.scheme == 'https' ||
          (server.scheme == 'http' && _isLoopback(server.host)));
  if (!ok) {
    throw ArgumentError.value(
      server.toString(),
      'server',
      'must be https, or http on a loopback host, with no path',
    );
  }
}

/// `scheme://host[:port]` in lower case, for comparing servers.
String originOf(Uri server) {
  final port = server.hasPort ? ':${server.port}' : '';
  return '${server.scheme}://${server.host.toLowerCase()}$port';
}
