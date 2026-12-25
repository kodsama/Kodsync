import 'dart:typed_data';

import 'crypto.dart' show kProtocolVersion;

export 'crypto.dart' show kProtocolVersion;

/// The library version, reported to the server and written to backup headers.
const String kLibraryVersion = '1.4.0';

/// Protocol 2 is the only one this build reads or writes.
const int kProtocolMin = kProtocolVersion;
const int kProtocolMax = kProtocolVersion;

/// How long a call to a Kodsync server waits for its answer unless the app
/// sets [SyncConfig.requestTimeout]. A silent server holds the call, and so
/// the calls queued behind it, for about this long.
const Duration kRequestTimeout = Duration(seconds: 15);

/// What the app tells Kodsync about itself and this device.
///
/// The constructor throws [ArgumentError] naming the field when a value is
/// one the server or the pool format would refuse later: [appId], [server],
/// [client], [platform], [deviceName] or [requestTimeout].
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
    this.requestTimeout = kRequestTimeout,
  }) {
    if (!isValidApp(appId)) {
      throw ArgumentError.value(appId, 'appId', 'invalid app id');
    }
    checkServer(server);
    if (requestTimeout <= Duration.zero) {
      throw ArgumentError.value(
        requestTimeout,
        'requestTimeout',
        'must be longer than zero',
      );
    }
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

  /// The app's default server: `https`, with no path. Plain http is refused,
  /// loopback included. Folder-only and peer-only apps have no server, but must still pass
  /// a valid URL here. A folder pool contacts it only through a server route.
  /// A peers pool asks it for the rendezvous and the relay when it answers,
  /// and syncs without it when it does not.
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

  /// The longest a call to a Kodsync server waits for its answer, whichever
  /// HTTP client carries it, including one the app passes in. A server that
  /// accepts the connection and says nothing fails the call after this long as
  /// a [RouteUnavailableException], and the calls queued behind it go on.
  /// Reading or writing a pool file, which carries up to 8 MiB, waits up to 5
  /// minutes instead. Defaults to [kRequestTimeout], 15 seconds.
  final Duration requestTimeout;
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

final RegExp _platformPattern = RegExp(r'^[a-z0-9-]{1,32}$');
final RegExp _clientPattern = RegExp(r'^[\x20-\x7e]{1,64}$');

final RegExp _appPattern = RegExp(r'^[a-z][a-z0-9-]{1,31}$');

bool isValidApp(String app) => _appPattern.hasMatch(app);

/// Throws [ArgumentError] unless [server] is https with no path.
void checkServer(Uri server) {
  // The offer QR carries only the origin, so a server under a path could
  // never be reached by the joining device. Credentials never go in a URL.
  final ok =
      server.host.isNotEmpty &&
      server.userInfo.isEmpty &&
      (server.path.isEmpty || server.path == '/') &&
      !server.hasQuery &&
      !server.hasFragment &&
      server.scheme == 'https';
  if (!ok) {
    throw ArgumentError.value(
      server.toString(),
      'server',
      'must be https with no path',
    );
  }
}

/// `scheme://host[:port]` in lower case, for comparing servers.
String originOf(Uri server) {
  final port = server.hasPort ? ':${server.port}' : '';
  return '${server.scheme}://${server.host.toLowerCase()}$port';
}
