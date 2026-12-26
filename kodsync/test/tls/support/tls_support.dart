import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/src/tls/identity.dart';
import 'package:kodsync/src/tls/openssl.dart';

/// Where Homebrew puts OpenSSL 4 on macOS; `KODSYNC_OPENSSL_DIR` overrides.
const String _defaultOpenSslDir = '/opt/homebrew/opt/openssl@4/lib';

String _libName(String lib) =>
    Platform.isMacOS ? 'lib$lib.4.dylib' : 'lib$lib.so.4';

/// The directory holding libssl and libcrypto, or null when none is found.
String? openSslDir() {
  final env = Platform.environment['KODSYNC_OPENSSL_DIR'];
  for (final dir in [?env, _defaultOpenSslDir]) {
    if (File('$dir/${_libName('ssl')}').existsSync()) return dir;
  }
  return null;
}

/// Skip reason for tests that need OpenSSL 3.5 or later, or null when it is
/// installed. Under CI a missing OpenSSL throws instead: a skip there would pass
/// the run with every TLS and peer test left out.
String? get openSslSkip {
  if (openSslDir() != null) return null;
  if (Platform.environment['CI'] == 'true') {
    throw StateError('CI runs every test: set KODSYNC_OPENSSL_DIR');
  }
  return 'OpenSSL 3.5 or later not found; set KODSYNC_OPENSSL_DIR';
}

/// The path of libssl or libcrypto in the directory [openSslDir] found, for
/// `SyncConfig`. Null when none was found, so the platform default is used.
String? openSslLibPath(String lib) {
  final dir = openSslDir();
  return dir == null ? null : '$dir/${_libName(lib)}';
}

/// Loads the OpenSSL found by [openSslDir]. Call from setUpAll.
void loadOpenSsl() {
  final dir = openSslDir()!;
  OpenSsl.load(
    libsslPath: '$dir/${_libName('ssl')}',
    libcryptoPath: '$dir/${_libName('crypto')}',
  );
}

/// The `openssl` CLI of the same installation, which is 3.5 or later and not
/// LibreSSL.
String openSslCli() {
  final dir = openSslDir()!;
  return '${Directory(dir).parent.path}/bin/openssl';
}

/// The CLI finds its own libraries only through the loader path on Linux.
Map<String, String> get _cliEnvironment => {'LD_LIBRARY_PATH': openSslDir()!};

/// Runs the `openssl` CLI of [openSslCli] to completion.
Future<ProcessResult> runOpenSsl(List<String> args) =>
    Process.run(openSslCli(), args, environment: _cliEnvironment);

/// Starts the `openssl` CLI of [openSslCli], for a server that keeps running.
Future<Process> startOpenSsl(List<String> args) =>
    Process.start(openSslCli(), args, environment: _cliEnvironment);

/// Starts `openssl s_server` with [args] and returns once it accepts
/// connections. A fixed wait is too short on a loaded machine.
Future<Process> startOpenSslServer(List<String> args) async {
  final process = await startOpenSsl(['s_server', ...args]);
  final ready = Completer<void>();
  process.stdout.transform(utf8.decoder).listen((text) {
    if (text.contains('ACCEPT') && !ready.isCompleted) ready.complete();
  });
  process.stderr.drain<void>();
  unawaited(
    process.exitCode.then((code) {
      if (!ready.isCompleted) {
        ready.completeError(StateError('s_server exited with $code'));
      }
    }),
  );
  await ready.future.timeout(const Duration(seconds: 20));
  return process;
}

/// A [PeerChannel] over a connected socket, as the library builds it.
PeerChannel channelOf(Socket socket) => socketChannel(socket);

/// Two ends of one loopback TCP connection.
Future<(PeerChannel, PeerChannel)> tcpPair() async {
  final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final dialed = Socket.connect(InternetAddress.loopbackIPv4, server.port);
  final accepted = await server.first;
  final client = await dialed;
  await server.close();
  return (channelOf(client), channelOf(accepted));
}

/// A 32-byte seed filled with [fill]; test identities are deterministic.
Uint8List seedOf(int fill) => Uint8List.fromList(List.filled(32, fill));

/// Raw ML-DSA-87 public key from an `openssl pkey -pubout` DER file: the
/// last 2592 bytes of its SubjectPublicKeyInfo.
Uint8List rawKeyFromSpkiDer(Uint8List der) =>
    Uint8List.sublistView(der, der.length - 2592);

/// Writes PEM, which the library never does itself; only tests need it.
final _pemWriteBioX509 = DynamicLibrary.open(openSslLibPath('crypto')!)
    .lookupFunction<
      Int32 Function(Handle, Handle),
      int Function(Handle, Handle)
    >('PEM_write_bio_X509');

/// The certificate of [identity] as PEM text, for a peer that pins by chain.
String certificatePemOf(TlsIdentity identity) {
  final lib = OpenSsl.instance;
  final bio = lib.bioNew(lib.bioSMem());
  if (bio == nullptr) throw StateError('BIO_new failed');
  try {
    if (_pemWriteBioX509(bio, identity.certificate) != 1) {
      throw StateError('PEM_write_bio_X509 failed');
    }
    return using((arena) {
      final size = lib.bioCtrl(bio, bioCtrlPending, 0, nullptr);
      final buf = arena<Uint8>(size);
      final n = lib.bioRead(bio, buf, size);
      return utf8.decode(buf.asTypedList(n));
    });
  } finally {
    lib.bioFree(bio);
  }
}
