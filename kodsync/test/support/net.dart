import 'dart:async';
import 'dart:io';

import 'package:test/test.dart';

/// A loopback port nothing listens on, found by binding and releasing one.
Future<int> freePort() async {
  final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = probe.port;
  await probe.close();
  return port;
}

/// Keeps every client socket dart:io connects.
final class _SocketRecorder extends IOOverrides {
  final List<Socket> opened = [];

  @override
  Future<Socket> socketConnect(
    dynamic host,
    int port, {
    dynamic sourceAddress,
    int sourcePort = 0,
    Duration? timeout,
  }) async {
    final socket = await super.socketConnect(
      host,
      port,
      sourceAddress: sourceAddress,
      sourcePort: sourcePort,
      timeout: timeout,
    );
    opened.add(socket);
    return socket;
  }
}

/// Runs [body], then checks that each of the [sockets] client sockets it
/// opened has been released, whatever state its connection is in. A socket
/// the code only half closed, or never closed, still holds its descriptor,
/// and dart:io then answers its port.
Future<void> expectSocketsReleased(
  Future<void> Function() body, {
  required int sockets,
}) async {
  final recorder = _SocketRecorder();
  IOOverrides.global = recorder;
  try {
    await body();
  } finally {
    IOOverrides.global = null;
  }
  final opened = recorder.opened;
  expect(opened, hasLength(sockets));
  // A close the code has started may still be settling.
  for (var i = 0; i < 60 && opened.any(_holdsDescriptor); i++) {
    await Future<void>.delayed(const Duration(milliseconds: 50));
  }
  expect(opened.where(_holdsDescriptor), isEmpty);
}

bool _holdsDescriptor(Socket socket) {
  try {
    socket.port;
    return true;
  } on SocketException {
    return false;
  }
}
