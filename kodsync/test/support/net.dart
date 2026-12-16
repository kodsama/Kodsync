import 'dart:io';

/// A loopback port nothing listens on, found by binding and releasing one.
Future<int> freePort() async {
  final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = probe.port;
  await probe.close();
  return port;
}
