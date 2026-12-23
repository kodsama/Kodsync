// Ends TLS in front of a plain loopback server, as the bundled proxy does in
// production: Kodsync speaks https only. For the e2e run and the dev server.
//
// dart tool/tls_front.dart <plain port> <certificate out file> [https port]
//
// Prints the https URL once it listens, then serves until killed. The
// certificate is the one the client must trust (`trustAnchorsPem`).
import 'dart:io';

import '../test/support/tls_front.dart';

Future<void> main(List<String> args) async {
  if (args.length != 2 && args.length != 3) {
    stderr.writeln(
      'usage: tls_front.dart <plain port> <certificate out file> [https port]',
    );
    exit(64);
  }
  final front = await TlsFront.start(
    int.parse(args[0]),
    port: args.length == 3 ? int.parse(args[2]) : 0,
  );
  File(args[1]).writeAsStringSync(front.anchors.single);
  stdout.writeln(front.url);
}
