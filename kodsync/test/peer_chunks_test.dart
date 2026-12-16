import 'dart:typed_data';

import 'package:kodsync/src/errors.dart';
import 'package:kodsync/src/peer_session.dart';
import 'package:test/test.dart';

import 'tls/support/peer_support.dart';
import 'tls/support/tls_support.dart';

Uint8List _bytes(int n) =>
    Uint8List.fromList(List.generate(n, (i) => (i * 31 + 7) & 0xff));

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('a chunked message', () {
    test('a payload over one megabyte arrives whole, in order', () async {
      final (member, joiner) = await memberPair();
      final big = _bytes(3 * 1024 * 1024 + 17);
      final sending = member.send(big);
      expect(await joiner.receive(), big);
      await sending;
    });

    test('small messages keep their order around a large one', () async {
      final (member, joiner) = await memberPair();
      final first = _bytes(10);
      final big = _bytes(kPeerChunkMax * 2 + 5);
      final last = _bytes(4);
      final sending = () async {
        await member.send(first);
        await member.send(big);
        await member.send(last);
      }();
      expect(await joiner.receive(), first);
      expect(await joiner.receive(), big);
      expect(await joiner.receive(), last);
      await sending;
    });

    test('a message over the cap is refused by the receiver', () async {
      final (member, joiner) = await memberPair();
      final sending = member.send(_bytes(kPeerMessageMax + 1));
      await expectLater(joiner.receive(), throwsA(isA<PeerException>()));
      await sending.then((_) {}, onError: (_) {});
    });
  }, skip: openSslSkip);
}
