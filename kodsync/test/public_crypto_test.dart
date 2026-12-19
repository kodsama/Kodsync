import 'dart:convert';
import 'dart:typed_data';

import 'package:kodsync/crypto.dart';
import 'package:test/test.dart';

/// An app seals its own data with the exported primitives, through the public
/// library alone.
void main() {
  test('a secret carried by ML-KEM-1024 keys an AES-256-GCM seal that the '
      'key holder opens, and a changed AAD does not open', () async {
    const random = OpenSslRandom();
    final key = KemKey.fromSeed(random.bytes(kKemSeedBytes));
    expect(key.publicKey, hasLength(kKemPubBytes));

    final sent = await encapsulate(key.publicKey);
    expect(sent.ct, hasLength(kKemCiphertextBytes));
    final proof = random.bytes(32);
    Future<Uint8List> shareKey(Uint8List secret) =>
        hkdfSha512(secret, salt: proof, info: utf8.encode('share'), length: 32);

    final nonce = random.bytes(gcmNonceBytes);
    final aad = utf8.encode('mailbox-1');
    final sealed = await aes256GcmSeal(
      key: await shareKey(sent.secret),
      nonce: nonce,
      aad: aad,
      plain: utf8.encode('59.33,18.06'),
    );
    expect(sealed.tag, hasLength(gcmTagBytes));

    final opener = await shareKey(key.decapsulate(sent.ct));
    final opened = await aes256GcmOpen(
      key: opener,
      nonce: nonce,
      aad: aad,
      cipherText: sealed.cipherText,
      tag: sealed.tag,
    );
    expect(utf8.decode(opened!), '59.33,18.06');
    expect(
      await aes256GcmOpen(
        key: opener,
        nonce: nonce,
        aad: utf8.encode('mailbox-2'),
        cipherText: sealed.cipherText,
        tag: sealed.tag,
      ),
      isNull,
    );
    expect(await sha512(proof), hasLength(64));
    expect(
      () => key.decapsulate(Uint8List(3)),
      throwsA(isA<IntegrityException>()),
    );
  });
}
