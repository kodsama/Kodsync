/// The primitives Kodsync seals pools with, for an app that seals its own
/// data the same way: ML-KEM-1024, AES-256-GCM, HKDF-SHA-512 and SHA-512, all
/// in the OpenSSL that Kodsync loads, with the DRBG behind [OpenSslRandom].
///
/// A new KEM key is `KemKey.fromSeed(const OpenSslRandom().bytes(kKemSeedBytes))`.
/// Store its seed, not the expanded key. [encapsulate] and
/// [KemKey.decapsulate] throw [IntegrityException] for a key or ciphertext
/// of the wrong shape; [aes256GcmOpen] returns null for a tag that does not
/// verify. [aes256GcmSeal] and [aes256GcmOpen] throw [ArgumentError] for a key
/// that is not 32 bytes. Use a fresh [gcmNonceBytes] nonce from
/// [OpenSslRandom.bytes] for every seal under one key.
library;

export 'src/crypto.dart'
    show
        KemKey,
        OpenSslRandom,
        aes256GcmOpen,
        aes256GcmSeal,
        encapsulate,
        gcmNonceBytes,
        gcmTagBytes,
        hkdfSha512,
        kKemCiphertextBytes,
        kKemPubBytes,
        kKemSeedBytes,
        sha512;
export 'src/errors.dart' show IntegrityException;
