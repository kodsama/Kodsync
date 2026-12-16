# Changelog

Changes to the Dart package (`kodsync/`) and the server (`server/`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Tags `v*` start the release
workflow, which publishes the server image, its SBOM and checksums.

## 1.0.0 - 2026-12-16

First public release. Protocol 2, API `/v1/`.

### Package

- Zero-knowledge sync for Dart and Flutter apps in three modes: hosted (a Kodsync server), a
  folder on storage the user owns (WebDAV or a local directory), and peer to peer with the server
  as rendezvous and relay only.
- CNSA 2.0 algorithms alone: ML-DSA-87, ML-KEM-1024, AES-256-GCM and SHA-512, in CMS containers
  and TLS 1.3. Every cryptographic operation runs in OpenSSL.
- OpenSSL 4.1.1 is bundled: a build hook adds the prebuilt library for the target (Android,
  iOS, macOS, Linux, Windows) to every Dart and Flutter build, pinned by SHA-256.
  `openSslLibssl`, `openSslLibcrypto` and `KODSYNC_OPENSSL_DIR` override it, and the
  `openssl` user-define swaps in a local build, or turns bundling off with `false`.
- Device pairing by offer with confirmation digits, recovery words and a recovery kit, owner
  transfer, removal with key rotation, backups, blobs, and `forgetPool` for a device whose server
  or folder is gone.
- `KodsyncException.code` names each refusal the same way in every mode.
- `package:kodsync/testing.dart` provides `FakeServer` and `MemoryAdapter` for app tests.

### Server

- Rust (axum) server over SQLite or Postgres. It stores sealed records and never sees a key.
- Optional entitlement gate on pool creation: tokens signed by the app's backend with ML-DSA-87.
- Per-address and per-site limits, a body budget, request and header timeouts, graceful
  shutdown on SIGTERM, an admin dashboard and an OpenAPI document with Swagger UI.
- Container image with an nginx TLS proxy serving an ML-DSA-87 certificate.
