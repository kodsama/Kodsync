# Changelog

Changes to the Dart package (`kodsync/`) and the server (`server/`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Tags `v*` start the release
workflow, which publishes the server image, its SBOM and checksums, signed with ML-DSA-87.

## 1.0.0 - 2026-12-17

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
- Adding a device: the new device shows a QR code, a member scans it, and both screens show six
  digits. The member sends the pool's keys only after the person confirms on it that the digits
  match (`approveOffer`, `confirmationDigits`, `admitDevice`, or `addDevice` in one call), and
  the new device accepts them only after the person confirms on it too, and only from the member
  that answered (`waitForWelcome`, `acceptWelcome`, or `joinPool` in one call). Each step can be
  retried after a network failure.
- Recovery words and a recovery kit, owner transfer, removal with key rotation, backups, blobs up
  to 4 GiB, `forgetPool` for a device whose server or folder is gone, and `resetDevice` for a
  device whose stored state cannot be read (`UnreadableStateException`).
- `isOwner` on `PoolMembership`, `PoolStatus` and `MemberView`, from the verified chain.
- `OfferCode.parse` reads a scanned code with no request; `InvalidCodeException.code` says why a
  code is unusable.
- `KodsyncException.code` names each refusal the same way in every mode.
- `package:kodsync/testing.dart` provides `FakeServer`, `MemoryAdapter` and `buildQrText` for app
  tests.

### Server

- Rust (axum) server over SQLite or Postgres. It stores sealed records and never sees a key.
- Offers follow answer, reveal, then welcome; a welcome before the person could compare the
  digits is refused (`409 offer_unconfirmed`).
- Optional entitlement gate on pool creation: tokens signed by the app's backend with ML-DSA-87.
- Per-address and per-site limits, a body budget, request and header timeouts, graceful
  shutdown on SIGTERM, an admin dashboard and an OpenAPI document with Swagger UI.
- Container image (`rust:1.100-trixie` build, `distroless/cc-debian13` runtime) with an nginx
  1.31 TLS proxy serving an ML-DSA-87 certificate, and Postgres 19 in the compose file.
