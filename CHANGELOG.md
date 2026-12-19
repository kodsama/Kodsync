# Changelog

Changes to the Dart package (`kodsync/`) and the server (`server/`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Tags `v*` start the release
workflow, which publishes the server image, its SBOM and checksums, signed with ML-DSA-87.

## 1.1.1 - 2026-12-19

Protocol 2, API `/v1/`. No API change.

### Fixed

- A device whose `Kodsync` has neither a `deviceFolder` nor an `openFolder` no longer opens a
  listener when it offers to join, so an app with hosted pools alone opens no port and raises no
  firewall or local network prompt. Its QR code names no address.

### Docs

- The README shows how data, a join and the keys flow, as diagrams.

### Server

- No change but the version.

## 1.1.0 - 2026-12-19

Adding a device no longer asks which kind of pool it joins. Protocol 2, API `/v1/`. Both devices
of a join need 1.1.0: a 1.0 device answers the new QR code with `unsupported_version`.

### Breaking

- The `Kodsync` constructor's `folder:` is replaced by `deviceFolder:` (where a peer pool lives on
  this device) and `openFolder:` (opens a shared folder from its descriptor), plus the optional
  `joinFolders:`. A folder pool stores its descriptor and reopens the folder on every start; a
  folder pool made by 1.0.0 stored none and throws `FolderRequiredException` until it is made again.
- `createPool(mode: PoolMode.folder, folder: descriptor)` takes the descriptor map;
  `createPool(mode: PoolMode.peer)` takes no folder. `recover` and `completeRecovery` take the
  descriptor as `folder:`, and `peer: true` uses `deviceFolder`.
- `openOffer` and `joinPool` drop `folder:` and `peerHost:`. `JoinOffer` drops `owner` and
  `folder`. `IncomingWelcome.peer` becomes `mode`. `FolderMode.descriptor` is gone.
  `OfferCode.isPeer` becomes `direct`. QR codes are version 3.

### Package

- One offer goes out on every route the new device has: the server, a listener at the device's
  own network addresses (found by the library, IPv4 first, up to eight), and the shared folders
  in `joinFolders`. The member's pool takes the route it uses; the first answer fixes it and the
  others close. A route that fails is skipped, so a server that is down leaves a direct join
  running.
- A folder pool's member that does not find the offer in its folder dials the new device, which
  opens the folder from the descriptor in the welcome.
- `PoolMembership.mode` and `IncomingWelcome.mode` say where a pool keeps its data.
- `servePeers` finds the device's addresses itself when no `host` is given, and listens on every
  interface. `PeerServer.endpoints` lists them.
- A member dials all of the new device's addresses at once and runs the handshake on the first
  connection, so an address on a network it does not share no longer holds the join.
- `DeviceUnreachableException` (`device_unreachable`) when a folder or peer pool's member reaches
  no address of the new device.
- A welcome whose kind does not fit its route (a hosted pool through a folder, say) is refused.

### Fixed

- Adding a device to a peer pool no longer needs the server (#15). A rendezvous that is off,
  refused or down only drops the posted addresses; the member dials the QR's.
- A device that left a folder or peer pool can join another over the same archive and device
  folder. It used to fail with `IntegrityException` (the folder rolled back this device's own
  feed): the archive still held its feed from the old pool. The archive is now kept by pool, and
  a peer pool's files sit under `pools/<pool id>/` in the device folder. Pools a 1.0 device made
  or joined keep their files where they are.

### Server

- No change but the version.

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
