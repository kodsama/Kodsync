# Changelog

Changes to the Dart package (`kodsync/`) and the server (`server/`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Tags `v*` start the release
workflow, which publishes the server image, its SBOM and checksums, signed with ML-DSA-87.

## 1.3.0 - 2026-12-21

### Added

- `LocalDiscovery`, passed to the `Kodsync` constructor as `localDiscovery`: the app's DNS-SD
  advertises a new device's offer and each serving peer, so devices on one network pair and sync
  with no server. The instance names are tags only the offer or the pool's members can link.
- `moveRoute(from, to)` re-points a route in one change, for a server that moved to a new address.
  A server that cannot be reached throws before anything changes.
- `MemberView.platform` holds the platform each device states in its member record. It was always
  empty; a device whose library predates 1.3.0 still shows it empty.

- `openOffer(viaServer: false)` and `joinPool(viaServer: false)` open an offer that contacts no
  server: no mailbox post, no address post, and a QR code that names none. A member answers over
  the direct listener or a join folder. With neither open, `DeviceUnreachableException`.

### Fixed

- `leavePool(deletePoolIfLast: true)` and `acceptWelcome(deleteOldPoolIfLast: true)` were ignored.
  The last active device now deletes the pool on every route, as `deletePool` does.
- `leavePool` threw, keeping the pool, when one route was down even though another took the
  removal. It now succeeds once a route holds it; a member carries it to the route that was down.
- `RecoveryAttempt.client` and `.platform` are nullable. A member's view of an open recovery has
  them null, where they read as empty strings: the recovery entry does not name them.
- `deletePool` with a route down deleted on the other routes and forgot the pool, so members on
  that route alone never learned of it. It now fails, writing nothing, until every route is
  reachable.

### Server

- Fuzz targets for feed segments, chain entries and base64url fields, run in CI.

## 1.2.0 - 2026-12-19

Pools sync over routes: a server, a shared folder, or the devices. Protocol 2, API `/v1/`. Hosted
pools are not carried over: a 1.1 device forgets its hosted pools when it opens with 1.2, and the
app makes a new pool. Folder and peer pools from 1.1 open as before.

### Breaking

- `PoolMode` is removed. Every pool is a feed pool with routes. `createPool(routes:)` replaces
  `createPool(mode:, folder:)`, and `createPool()` uses the server route.
- Hosted pools are not carried over. An open forgets a stored hosted pool.
- `deviceFolder` is required for every pool. Without it, a pool throws `FolderRequiredException`.
- `recover` and `completeRecovery` take `route:` in place of `server:`, `folder:` and `peer:`.
- `PoolMembership` drops `server` and `mode` and gains `routes`. `IncomingWelcome` drops `server`
  and `mode`, and its `routes` is public. `OfferPreview` drops `offerServer` and `folder`.
- `PoolStatus` and `ServerMeta` drop `notices`. `PoolStatus` drops `limits`.
- Hosted records, the server chain, wraps, epochs and epoch acks, the blobs API, the hosted
  recovery routes and the event stream (SSE) are removed. `Kodsync.changes()` polls the routes.
- Offer routes such as `/v1/offers/{id}/welcome` are replaced by the offer mailbox.
- The app cannot write records in `_ks.*` collections. Such a write throws `ArgumentError`.
- `SyncStateStore`, `MemorySyncStateStore` and the constructor's `state:` are removed. Feed pools
  keep their state in the replica.
- `ForkEvidence`, `SyncReport.forks` and `PoolStatus.forks` are removed. A chain fork is reported as
  a `fork` refusal.
- `UnknownDeviceException` and `UnknownRecoveryKeyException` are removed. Nothing threw them.
- `MemberView.joinedOn` and `lastSeenOn` are removed. Feed pools keep no such dates.

### Package

- `PoolRoute.server([origin])`, `PoolRoute.folder(descriptor)` and `PoolRoute.peers()`. Each has
  `toJson` and `fromJson`.
- `addRoute` and `removeRoute` change a pool's routes. A pool keeps at least one route.
- The route list is kept in the feeds as `_ks.route` records and in the welcome.
- Every device keeps a replica of each pool in its `deviceFolder`, under `pools/<pool id>/`.
- Writes go to the replica and to every route that is up. Reads come from the first route that
  has the file, then the replica.
- Each sync brings a route up to date. A route that lacks a writer's segments gets them. A
  compacted feed is not brought back.
- A route that fails is skipped for the rest of the sync and listed in `SyncReport.routes`. The
  sync still commits on the device. A write that no route takes throws outside a sync.
- `RouteUnavailableException` lets an app's `FolderStore` report an unreachable store.
  `FolderLimitException` is exported.
- Blobs are written to every route that is up and read from the first that has them. In a pool with
  peers alone, `getBlob` fetches a chunk this device lacks from a member and keeps it once it opens.
  `BlobUnavailableException` reports that no member holding it answered. `deleteBlob` frees this
  device's copy.
- `directJoin` (default true) controls the listener. `directJoin: false` opens none.
- A device that joined a shared folder keeps its own login for that folder as a stand-in route.
- `openOffer` sends the hello to the server, to each `joinFolders` folder and, unless
  `directJoin` is false, to the device's own addresses.
- A welcome may arrive on any offer route. A 1.1 folder or peer welcome is still accepted on its
  route kind. A 1.1 hosted welcome is refused.
- `acceptWelcome` syncs the pool once, so the app has its data when the join returns.
- A joiner accepts epoch keys that run without a gap up to the current epoch.
- `leavePool` fails, and keeps the pool, when the removal reaches no route. A server that already
  refuses the device after its removal counts as done.
- `PoolStatus.members` lists every device the chain names. A removed device has status `removed`.
- `SyncReport.rotated` is true when the sync rotated the keys.
- A pool whose routes include peers dials its members as 1.1 peer pools did.
- `createPool` rejects an empty `routes` list. An entitlement needs a server route.
- `package:kodsync/crypto.dart` exports ML-KEM-1024 (`KemKey`, `encapsulate`), AES-256-GCM,
  HKDF-SHA-512, SHA-512 and `OpenSslRandom`, for an app that seals its own data (#18).
- `legacyFolder` on the constructor reopens a 1.0.0 folder pool.

### Fixed

- A folder pool whose members are all gone can be recovered. Any member segment used to contest
  every start.
- `waitForJoin` and `addDevice` return true only after the new device's own first segment is on a
  store route.
- `readOffer` on an answered offer throws `OfferTakenException`.
- A code that names a server the pool does not use, with no direct address, throws
  `InvalidCodeException`.
- Transfer of ownership and a veto show at once, on `isOwner` and in the kit refusal.
- Error messages say "pool" where they said "folder pool".
- `waitForWelcome` returns null when the server ended the offer, as documented. It threw
  `OfferExpiredException`.
- `status().recoveryKitOld` turns true a year after the kit was made. A feed pool never set it.
- A malformed kit answer throws `SyncApiException` (`malformed_response`) in place of a raw
  `FormatException`.
- A folder pool stored by 1.0.0 opens again (#16). 1.0.0 kept no folder descriptor; the new
  constructor parameter `legacyFolder` gives it once, and `open()` stores it with the pool.
- `cancelOffer` ends the wait between posts of a direct offer, so no timer outlives the offer
  (#17). A widget test that closed the offer screen failed on the pending timer.

### Server

- The server is a blind file store. `POST /v1/feed-pools` registers a pool with its genesis entry.
  Files are read and written under `/v1/pools/{id}/files`. Each write is write-once.
- The server checks who may write. A segment goes only into the feed of the device that signed it.
- The server applies a chain entry only by the chain's rules: only the owner transfers ownership,
  replaces the kit or removes another device, and the kit only recovers.
- `POST /v1/feed-pools` takes the chain entries after genesis in `entries`. The registering device
  must be a member by them, or the server answers `403 device_not_member`.
- A removed device's session gets `410 device_removed` with the signed removal entry.
- The offer mailbox at `/v1/offers/{offerId}` replaces the hosted offer routes. Every file in it is
  sealed under the QR secret and is write-once.
- The recovery kit signs in as the reserved device `kodsyncRecoveryKitAAAA`. `GET /v1/kits/{kitId}`
  serves the kit package.
- Hosted endpoints, the server chain and the event stream are removed.
- New migrations add pool files and offer files, for SQLite and Postgres.
- Package and server 1.2.0.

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
