# Changelog

Changes to the Dart package (`kodsync/`) and the server (`server/`). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Dispatching the release workflow on
`main` with a `v*` tag publishes the server image, its SBOM and checksums, signed with ML-DSA-87.

## 1.6.1 - 2027-01-02

### Fixed

- The bundled OpenSSL for Linux crashed on the first ML-DSA key load on a processor with
  AVX-512: the library called its own Keccak assembly through a lazily bound PLT slot, whose
  resolver overwrote a register the assembly reads. Linux and Android builds now bind those
  calls at link time (`-Bsymbolic`, `-z now`), and the build fails if a library still calls
  its own functions through the PLT.

## 1.6.0 - 2027-01-01

Fixes from a third security audit of the package and the server. Devices of a pool must update
together: a 1.5.0 device cannot open the epochs a 1.6.0 device rotates.

### Breaking

- A removal cut of another device carries the SHA-512 of that device's segment at the cut. A reader
  at 1.5.0 or older refuses such a cut as malformed, so every device of a pool must update before a
  member removes another.
- A pool lists at most `kMaxPoolRoutes` (8) routes. `addRoute` past it throws `StateError` and
  `createPool` with more throws `ArgumentError`; a device that reads more route records keeps at
  most that many, so a member cannot slow every sync with routes.
- `changes(pollEvery:)` under 100 ms (`kChangesPollMin`) throws `ArgumentError`.
- A rotate entry commits to the pool's naming key as well: `SHA-512(u32(epoch) || key || naming ||
  auth)`. A device at 1.5.0 or older cannot open the epochs such a rotation makes. Rotations of 1.5.0
  or older are still read, but not for an epoch after one that binds the naming key, so a member cannot
  hand a joiner whose epoch 1 was dropped a naming key of its own.
- A removal cut of another device written by 1.5.0 or older, which names no segment, counts the
  removed device's records only on a device that archived its segment at the cut before. A device
  that never held that segment counts none of them.
- A record id holding a control or bidi character throws `ArgumentError` on write, and a record
  another member wrote with one is refused when it is opened, so no such id reaches the app.
- A folder entry whose name holds `*`, `?`, `"`, `<`, `>` or `|`, or is `CONIN$` or `CONOUT$`, is
  refused as malformed on every folder store. The server already refused these names.
- A loopback address is refused by default by `WebDavStore`, the peer dials and listens, and the relay.
  Pass `WebDavStore(allowLoopback: true)` for a WebDAV server the app configured on this machine. A
  store built from a descriptor a member sealed must keep the default. The `allowLoopback` parameters
  of `dialPeer`, `dialPeerFrom`, `dialRelay` and `listenRelay` default to `false`.
- Server: the admin routes run only on `KODSYNC_ADMIN_ADDR`. Without it they do not run; the
  public port never serves them.
- Server: a folder listing past 16384 names is refused with `413 listing_too_large`.
- Server: a recovery start or completion names the device it recovers, and only that device
  attests it.
- Server: a member's `delete` chain entry ends the pool. Later writes answer `410 pool_deleted`;
  reads, listings, sign-in and file deletes still work, so devices read the tombstone. The pool is
  purged 90 days after the server applies its delete. A recovery into a deleted pool is refused at
  its start.
- Server: a device may read 128 MiB of files a minute, each file counted by its size in KiB. Past it a
  file read answers `429 rate_limited`, so a large blob download takes several minutes.
- Server: a connection whose peer takes no bytes for 30 seconds while a response waits is closed.
- Server: each chain entry of a segment counts as one write against its device's budget (2048 a
  minute), so a segment of many entries can answer `429 rate_limited`.
- Server: a kit entry naming a public key a device of the pool holds or has held changes nothing, as a
  rekey to one already does.
- Server: a removed device counts against `KODSYNC_MAX_DEVICES_PER_POOL` while it still holds bytes on the
  server. Its slot frees once its files are deleted.
- Server: a write carrying a member's removal of another device is exempt from the device budget only for
  the removal and its segment. Its other entries are charged to the writer, and past the budget the write
  answers `507 device_quota_exceeded`.
- Server: a registration carries at most 1024 chain entries after its genesis. More answers
  `400 invalid_request`.
- Server: a file path name Windows cannot keep is refused with `400 invalid_request`: one ending in
  a dot, or one whose part before the first dot is a device name (`CON`, `NUL.txt`, `COM1`). A file
  already stored under such a name can no longer be read or deleted; it stays until its pool is.
- Server: offer files count their bytes against `KODSYNC_MAX_OFFER_BYTES` (256 MiB) and against
  `KODSYNC_MAX_OFFER_BYTES_PER_ADDRESS` (16 MiB) per address or /48. Past either, a file write
  answers `507 quota_exceeded`.
- Server: challenges and sign-ins count per /48 (IPv6) as well as per /64, at ten times a /64's
  budget: 600 challenges and 300 sign-ins a minute per site, past which the site answers
  `429 rate_limited`.
- Server: a rekey to a public key another device of the pool holds or has held is refused, so a
  removed device's keys cannot sign in under an active id. A rekey to a key recorded before this
  version, with no owner, is refused too, the device's own earlier keys included.
- Server: a write whose chain entries change nothing, and a recovery file that is not an applied
  start or complete, stops at three quarters of the pool limit (`507 quota_exceeded`). Before, a
  verified entry that applied nothing earned the whole limit.
- OpenSSL: the bundled library now wins over `KODSYNC_OPENSSL_DIR`. With no bundled library (`openssl: false`
  or a target the hook does not bundle), set `openSslLibssl` and `openSslLibcrypto` or `KODSYNC_OPENSSL_DIR`;
  otherwise loading throws `OpenSslFailure`. No platform searches the loader path for libssl 4 any more, so a
  system copy (Linux desktop, macOS) is no longer found by itself.
- `Kodsync.close()` ends the HTTPS requests in flight, which fail. A request made after the close
  of an instance that made its HTTP client throws `http.ClientException`.

### Added

- `MemberView.lastSeen`: when this device first read a member's newest segment, on its own
  clock, kept across restarts. `PoolStatus.recoveryKitPending`: a new kit waits for
  `confirmRecoveryKit()`. (#40)
- `WebDavStore(trustAnchorsPem:)` for a WebDAV server under a private CA.
- Server: `kodsync healthcheck` probes a running server. The image and the compose file use it.

### Security

- A removed device that signs its old segments again, at or below its cut, counts nothing on a
  device that never read the first copies: the cut names its segment by hash.
- A device's own cut counts only at the segment that carries it, so a device that leaves cannot
  name a later seq and keep its records and deletes counted after it left.
- Two cuts of one device at one seq settle on the lower encoding, so devices that list them in
  another order count the same segments.
- A blob chunk name too long for an int is skipped, so a member cannot stop a peer pool's blob
  reads by planting one.
- `WebDavStore` keeps a refused base URL's query and fragment out of its error text.
- An error message that repeats a path, device id, host or header another member or a route wrote
  escapes its control and bidi characters and cuts it at 80 characters, so it cannot forge or hide
  text in a log or on screen.
- A recovery file counts only when named for the SHA-512 of its bytes, so other names cannot push a
  recovery listing over its cap. A member keeps the start of a recovery it saw open and writes it
  back if a member deletes it, so the recovery stays in sight.
- A folder join pins the genesis whose chain holds the entry its welcome names, so a genesis
  planted in the folder no longer stalls a new device's join.
- A TLS session that asked for the peer's certificate and finished without one is refused, so a
  handshake that skips the certificate cannot stand in for the pinned key.
- Devices refuse a kit entry on keys a device or an earlier kit of the pool holds, and an add or
  rekey on a kit's keys, as the server does. A member could otherwise hand a removed device's key
  to the kit, which signs recoveries.
- A rekey onto the keys of an open recovery is refused on devices and on the server, and an add
  on them is refused on devices too, so a member cannot leave a recovery's complete nothing to
  admit.
- Server: a segment is checked under the key its device held for its seq, so after a rekey a
  route that lacks the device's older segments still takes them, and an old key signs no seq past
  its era. A rekey whose `fromSeq` moves back changes nothing, as on devices.
- A rekey whose `fromSeq` equals the current key's is refused on devices and on the server, as one
  below it was, so no key is left an era of no seqs.
- Devices and the server refuse an ML-DSA public key whose `t1` is all zero. Every message
  verifies under such a key, so a member admitted under one could be signed for by anyone.
- Proxy: the server that answers unknown host names with 421 applies the public site's connection
  and rate limits, which a `return` skipped. A body over a size limit gets the app's JSON error
  (`body_too_large`, `file_too_large`) instead of nginx's HTML page.
- Server: `KODSYNC_ADMIN_ADDR` refuses `[::ffff:0.0.0.0]` as the wildcard it is.
- Server: a recovery counts against `KODSYNC_MAX_DEVICES_PER_POOL`. An open recovery holds a slot,
  and a full pool starts none, so kit after kit cannot grow a pool past its cap.
- Server: closing an offer checks its owner again under the write lock, so a close that waited
  on the lock cannot remove the hello another device wrote meanwhile.
- Server: a write's store time is read under the pool's write lock. A write that waited on the
  lock could carry a time before a member's write that committed first, so a recovery complete
  could miss the member write that contests it.
- A wrap copy that opens but fails the chain's commitment no longer hides an honest copy on
  another route.
- The folder walk of a peer welcome or recovery goes three levels deep and stops at 100000 paths,
  so a route that names a child in every folder cannot keep it going.
- `ServerStore` checks each pool file path as the other stores do.
- A join that replaces the pool clears the state kept beside the old pool's body (when it first saw
  an invite or a recovery, its publish marker), and a member keeps the first sight of the open
  recovery start alone.
- During a sync, a server's refusal, a protocol it does not speak, or an unproven claim that this
  device was removed takes only that route down. A sync throws it only when no route answered, so
  one hostile route no longer stops a pool's other routes.
- Server: admin token misses count per /48 for IPv6, as failed session tokens do.
- Server: with `KODSYNC_TRUST_PROXY`, `X-Forwarded-For` is read only from a connection on loopback
  or a private network, so a client that reaches a public listener directly cannot pick its own
  rate-limit address.
- Server: a sign-in refused after its signature checked keeps its challenge spent.
- Server: no member may add a file under `recover/` once it holds 16384, so a member cannot fill
  it past a listing and hide a recovery start from the others.
- Server: a listing refused as too large is charged the names it counted, a write to a held path
  answers `409` before the pool's write lock, and copies of one removal in a segment pay the
  device budget.
- A rekey the server applies ends the device's sessions, so a stolen token does not outlive the key
  it was issued to.
- The server refuses to start with rate limits off and a non-loopback admin address, since the
  limits bound admin token guesses, and with a wildcard admin address.
- In the bundled compose file, the API listens on the server's front-network address alone, so a
  container on the data network cannot send it a forged `X-Forwarded-For`. The proxy also sends
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- The release workflow refuses a signature that is not exactly an ML-DSA-87 signature's length,
  and the OpenSSL workflow pins the license text it fetches.
- A server admits a kit's recover-complete on its clock alone only while no other device wrote a feed
  file after the start. After such a write the complete must carry a countersign of the start by a
  member active on the server, never the kit itself, as clients already required. Before, the server let the recovered
  device sign in as active while every member refused it.
- A recovery clock treats a pool route that could not be opened as one that cannot be read: the
  wait holds and the recovery is contested. Before, it was skipped, so members with different
  open routes could judge one recovery two ways.
- A resumed blob upload counts a stored chunk only once it opens under the blob's key. Before, any
  bytes of a chunk's size counted, so a swap between retries made the upload succeed over a chunk
  no device could read.
- The server's sweep keeps a removed device's row while its files stay. Before, it dropped the row
  after 90 days, which freed the device's slot under the device cap and let a member add new devices
  past it.
- A recovery wait on a pool with several routes passes only when it has passed on every route's
  clock, and any route that shows a member write past the start contests it. Before, the first
  route that held the start set the time alone, so one hostile route could end the wait at once and
  skip the members' veto.
- A folder invite lapses 15 minutes after the member first read or wrote its add, by the member's
  own clock. Before, it compared the provider's file time with the member's clock, so a provider
  could date an add back and have a fresh invite removed before it joined.
- A removal claim no member active in this device's chain signed throws `IntegrityException` with
  code `removal_unproven`, so the app can offer `forgetPool`.
- A device forgets the pool on a server's removal claim only when the removal is signed by a member
  active in its chain. A removed device keeps its key, so with a route that relays its entry it
  could make any member drop the pool.
- A rotation refuses to seal the next epoch under a held key the chain does not bind, and a removal
  first settles a rotate fork it lost. Before, a member that lost a rotate race and then removed a
  device sealed the new epoch under its losing key: the other members could not open it, and a
  removed member holding the losing wraps could.
- A peer exchange that breaks once its session is open is not run again on the peer's other
  addresses or the relay that round, so a member cannot hold the sync lane for 10 minutes per
  address.
- Server: a folder listing is charged to the reader's byte budget for its names before they are
  read, so repeated listings of a full folder cannot hold megabytes each.
- Server: the recovery kit writes no countersign, and adds no file under `recover/` once it holds
  8192, so a stolen kit cannot fill the folder past what members can list and hide its start from
  a veto.
- Server: a kit entry that states a spent or replaced kit's keys again is ignored, so the words of a
  spent kit cannot be armed again.
- Server: a device's rekey applies only past the chain seq of its last applied rekey, so an older
  rekey relayed again does not roll its keys back (migration 0024).
- Server: the creator's and the kit's keys from a registration are recorded as held, so no add or
  rekey takes them. Migration 0023 records them for pools registered before.
- Server: an add naming the keys of an open recovery, under another device id, is not admitted. A
  recovery complete spends the kit only when it admitted the recovering device.
- An epoch wrap whose key a device already held was accepted without checking its auth against
  the chain, and that auth was then sealed into welcomes and kits. It is now checked first.
- Release: the build job builds the image twice and stops when the two differ. CI resolves Dart
  packages only as the lockfile pins them. `SECURITY.md` checks attestations against the workflow
  and `main`.
- Compose: the admin listener binds the sync service's `front` address, so the Postgres container on
  `data` cannot reach it.
- OpenSSL binaries: each library and `SHA256SUMS` of a new OpenSSL release gets a build provenance
  attestation, checked with `gh attestation verify`. The license file, which is downloaded, gets
  none. The pinned `openssl-4.1.1-1` predates the attestations and is checked by its SHA-256 pins.
- Release: every job has a time limit, so a stalled build cannot hold the signing job open.
- Release: the signature is made in a container of an OpenSSL 3.5 image pinned by digest, with no
  network, and the key is sent on stdin.
- Release: started by dispatching the workflow on `main` with the tag as input. The workflow file,
  the gate and the signing key come from `main`, so a tag cannot change them.
- Dependabot waits seven days after a release before it proposes a version update.
- CI: the build hook probe resolves the bundled OpenSSL check against the package's lockfile, so
  a new dependency release cannot change what the check loads.
- Release: build provenance is signed in a job of its own that runs no build code. The image build
  no longer holds the token that signs provenance. The bundle ships as a release file,
  `kodsync-server-<tag>.intoto.jsonl`.
- `SECURITY.md` sets the signing key in the `release` environment (`gh secret set --env release`),
  says a repository secret of that name must not exist, and states the triage, fix and disclosure
  steps for a report.
- Release: the signing step takes the key out of its environment before it runs any program, so
  only the signing call receives it.
- A folder path with a control character in a segment is refused.
- `DirectoryFeedArchive` refuses a link on the path of a device's directory, segment or lock, as
  `DirectoryStore` does, and never counts a link as a segment. A planted link could otherwise
  redirect the archive's reads and writes outside its root.
- A folder segment that Win32 would trim or open as a device (a trailing dot or space, a `:`, a
  reserved name such as `CON` or `COM1`) is refused on every OS. A peer file frame could otherwise
  write outside the folder on Windows.
- `close()` is final: `serve` and offers refuse after it, and running peer sessions stop.
  Forgetting the device stops the peer server too. `PeerServer.close` waits up to 10 s for the
  connections it serves.
- A recovery snapshot's responder is checked against the feeds before its recover files are staged.
- Name lookups for a peer dial are bounded by the dial timeout, so a resolver that never answers cannot hold
  a dial.
- The offer listener holds a capped number of handshakes per source address. Its TLS handshake has
  the inbound bound of 10 s, not 30 s, so a QR holder that trickles bytes frees its slot sooner.
- The OpenSSL the app bundles wins over `KODSYNC_OPENSSL_DIR`. Without a bundled library or that
  variable, loading fails with `OpenSslFailure`; no system loader path is searched for a bare name.
- Archived segment files are readable by their owner only.
- A local folder store checks for links again right before each write and removal. A removal of a
  folder does not enter a link inside it, and an owner-only mode is never set through a link. The
  gap a racing local writer can use is narrowed, not closed (`docs/security.md`).
- A segment whose device id is not a valid device id is refused when it parses. Before, one such
  segment from a peer aborted every exchange with that peer.
- A member's peer endpoint is never dialed on a loopback address. The same holds for the endpoints
  of an offer and of a recovery's epoch wraps fetch.
- The server origin a member's route record names is never dialed on a loopback address, by the API
  client or the relay. The origin in `SyncConfig.server` is still dialed on loopback.
- A recovery push whose responder fails its chain check raises `IntegrityException`. A push that no
  member takes is still retried, and the wraps fetch decides as before.
- Server: a bearer token that does not parse is `token_invalid` on every route. A sign-in for an
  unknown device does the same work as for a known one. A refused pool creation or presence frees
  its slot.
- Server: a rekey's new signature is verified, device ids compare without case, and a device add
  is refused while a recovery is open.
- Server: no `unsafe` code; release builds check integer overflow.
- Server: a kit-signed entry that names the kit's device id applies nothing. Only `recover-start`
  and `recover-complete` come from the kit.
- Server: an entry after an applied `delete` in the same segment applies nothing.
- Server: a chain entry whose seq is past 2^63 - 1 is refused at parse, so it cannot block later kit
  entries.
- a second signed copy of an archived segment in the folder is equivocation on every
  device, not only on devices without the archive. The feed is refused.
- a recover-complete whose countersign names no member is refused, so each recovery has
  one encoding.
- a rekey cannot move a device onto keys another device holds, removed devices included.
- a stored fork ack votes only while its member's feed is accepted in the read, so a
  device that stored an equivocating member's ack settles the fork as one that never stored it.
- Security: a read older than the chain a device holds adopts no routes from that read and applies
  no record from a device that chain removed.
- A recovery kit made by a device that joined after a rotation recovers. The kit writes a signed
  floor file naming the lowest epoch its maker holds, and recovery opens its wraps from that epoch to
  the newest. A missing wrap throws `IntegrityException` with code `recovery_wraps_incomplete`, which
  a retry can clear once the wrap lands. A kit made before this change without a floor file opens
  from epoch 1 as before, so a kit of such a device must be made again.

### Changed

- `DirectoryStore.writeOnce` returns false for a name that a directory holds, as `FolderStore`
  documents, where it threw `PathExistsException`.
- A write on a peer connection after its close throws `PeerUnreachableException`, not `StateError`.
- A failing peer listener reports its error as a `PeerSessionEvent` and the server closes, so the
  device can serve again. A server that stops listening no longer goes unnoticed.
- Owner-only file modes are best effort: a file system that refuses them keeps its default mode,
  and the write succeeds.
- Release notes are the tag's changelog section; the release stops before building when the
  section is missing. The notes of 1.0.0 to 1.5.0 now hold their changelog sections.
- CI: advisories are checked for `server/Cargo.lock` and `server/fuzz/Cargo.lock` too; every job
  has a time limit; the package tests also run on macOS; a run with no OpenSSL fails instead of
  skipping the TLS and peer tests.
- The server image build is reproducible: two builds of one commit give the same image. CI
  builds it twice and compares, and `SECURITY.md` says how to rebuild a release and check it.
- `tool/openssl/build.sh` honors `CC` and `LDFLAGS`.
- `tool/coverage.sh` no longer misses an `Unreachable:` reason under `pipefail`.
- New `CODE_OF_CONDUCT.md`, `GOVERNANCE.md` and `docs/roadmap.md`. `CONTRIBUTING.md` says how to
  report a bug and names the coding standards; the README has a Support section.
- `docs/security.md` lists the trust boundaries and says why TLS 1.2 is off.
- Server: a registration verifies its entries before the write lock, as a segment does.
- Server: a kit entry that names an id another pool holds is refused, and its segment is still stored.
  The segment no longer answers `409 kit_exists`, except in the Postgres race where two pools write
  one new id at the same instant.
- Server: the admin pool delete runs in one transaction per pool, as the maintenance purge does.
- Server: a give-back of a pool or presence slot after a refresh of its count no longer frees a slot
  the refresh counted.
- Server: `openapi.yaml` no longer lists `chain_conflict`, `device_exists` or `Error.head`, which the
  server never sends.
- Docs: a deleted pool is purged 90 days after the server applies its delete entry. The invited
  devices' authority is in `docs/security.md`. `server/migrations/README.md` lists 0013 to 0021.

### Fixed

- The security docs state the sealing strength as it is: records and wraps are AES-256 under keys
  derived from 512-bit epoch secrets, a 2^128 quantum search, not 512 bits. They also say the kit's
  own recovery dialer pins no key and sends nothing until the responder proves membership.
- A removed member's address that takes the connection and says nothing no longer stalls a sync for
  up to 20 seconds per address. A member that an earlier exchange of the round showed as removed is
  no longer dialed, and a direct dial's TLS handshake gets 10 seconds, the time the member's listener
  allows it.
- A folder entry whose name is not one entry on every OS, or a feed a folder refuses to list (a
  link), no longer stops a recovery's wait or a route add. The sync already refused them.
- A peer exchange checks each received segment on arrival. A segment that does not parse, or that no
  device the local chain admits signed, is dropped and not held, so a member cannot make a device
  buffer up to 512 MiB of unsigned bytes. Such bytes still count against the sync's byte cap.
  `PeerSyncReport.received` counts only the segments kept.
- A peer message must arrive at 16 KiB/s or faster after its 20 second grace, in all, not per chunk.
  A peer that trickles bytes can no longer hold the sync lane for the connection's 10 minutes.
  `PeerChannel.read` takes its timeout as the time for the whole read.
- Relay bring-up (TCP, TLS to the server, WebSocket upgrade) gets one 20 second budget in all. A
  server that trickles its bytes can no longer hold the sync lane through the handshake.
- `completeRecovery` on a recovery a member still contests throws `KodsyncException` with code
  `recovery_waiting`, not an uncoded `IntegrityException`; a retry after the member countersigns
  completes. A chain that does not admit the device for another reason throws `IntegrityException`
  with code `recovery_not_admitted`. (#39)
- A conflicted record whose head opens only under a losing rotation's key is sealed again, so
  members that never held that key read it, and the key can be dropped.
- A wrap copy that opens under another naming key no longer blocks the honest copy behind it.
- A recovery listing over a cap, or one the store cannot read, is reported as a refusal. It is not
  read as no recovery open, and a countersign is not skipped without a word.
- A device behind the pool's epoch does not admit a new device or make a recovery kit; a kit made
  behind the chain would not open after the next rotation.
- Folder writes wait while this device's keys lag the chain epoch, so no record is sealed under an
  epoch the pool has moved past.
- Chain seqs are dated from the entries the chain holds, not from a fork loser an accepted segment
  carries.
- An invite whose device's feed the folder no longer holds, or refuses, is not lapsed while the
  archive proves the device's segments.
- Commuted adds at one seq are all kept by the stored chain. A later read finds each of them: an
  ack, a welcome or a fork that settles on the add that did not head the seq is no longer lost.
- `removeDevice` by a device that holds a replaced recovery kit lands. It no longer throws
  `IntegrityException`: the pool stays due until the holder of the chain's kit rotates.

## 1.5.0 - 2026-12-26

Fixes from a second audit of the package, a security audit of the package, the server and the
release pipeline, and fixes for the limits 1.4 documented (#38).

### Breaking

- Server: past `KODSYNC_MAX_DEVICES_PER_POOL` (default 32) a pool admits no new device.
- `SyncAdapter.applyRemote` must leave a row with an unpushed local edit untouched, unless the
  change's new `IncomingChange.settles` equals the row's `modifiedMs`: check and write in one
  transaction. `hasPendingChange` is asked before and after `applyRemote`.
  `lastWriterWins` breaks ties on the two versions' writers (`OutgoingChange.writerDeviceId`).
- Server: feed segments count against the writer's byte budget.
- Server: a pool has no owner, so the server applies a member's removal of another device, a
  member's kit and a member's delete of any feed. A 1.4 device refuses those, so every device of a
  pool runs this version. `DELETE /v1/pools/{poolId}` is removed: no client called it, and a pool is
  deleted through its chain entry and its files. (#37)
- Join layout v2: the answer names the member's signing key and the welcome is signed by it. A
  1.4 member's answer or welcome is refused, so both devices run this version to join.
- Server: `POST /v1/feed-pools` needs a `challenge` and a `signature` (purpose `create-pool`) by
  the registering device's key. Sign-ins name only the configured origin; the origin-less form of
  1.3.0 is refused, so libraries before 1.4.0 cannot sign in.
- Server: a public `KODSYNC_ADDR` needs `KODSYNC_PUBLIC_ORIGIN`, and a non-loopback
  `KODSYNC_ADMIN_ADDR` needs `KODSYNC_ADMIN_ALLOW_PUBLIC_BIND=true`; otherwise it refuses to start.
  The compose file requires `KODSYNC_PUBLIC_ORIGIN`.
- A TLS pin or certificate mismatch and a peer protocol violation reach the caller as errors
  instead of taking the route down. `PeerUnreachableException` names an unreachable peer.
- `Kodsync.close()` returns a `Future` and stops the peer server, offer reposts and `changes()`
  polls, as documented. Await it.
- `acceptWelcome` on a welcome already used throws `StateError`. After a join landed and a later
  step failed, call `sync(adapter)` instead of retrying the accept.
- An oversized feed segment throws `SegmentTooLargeException` instead of `ArgumentError`.
- Stores throw `RouteUnavailableException` for a route they cannot reach, where some raised a raw
  `SocketException`, `http.ClientException`, `PeerException` or `TlsFailure`.
- `RecordTooLargeException` is no longer exported; no public call throws it.
- The chain refuses an add or a recovery whose keys a device it admitted already holds.
- Pools have no owner. Removed: `Kodsync.transferOwnership`, `PoolMembership.isOwner`,
  `MemberView.isOwner`, `PoolStatus.isOwner` and `OwnerTransferFirstException`. Every device of a
  pool must run this version: a 1.4 device refuses the entries the new rules allow. A fork that an
  owner won against a more senior member now settles the other way. (#37)
- No compatibility with older builds or older stored data. Chain kind 6 (the former owner entry)
  no longer parses. A stored pool from 1.0 or 1.1, a welcome without `routes` and a member record
  without a platform are refused; `open()` throws `UnreadableStateException` for a stored pool this
  build did not write. `legacyFolder` and the unscoped 1.0 folder layout are gone. (#38)
- A seen entry starts with the chain head its writer adopted. A 1.4 device refuses such a
  segment and this build refuses a 1.4 one, so every device of a pool runs this version. (#38)
- Server: chain kind 6 no longer parses. (#38)

### Added

- `SyncConfig.requestTimeout`, 15 seconds by default, bounds every call to a server, including
  one carried by an `httpClient` the app passes in. A silent server fails the call as a
  `RouteUnavailableException` instead of holding it, and the calls queued behind it, until the
  operating system gives up. A pool file read or write waits up to 5 minutes. (#25)
- `Kodsync.serverMeta(Uri)` and the exported `ServerMeta` tell an app whether a server answers over
  the package's own TLS, with its trust anchors and HTTP client. It needs no pool, does not wait
  behind other pool calls, and fails as `RouteUnavailableException` within `requestTimeout`. (#28)
- `BackupKey.dispose()` wipes the backup key.
- `Welcome` is exported: it is the type of `IncomingWelcome.welcome`.
- `MalformedListingException`: a store raises it for a listing it cannot read as names. At a
  top-level listing it takes the route down, as `FolderLimitException` does.

- `PeerServer.sessions` reports each inbound peer session that ran an exchange or failed, as a
  `PeerSessionEvent` (member, report, membership change, error). `close()` ends it. (#27)

### Security

- A head that fails to open under a key this device holds, or names an epoch the chain has not
  reached, is garbage: it is skipped and counted, so a member cannot freeze a record for the pool.
  Only a head under an epoch the chain reached and this device lacks holds its record until the key
  arrives. A local edit names as parents only the heads it opens.
- A route's junk copy no longer shadows the honest copies of a feed segment or wrap that the
  replica or another route holds: every copy is tried until one verifies. Compacted segments are no
  longer copied back to the replica or to a new route.
- A recovered device is admitted only after the kit's keys open from the folder, and a retry after
  a failed store finishes the join. A welcome is spent only after the old pool is left.
- Server: a pool holds at most 32 devices by default (`KODSYNC_MAX_DEVICES_PER_POOL`); a member's
  removal of a device still in the pool is exempt from the byte budget; junk chain entries earn no
  write limit.
- Server: a removed device can no longer be admitted through recovery, and a new device cannot take
  a key any device of the pool has held. Feed segments count against their writer's
  budget; writes that apply no chain entry stop at three quarters of the pool limit, and only a
  removal of a device still in the pool is exempt.
- Relayed inbound handshakes share one cap of four. A join checks the inviter's key before it
  opens the pool or moves any file. A read makes at most 2048 own-segment signature checks, a
  forged feed costs one, and a rekey counts only from its actor's own feed.
- The OpenSSL that signs releases runs only in the signing step, built in a job that holds no
  secret; SECURITY.md states what the archive hash does and does not prove.
- A device that deletes its own feed files can no longer drop a chain entry the pool took, such as
  a member's removal of that device: rekey backing counts archived and refused segments, and a
  stored entry missing from the folder is read from the archive.
- An entry carried in its actor's own feed is tried before entries from other carriers, so forged
  entries naming an actor cannot keep that actor's real entry out of the chain.
- Admission and re-welcome take membership from the adopted chain and refuse a read the device
  did not adopt, so a route that hides a removal cannot get the removed device welcomed.
- A welcome is signed by the member that answered, and `acceptWelcome` checks that key against the
  chain: someone who saw the QR cannot plant a welcome of their own.
- A recovery without a countersign completes only 72 h after its start, on the route's clock; an
  early completion no longer ends the contest window. The server enforces the same wait.
- The server tracks the kit: one open recovery per pool, a spent kit starts none, a cancel spends it,
  and a new kit clears both. After a recovery the server admits the recovered device, as the chain
  does.
- Server registration proves possession of the device key, sign-ins are bound to the configured
  origin only, and the bundled proxy answers `421` for an unknown Host.
- Server: per-device byte budget on shared paths (half the pool quota, `507
  device_quota_exceeded`), per-device read budget (`429`), recovery files at most 20 KB, a cap on
  open connections (`KODSYNC_MAX_CONNECTIONS`, default 1024).
- A device's former keys cannot be reused by a new device. The re-sealing member re-seals a record only
  when its sealed writer is the device whose feed carries it.
- Inbound peer connections count per IPv6 /64, and relayed connections share one bucket.
- On Windows the OpenSSL libraries are never loaded by bare name from the working directory.
- Releases are signed in a `release` environment, only for tags on main, with the key checked
  against a fingerprint published in `SECURITY.md`. A release holds only the files its signed
  manifest lists, plus a build provenance attestation. OpenSSL for signing is built in a job that
  holds no key.
- The OpenSSL caches live in the user cache and refuse symbolic links. The sync container has no
  route out. `.env` files are ignored. New fuzz targets cover request bodies, auth headers and
  relay frames.
- A recovery kit entry no longer outranks a member's entry at the same seq: the member's entry
  wins, so the recovery words cannot rewrite entries the pool already built on, such as a removal.
- A folder read that does not extend the chain this device adopted holds the sync's writes. It
  can no longer drop this device's keys, skip a rotation or keep writing under a removed device's
  epoch.
- A rekey stands only when the segment that carries it backs it, and its `fromSeq` is at most
  the next seq.
- Chain reads verify each distinct entry once and cap candidates and signature checks per seq,
  so a hostile folder cannot force unbounded work.
- The recovery contest ends at the completion the chain accepted. Planted `recover/` files and
  re-stored old segments no longer hide a member's write.
- The recovery kit's device id, the id of a device under recovery, and keys a device the chain
  admitted already holds cannot be added. A hello is not signed, so its keys can be copied.
- A welcome sent again to a device that is already a member, after its first one never arrived,
  is sealed to that member's registered box key, so a hello that copies its keys cannot open it.
- Route failures (DNS, refused connection, timeout, TLS refusal) take that route down and sync
  fails over to the others. A refused or unreadable top-level listing does the same.
- Server listings are capped at 100000 names and filtered to safe names. API path segments are
  percent-encoded, and `.` and `..` are refused before any request.
- Punch and dial refuse link-local, multicast and unspecified addresses written in NAT64 and
  IPv4-compatible IPv6 forms.
- Inbound peer connections are capped per source address until their TLS handshake ends.
- AES-256-GCM and AES key wrap refuse a key that is not 32 bytes before native use; a shorter key
  was read past its buffer. `OpenSslRandom.bytes` refuses a negative length, and `hkdfSha512` a
  length outside 1 to 16320.
- `DirectoryStore` writes temporary files owner-only before any byte lands in them.
- Recovery words are not echoed in error messages.

### Fixed

- Every socket the package opens is released when its connection closes. A close after the peer
  had closed first kept the file descriptor, in state `CLOSED`, until the process ended, so a
  long-running app leaked one per server request. The HTTP client now reads an answer's body
  before it returns, so a body nobody reads holds no connection; an event stream nobody listens
  to is cut off after 10 minutes. (#29)
- A new device's offer keeps re-posting its rendezvous blob while the server cannot be reached.
  An unreachable server used to end the reposts as a refusal does.
- The peer exchange sends and receives at once, so two members with large backlogs no longer stall
  each other. Local-network adverts cannot push a member's presence endpoints out of the dial cap.
  An exchange sends at most 256 wraps; a peer recovery stages at most 64 MiB.
- `forgetPool` clears every pool-scoped key. `PoolStore.delete` reports a delete no route took.
  Blob resume reads back the chunks a route lists. `BlobRef` refuses lengths past 4 GiB. Offers a
  server refuses by address share take no offer slot.
- Bases move only after `applyRemote` and `markPushed` return, so a crash between them no longer
  undoes a settled conflict. An edit made while a pull or a resolve runs is kept.
- Compaction keeps a version another device's version names as parent, so a record never loses its
  last head. Oversized rows no longer hold back the valid edits behind them. A record with a head
  this device cannot open is held, not folded in part. Every device picks the same winner in a tie.
- A record error after the TLS handshake is an integrity failure. Server rate windows survive
  wall-clock steps; a removed device's byte charge goes with its row; the mailbox no longer holds
  a second database connection inside a write. CI brings the compose stack up and checks the proxy,
  the admin port and the sync container's lack of egress.
- A local edit to a record with a head this device cannot open yet waits, dirty, instead of
  replacing a version nobody on the device has read.
- The server lists each folder once, and lists and deletes by path prefix instead of a full scan.
- A countersigned recovery completion is no longer refused whole by the server.
- A malformed owner token answers `401`, as documented. The proxy keeps idle connections 10 s.
- A pulled change no longer overwrites a row with an unpushed local edit: `hasPendingChange` is
  checked again before `applyRemote`.
- Retrying `acceptWelcome` no longer leaves the pool it just joined.
- A device whose welcome was lost after its admission joins by offering again; it is welcomed at
  the chain head with no second admission.
  Retrying `admitDevice` after its peer session dropped throws instead of returning as if the
  welcome had gone out.
- The joining device waits for its admission until the invite window ends, not about 8 seconds.
- A failed `createPool` leaves no pool behind, so a retry works.
- `leavePool` and `forgetPool` wipe before they forget; a failed wipe finishes on the next sync.
- Transport failures in `createPool`, `addRoute` and `recover` are `RouteUnavailableException`.
- A removed member's record the re-sealing member never pulled reaches that member's app when it
  seals it again after the rotation.
- Pushes and re-seals larger than one segment are split by size. Compaction skips only a snapshot
  that does not fit, writes no snapshot while a member blocks it, and deletes from the folder
  listing instead of from seq 0.
- A folder route the app cannot open appears in `SyncReport.routes` with its error.
- `changes()` polls no longer change the route state of a running sync, and a left pool ends the
  stream with `NotInPoolException`.
- Two genesis entries in an unpinned read are listed as a fork.
- A malformed server removal, wrap, backup or blob reference raises the package's own error
  instead of `FormatException` or `TypeError`. A recovery snapshot reports an integrity failure
  instead of "no member answers".
- The Host header brackets an IPv6 address.
- WebDAV: relative hrefs, numeric character references, impossible dates and pre-1970 times.
- Server file reads are capped at 8 MiB. Server messages are cut without splitting a character,
  and bidi and C1 controls are removed.
- A pool file over 8 MiB sent without a declared length answers `413 file_too_large`, not
  `503 server_busy`, so a client does not retry an upload that can never fit.
- Socket errors on a peer session surface as `PeerException`. An empty hello claim reads as no
  hello yet. `TlsIdentity.fromSeed` refuses a name that is not a DNS name. `DerValue.asInt`
  refuses integers above 2^53.
- Orphan pool slots are dropped on open; replaced pool keys are disposed.
- The install snippet in `kodsync/README.md` names v1.4.0.
- A sync reads from the folder only the feed segments its archive lacks. A full check, at most once
  every 24 hours per pool and on a pool's first sync after this version, still reads every copy of
  every segment. (#34)
- A sync re-publishes only the own segments its folder listing lacks, not every own segment on every
  sync. A full check still reads back every own segment. (#36)
- `status()` answers from the last settled folder read while another call holds the sync queue,
  instead of waiting behind it. (#36)
- A route that lost an early segment of this device's own feed gets it back at the next catch-up,
  as the full repair did before. (#36)

- A peers-only `leavePool` and `deletePool` reach the members before the device forgets the pool:
  a member that takes the removal or the tombstone forgets the pool or drops the device. A call that
  reaches no member throws and keeps the pool, and a retry skips the members that took it. A
  `removeDevice` in a peers-only pool reaches each member at the remover's next exchange with it. A join
  that replaces a peers-only pool leaves it the same way, so it waits until one of that pool's members
  is reached. (#26)

### Changed

- `SyncReport.changedSegments` and the `changedSegment` refusal come from a full check, at most once
  every 24 hours per pool. Between full checks a folder copy that differs from the archive is not
  read. (#34)
- Chain rules run in one engine, the feed reader. The stored chain keeps what it
  verified and no longer re-applies entries itself, so the two can no longer drift.
- Internal cleanup: recovery routes, offer routes and rendezvous sealing each share
  one code path, and the longest sync, load and chain methods are split.
- Server: any active member may remove a device, itself included, replace the kit and delete any
  file or feed. A legacy `owner` entry changes nothing, and no entry waits for a device the server
  has not seen. (#37)
- Any active member may remove a device, make a recovery kit, veto a recovery, replace the kit,
  rotate a due key, delete the pool and leave. A leave while other devices remain no longer throws:
  the pool goes on without the leaver. The most senior member removes lapsed invites and re-seals a
  removed device's records. When two members rotate at once, the more senior rotate settles the
  epoch and the other device follows it. (#37)
- Every chain fork after genesis has a winner, the same on every device whatever order it read the
  entries in. An entry that more than half of the members active before it acknowledged wins, an
  entry whose own signer acknowledged a sibling loses, and the rest settle by a total order that
  ends in the hash. Three removals in a cycle and two entries of one member no longer stop the
  chain. A removed device can no longer win a seq with an entry it signed after acknowledging the
  honest one. (#38)
- A device whose stored head lost a fork follows the winner instead of holding its writes. A
  removal, leave, kit, veto or delete that loses its seq is written again on the new head, up to
  three times. A leave or delete whose device is gone is applied by the most senior member. (#38)
- Records sealed under a key that lost a rotate fork are sealed again under the current key by
  their writer, or by the most senior member when the writer was removed, so no member loses them.
  (#38)
- A delete's tombstone carries a copy of the deleter's chain, so a device that never read the
  deleting member's admission still applies it. (#38)

## 1.4.0 - 2026-12-23

Security and usability fixes from an audit of the package and the server.

### Breaking

- Plain `http` is refused everywhere, loopback included: `SyncConfig.server`, `SyncApi`, server
  routes in welcomes and route records, `WebDavStore` and the package's https client. A local
  server goes behind TLS; `tool/dev-server.sh` now serves `https://localhost:8443` and prints the
  certificate to trust.
- `joinPool` on a device already in a pool needs `confirmReplace: (currentKeyword) => bool`.
  Without it, `AlreadyInPoolException` before any offer opens. A false answer cancels the offer
  and keeps the old pool and its data.
- `IncomingWelcome.folder` is removed. The welcome's routes open only in `acceptWelcome`.

### Added

- `IntegrityException.code`: `rolled_back` when a route rolled back this device's own feed,
  `blob_missing` when a blob chunk is gone. Apps branch on the code, not the message.
- `RouteUnavailableException.code` and `.cause`: a server's `rate_limited`, `server_busy` or
  `quota_exceeded` refusal keeps its code and its `SyncApiException`.
- `FeedArchive`, `TlsFailure` and `OpenSslFailure` are exported.

### Security

- Sign-in is bound to the server: the signed message ends with the server's origin, so a server
  that relays another server's challenge gets a signature the real one refuses.
- A welcome is not acted on until the person confirmed the digits: no route it names is opened
  or contacted, and no file moves into the device folder, before `acceptWelcome`.
- A server route in a welcome or a route record must be https with no path.
- A device pins the genesis entry it verified. Another genesis planted in a folder is ignored.
- Chain entries with keys of the wrong size are refused.
- A kit entry closes a recovery the previous kit opened, in every pool.
- A member cannot drop routes by writing one route record. A held route goes only when its own
  record is deleted, and a delete of every route is ignored.
- Member records are read only from the device itself or the member that admitted it.
- A device's own segment path holding bytes it never signed is overwritten from its archive.
- Peer dials resolve names and numeric IPv4 forms first and refuse unspecified, link-local and
  multicast addresses.
- A new device's join snapshot is held to its device folder's `FolderLimits`.
- Empty non-final peer chunks are refused.

### Fixed

- A member could not add a device over the direct path in a pool with both peers and a server
  route: it wrote the offer's files to the pool's routes. They now stay with the session.
- `admitDevice` waits for a running sync, so two appends cannot take one sequence number.
- A socket write to a peer that stopped reading fails after 20 s with `PeerException`.
- A recovery clock no longer falls back to the replica's file time while the pool has a route.
- `SyncReport.oversized` lists a record too big to sync, which stays dirty while the rest of the
  batch syncs. The sync threw `RecordTooLargeException` before.

### Server

- Sign-in verifies the origin-bound message: the signature must name `KODSYNC_PUBLIC_ORIGIN` or
  `https://` and the request's Host. The form of earlier libraries, without an origin, still
  verifies.
- Only the owner deletes the whole `feeds` folder; a member deleted every feed with one call.
- An older `kit` or `owner` entry, carried again by a snapshot or replayed, no longer undoes a
  later one. A removed device id is never invited again, even after its device row is swept.
- The owner cannot remove itself while other devices remain.
- Device ids in chain payloads must be 22 characters of base64url.
- A blob chunk must be one P3 envelope of 4 MiB content.
- Each pool file costs at least 1 KiB of the pool's quota, so empty files cannot fill the store.
- A write to a held path answers `409` before the signature check, so a device that rekeyed can
  republish its old segments. Segment and chain entry signatures are checked before the write lock.
- `DELETE /v1/offers/{id}` is rate limited and checks the owner token, in constant time, before
  the write lock. Relay connects are limited to 60 a minute per site. Offer file writes are 40 an
  hour per address, up from 5, so one home can pair several devices.
- File writes to a pool on a retired protocol answer `426 protocol_retired`, as documented.
- `KODSYNC_PUBLIC_ORIGIN` refuses `http://`. An admin token needs 16 different characters.
- The bundled proxy takes 8 MiB bodies on the pool file route, the server's own cap; the old 5 MiB
  exception matched no route. The sign-in limit covers kit reads in place of a dead path.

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
