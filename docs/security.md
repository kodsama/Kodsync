# Security

<img src="brand/mark.svg" alt="" height="64" align="right">

What Kodsync protects, against whom, and where it stops. The byte-level design is in
[protocol.md](protocol.md).

## Goal

Only the devices in a pool, and whoever holds the pool's recovery kit, can read the pool's data.
The server, its operator, anyone who copies its database and anyone on the network see sealed
bytes and the metadata listed below, and cannot forge data, keys or members.

## Assumptions

- The platform keeps the device's private keys and the pool's epoch keys in secure storage
  (Keychain, Android Keystore, Credential Manager, libsecret). A device whose storage is
  compromised gives up everything that device holds.
- TLS 1.3 protects transport. The package refuses plain `http` except on loopback.
- The device loads OpenSSL 3.5 or later: the bundled 4.1.1 unless the app supplies its own (the
  package refuses older versions).
- The person compares what both screens show while adding a device.
- Native apps keep keys in the platform's secure store.

## Who can do what

| Actor | Can | Cannot |
| --- | --- | --- |
| Network observer | See that a device talks to the server, sizes, timing | Read or change anything (TLS) |
| Stolen server database | Public keys, sealed records, wraps, sealed offers, activity days, counts | Open anything: no password hash or verifier exists to guess against; recovery keys come from 256 random bits |
| Server operator | Delete pools, withhold or replay old records, stall rotation, see metadata, refuse service | Read data, forge a record or a delete, add an epoch key, add a member that devices accept, step into an offer without its secret |
| Someone who sees the offer QR in its 10 minutes | Read the new device's name and platform, race the real member to answer it with a pool of their own | Read the member's pool; the confirmation digits and keywords differ on the two screens (see below) |
| Removed device | Keep every record and key it already had | Use the server (refused at once), read anything written after the removal's rotation lands |
| Removed device plus server operator | Keep reading what it already held. Mint a next epoch, or re-admit itself: the chain refuses a rotate or an add by a device that is not active | Read writes sealed after the removal's rotation lands, or any epoch the chain does not carry. Until then, if the remover went offline mid-call, new writes are held rather than sealed under the old key (see Stalled rotation) |
| Holder of the recovery kit | Join the pool and read everything. In a peer pool, the words read nothing until a member countersigns the recovery | Nothing less: treat the kit like the data itself |
| Quantum computer, now or later, with recorded traffic and a copy of the database | Learn metadata and sizes. Nothing recorded rests on a scheme it breaks: transport is ML-KEM-1024 (`MLKEM1024`) under AES-256-GCM, and stored wraps and records are AES-256 | Open a stored wrap (each also needs a 512-bit epoch secret or the 256-bit words), read a record (512-bit epoch secrets under AES-256-GCM) |
| A break of ML-DSA-87 or ML-KEM-1024. There is no classical fallback: there is no second algorithm to fall back on | ML-DSA-87: forge chain entries, feed segments, sign-ins, entitlement tokens and peer certificates, and add a device that later rotations wrap keys to. ML-KEM-1024: open recorded TLS sessions and the KEM half of a wrap | Open a stored wrap or record, which also needs a 512-bit epoch secret or the 256-bit words. Break the AES-256 seals |
| Thief of a session token | Read pool info and write sealed garbage for up to an hour | Delete the pool or remove a device (both need a fresh signature by the device key) |

## Controls

- Stored data depends on symmetric cryptography only. Records are sealed under 512-bit epoch
  secrets. Every wrap of an epoch key mixes in a symmetric secret the recipient already holds: the
  previous epoch key for a device, a key derived from the kit for the recovery kit. Breaking every
  public-key algorithm in a recorded wrap still leaves a 512-bit symmetric secret to find.
- Algorithms are CNSA 2.0 only, with no switch: ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204),
  AES-256-GCM, AES-256 key wrap (RFC 3394), SHA-512, HMAC-SHA-512 and HKDF-SHA-512. Nothing else
  seals, signs or derives keys, and nothing else is offered on the wire or accepted on read. The
  inventory below lists the hashes used for non-security purposes. Containers are standard CMS
  (RFC 5652, DER): P1 SignedData with ML-DSA-87, P2 AuthEnvelopedData with a KEMRecipientInfo
  (ML-KEM-1024, HKDF-SHA-512), P3 AuthEnvelopedData with a KEKRecipientInfo (AES-256 key wrap,
  AES-256-GCM), and
  P4 RFC 5958 key packages. The layouts are in [protocol.md](protocol.md).
- Nothing negotiates an algorithm: public keys are raw, fixed-length byte strings (2592 bytes for
  ML-DSA-87, 1568 for ML-KEM-1024), and a key of any other length is refused. No reader exists for
  another seal, KDF or key type, so a downgrade has nothing to land on.
- Asymmetric key seeds come from libcrypto's DRBG (`RAND_bytes`, through `OpenSslRandom`) and never
  from a KDF, as FIPS 204 and FIPS 203 ask. Symmetric keys come from HKDF-SHA-512.
- Moving a device to new keys is `rotateDeviceKeys`, which schedules a pool key rotation because
  the old keys may have leaked. A new algorithm set needs a new protocol number, which a pool takes
  through a future protocol upgrade. Kits move with `newRecoveryKit` and `confirmRecoveryKit`.
- The package checks its ML-KEM-1024 and ML-DSA-87 code against NIST's ACVP vectors. Independent
  Rust crates (`ml-kem`, `ml-dsa`) agree with it on fixed-seed keys, ciphertexts and signatures in
  both directions: `server/tests/pq_interop.rs` and `kodsync/test/pq_interop_test.dart` read the
  committed vectors in `kodsync/test/vectors/`. The package opens the P1 and P3 output of OpenSSL
  3.5.9 (`kodsync/test/vectors/cms/`, `kodsync/test/cms_test.dart`). In the other direction,
  `server/tests/cms_openssl.rs` checks the package's P1 signature in Rust, and the `openssl cms
  -verify` check on that output is run by hand, not in CI. The server also verifies the package's
  signatures in every end-to-end run.
- The client's primitives are OpenSSL's libcrypto, called through `dart:ffi`: ML-KEM-1024,
  ML-DSA-87, AES-256-GCM, AES key wrap (id-aes256-wrap), HKDF-SHA-512, HMAC-SHA-512 and SHA-2. The
  Dart code holds no primitive of its own, and the package vendors no crypto beyond the bundled
  OpenSSL build.
- The offer secret (256 bits, in the QR only) is never sent to the server. The hello and the
  welcome are sealed with keys derived from it, and the welcome also with a fresh KEM
  encapsulation, so the server cannot open or replace either. A recorded welcome still needs the
  secret even if every public-key scheme breaks.
- A peer offer cannot rest on a key both sides already trust, and the CNSA 2.0 TLS profile forbids
  authentication by pre-shared key alone. So the new device presents a self-signed ML-DSA-87
  certificate, and the QR carries the SHA-384 of its raw key (offer QR version 3). The member pins
  that key, then sends HMAC-SHA-512 over a TLS exporter value (`kodsync offer proof`) as its first
  bytes. The fingerprint authenticates the joiner to the member, and the proof, which needs the
  offer secret, authenticates the member to the joiner. The exporter value ties the proof to one
  session, so a recorded proof does not replay. Only someone who saw the QR can take part.
- Both screens show six confirmation digits derived from the secret, the hello, the member's
  answer and a nonce `N` that the new device commits to in its hello and reveals only after it
  holds the answer. The answer is fixed before `N` is revealed, and `N` is 256 bits, so an
  attacker who holds the offer secret gets one try per offer and cannot grind answers until the
  digits match. The member refuses a reveal that does not match the commitment.
- The digits come before any key. The member seals the welcome, and so the pool's keys, only
  after the person confirmed both screens match, and the server takes a welcome only after the
  answer and the reveal (`409 offer_unconfirmed`). A party that relays the code, such as an app's
  own backend, and answers or reveals in place of a real device makes the digits differ, and the
  member sends nothing. `acceptWelcome` also refuses unless the person's confirmed digits match.
- The person confirms the digits on both devices. The new device's confirmation is what stops a
  holder of the QR who answers first with a pool of their own: the real member shows no digits
  (`offer_taken`), so the person refuses on the new device and it accepts nothing. The answer
  names the pool and member that will welcome, and the digits cover it, so the new device also
  refuses a welcome from anyone but the member that answered, even one written by another
  holder of the QR into a shared folder.
- One offer travels on every route the new device has (server, direct listener, shared folders),
  so a holder of the QR may answer on a route the real member does not use. That changes nothing
  above: the first answer on any route fixes the route and the digits, and the new device closes
  the others at once. A welcome must also fit its route: the server carries only hosted pools and
  a shared folder only a folder pool, so a welcome that claims another kind is refused before its
  keys are read.
- During an offer the new device listens on every interface, as it cannot know which network the
  member shares. A device that can hold no folder or peer pool (no `deviceFolder`, no
  `openFolder`) opens no listener. A connection there gets nothing until it pins the device's key and proves the
  offer secret; at most eight handshakes run at once, each under a deadline, and the listener
  closes when the offer ends or its first answer comes on another route.
- Confirmation digits are a human check, not a cryptographic one. Six decimal digits carry about
  20 bits. The commitment fixes the welcome before `N` exists, so an attacker gets one guess per
  offer: a second welcome for the same offer needs the member to approve again, and each approval
  gives fresh digits. To keep that one guess, `acceptWelcome` refuses every later attempt on an
  offer once one digit check has failed (keyed by pool, joining device, invite time and server).
  The record lives in the running client only, so a restart forgets it; apps should not rely on a
  restart to retry. The keyword and the names on both screens are the defence against a race the
  attacker wins; the digits add nothing there beyond the one guess.
- Plaintext is padded into buckets before sealing (Padmé for `normal`, powers of two from 4096
  bytes for `high`), for records, hellos, welcomes and backups.
- Blob chunks are each sealed under a random key that travels only inside a sealed record, and
  bound to their pool, blob id, position and count. A chunk moved, truncated, extended or altered
  fails to open, and the file's SHA-512 covers the whole. Every chunk is padded to 4 MiB, so the
  server cannot tell the last chunk from the others.
- The recovery kit is 24 words (256 bits of entropy). Two independent HKDF-SHA-512 outputs come
  from them: a kit id, which names the kit package, and a key that opens it. The kit's own ML-DSA-87
  and ML-KEM-1024 keys are random, not derived from the words. They sit in a key package (P4)
  sealed under the words' key (P3), and the chain carries that package. The server hands it out by
  kit id, rate limited. At 256 bits the words need no stretching, so a stored package gives a
  guesser nothing to grind.
- Each epoch key after the first carries an HMAC made with the previous epoch key and with the chain
  head of its rotate entry. A device accepts epoch `e > 1` only when its verified chain holds a rotate
  entry for `e`, written by a member active at that point, whose `SHA-512(auth_e)` matches the wrap's
  auth. A removed device holds the previous key but cannot write a rotate entry, so it cannot mint an
  epoch the chain does not carry. The kit's epoch-1 wrap carries an HMAC keyed from the kit, so
  recovery refuses a first key the server sealed to the kit itself.
- A signing key changes only when the verified chain says so. A `signature_invalid` answer makes the device
  try its pending pair, left by an interrupted rotation, but it installs that pair only when its verified
  chain holds the rekey entry for that key. Otherwise the device keeps the current key and reports the
  failure. A server can refuse sign-in, but it cannot make a device sign with a key the chain does not record.
- A device forgets its pool keys only on proof of its removal. A `410 device_removed` answer carries the
  signed remove entry that removed it. The device forgets only when that entry is newer than its verified
  head, names it, and is signed by the owner or by the device itself under the key its chain holds. Any
  other `410` keeps the keys and reports a server fault. A server can refuse a device, but it cannot make
  a device drop its keys without an owner's removal, which the owner's key signed.
- Every device keeps a verified chain. Clients read it from genesis when they join or recover, and
  page it forward on every sync. Each entry must extend the head the client holds (sequence, previous
  hash), carry a signature by its actor's key as the chain holds it, and be allowed for that actor.
  A server that rolls the chain back, or shows another chain at the held head, is refused.
- Membership, owner, the kit's public keys and the epoch bindings come from that chain. The server's
  device list must agree with the chain on every sync: an active member the server does not list, or
  a listed device with other keys, pauses sync. Sealed `_ks.member` records keep only the display
  name, app and library versions and the protocol range; they confirm nothing.
- A joining device checks its welcome against the chain: the welcome's head hash must be the chain's
  entry at that sequence, the inviter must be active at that head, and that entry must admit the
  joiner's keys. Epoch keys in the welcome are checked against the chain's rotate entries. The epoch 1
  key must name the pool, as feed reads check it: a welcome whose naming key differs is refused.
- Recovery opens with a kit-signed recover-start, which gives the device no session, no wraps and no
  device row. The recover-start is verified under the kit the chain holds (genesis or the latest kit
  entry), so words that match no recorded kit cannot open a recovery. Only the kit's recover-complete
  admits the device, and the server accepts it only after the wait has passed by its own clock. The
  device reads the chain from that response's session before it keeps anything.
- Members see every open recovery on sync and may veto it. A veto refuses the device and holds the
  pool to no new recovery until the owner's kit entry replaces the refused kit.
- A completed recovery spends the kit as a veto does: the words that recovered once open no other
  recovery. The recovered device holds new words from the moment it completes and makes them live
  with `confirmRecoveryKit()`. Until then the pool cannot be recovered at all.
- The recovery kit is the pool's root credential: it reads every epoch from the floor up, adds a
  device after the wait, and replaces itself. Its controls, in order:
  1. The wait. The server's `KODSYNC_RECOVERY_WAIT_HOURS` (default 72) sets it, and clients refuse
     anything under 72 hours whatever the server says.
  2. Veto. Any active member who syncs within the wait refuses the recovery, and then holds the
     pool until a kit replaces the refused one.
  3. Alert. Each sync shows every open recovery to every member. The server sends no push
     notice, so an app should surface an open recovery as soon as it can, and a member that stays
     offline for the whole wait gets no warning.
  4. Client minimum. The 72-hour floor above holds on every device, so a lowered server setting
     cannot shorten a recovery that a current client would accept.
  5. Replacement. A new kit cancels any recovery the old kit left open, and only the owner may
     replace it, spent or not. A member cannot take the kit slot after a veto or a completed
     recovery: that would let it recover a device of its own and become owner.
  6. Age. `status()` reports `recoveryKitOld` once the kit is older than a year, so the app can ask
     the person to make a fresh kit and retire the old words.
  Residual: if every member stays offline for the whole wait, the recovery completes silently. A
  holder of the words can then take the pool. Keep the words offline and in one place.
- The wait is measured on the server's receipt times, which travel with each chain entry. Every
  client refuses a recover-complete received less than 72 hours after its recover-start, whatever
  the server's `KODSYNC_RECOVERY_WAIT_HOURS` says; the server logs a warning at startup when that
  setting is below 72.
- Residual: the receipt times are the server's word, so a server that forges them, or a device that
  refuses the chain after the complete response, leaves that device active server-side until a
  member removes it. Only the words holder can make the kit's entries, so a compromised server cannot
  complete a recovery without the kit.
- A kit replacement closes any recovery the previous kit left open. The chain rule clears it, and
  the server deletes its open-recovery row in the same write. A recovery started under the old kit
  cannot be completed under the new one, and a fresh recovery under the new kit may start at once.
  A member veto still closes a recovery too, and holds the pool until a kit replaces the refused one.
- The welcome and the chain are checked in the joiner's own process; a server that lies about the
  chain can make a join fail, but cannot make a device accept a membership or key the chain does not
  carry. It can still withhold entries, and a device that has not yet synced cannot tell a withheld
  entry from one that never existed. A fork between members is caught only as Fork detection
  describes.
- Writes are re-checked inside the write transaction, so a device removed while its request
  waited for the lock cannot write.
- Forks in the membership chain are settled by who signed: a removal beats the entries
  of the device it removes, the owner beats members, the kit beats members, and membership changes
  between ordinary members stop the chain, except two members' rotates (the smaller hash wins) and
  adds of different devices by different members (all applied); see the fork rules in modes.md. A removed device cannot keep an entry by signing many
  candidates. Every fork is reported with all its entries.
- Deleting a pool and removing a device need a fresh signature by the device key on top of the
  session token, so a leaked token cannot destroy anything.
- An offer has an owner token (64 random bytes), a secret only the new device holds; the server
  keeps its SHA-512. Someone who sees the QR can read the hello, but cannot cancel the offer or take its welcome.
- The recovery limit per pool counts only attempts whose signature holds, so a stranger who knows
  a pool id cannot lock its kit out.
- Ids of deleted pools are never reused: a device still holding an old cursor cannot land in a
  new pool under the same id, and an entitlement token bound to the id stays single use.
- Record inflating stops before any write would pass 8 MiB, so a small record cannot allocate more.
  A backup restore has its own 256 MiB cap.
  Pulls and push conflicts read record sizes before loading records, and stop near 8 MiB.
- A record nobody can open is skipped and counted (`SyncReport.unreadable`), so one bad record
  cannot stop every device. A local edit made during a sync is held against a newer remote copy
  and settled through `resolve`, never overwritten unseen.
- Joining stores the new keys before erasing old data and finishes an interrupted erase before
  anything else syncs.
- Load shedding: live challenges and offers are capped per source (IPv6: per /48) and in all (`503 server_busy` past
  `KODSYNC_MAX_CHALLENGES` and `KODSYNC_MAX_OFFERS`), requests past
  `KODSYNC_MAX_CONCURRENCY` in flight are refused at once, live change streams are capped per
  device and in all (`KODSYNC_MAX_STREAMS_PER_DEVICE`, `KODSYNC_MAX_STREAMS`), and expiry sweeps
  delete in short batches.
- Several processes on one Postgres database share their state through the database alone. The
  notices they pass each other (`NOTIFY`) hold a pool id and a counter, never content. The
  database URL carries the database password, and sqlx encrypts the connection only as the URL
  asks: set `sslmode=require` (or stricter) whenever the database is not on the same host.
  `verify-ca` and `verify-full` check the certificate against the Mozilla root set; a private
  CA needs `sslrootcert=<pem file>` added to the URL. The bundled Postgres container serves no TLS, so `sslmode=require` fails
  there; keep that container on the private compose network.
- Live change streams carry counters only. A stream closes when its device is removed, its pool
  is deleted or its session expires, and a removed device's next reconnect is refused. A stream
  is opened with the session token alone, as a pull is: it reveals nothing a pull would not.

- Rate limits key IPv6 clients by /64. The intake layer reads a request body before the limits
  check, so a refused request has already cost its body, within the budget below. It refuses a body that declares more than the route takes, and reads the rest as it arrives within a
  per-site memory budget (IPv6: per /48), stopping one byte past the route's size cap. A client
  that has not sent a whole request head 10 seconds after connecting, or after its last response,
  is dropped. Failed admin logins are limited to 10 a minute per address. The server refuses records whose envelope
  version or flags it does not know.
- The sync container runs without Linux capabilities, with a 1 GiB memory limit and 256 processes,
  on base images pinned by digest.
- The client never follows redirects (the bearer token would follow them), and never follows a
  server that reports an older protocol than the pool reached.
- Records are bound to their pool, their opaque id and their epoch through the P3 key identifier
  and the HKDF context of their key, so a ciphertext moved to another slot fails to open, and the reader recomputes the opaque id from the sealed collection and id. Deletes are
  sealed tombstones.
- Sign-in is a signature over a single-use server challenge; tokens are 64 random bytes, last one
  hour and are stored as SHA-512.
- Activity is kept as days. IP addresses are never stored. On both backends the rate limiter keys
  its buckets by HMAC-SHA512 of the address under a random secret in `server_secrets`, and the
  `source` columns of challenges, offers and presences hold those keys, so a database copy reveals
  no address without that secret; the secret is as sensitive as the database, so keep backups
  private.
- Offers expire after 10 minutes and work once; invites after 15 minutes.
- A folder or peer invite that never writes a segment is lapsed 15 minutes after the segment
  that carries its add entry was received, by the provider's file time. Readers leave a lapsed
  invite out of the epoch acks that key drops wait for. The owner then writes a signed remove
  entry for it, which rotates the epoch. A device that has written any segment is never lapsed.
  The chain alone does not show whether a device has joined, so the clock and the proof check
  are the writer's; a later reader verifies only the owner's signed remove.

Hosted pools use the same rule. An active device whose add entry the server received more than
15 minutes ago is lapsed unless the owner holds signed proof of join for it. Proof is a chain entry
the device signed, or a verified epoch ack from it that the owner kept. The server's device list
never proves a join: it only selects which devices are checked. Only the owner writes the removal.
A device the server has dropped but that has signed proof is kept, and the sync reports it as
`unlistedDevice` in `serverWarnings`.
A server that hides a freshly joined device together with its acks can get it removed by the
owner; that is a denial of service the server could cause anyway, and it is visible. The removed
device cannot be admitted under its old id (`docs/modes.md`, the add rule), so it clears its
keys and pairs again as a new device with a new id.

The window compares the server's receipt time with the local clock. A clock that runs fast or slow
by `d` shifts the window by `d`: a device may lapse up to `d` early or late.
- Nothing on the new device is wiped until the new pool has accepted it.

## Recovery clocks

A recovery of a device in a folder pool completes once 72 hours have passed on the provider's clock.
A member countersign does not shorten that wait. It is needed only when an active member has written
a segment past the recover-start, which stops the provider clock from completing it alone. Each clock
is trusted as follows:

- **Member countersign**: the member's own clock, from its first sight of the recover-start entry.
  The member signs nothing before 72 hours have passed on that clock, and a member that was offline
  for the whole window signs nothing and vetoes nothing. In a folder pool the member's clock does not
  set the wait; a fast member clock only makes the countersign arrive early, not the completion.
- **Folder pools, no member**: the storage provider's modification time of the recover-start
  anchor (`recover/<hash>.start`, written once when the start is published), against the provider's
  own time for a probe file written and removed at the read. The recovering device
  trusts the provider's clock, not its own. The provider sets those times, so it could backdate
  the anchor. The provider clock therefore completes a start only while no active member has
  written a segment past it; after that, only a countersign completes it. A local or OS-synced folder has no provider clock:
  its file times are the device's own, so there the wait is a device policy and a holder of the
  words can skip it.

A peer pool has no clock. Its recovery completes only with a member's countersign, and the chain
refuses a complete without one.

Holders of the 24 words who also control a folder's provider clock can complete a recovery early.
The countersign path needs no outside clock. Status: the member countersign, the chain rules and the
folder clock (`folderRecoveryClock`, `WebDavStore.modifiedMs`, `DirectoryStore.modifiedMs`) are
built.

## Forward secrecy

What a removal protects, and from when:

- **Content.** A record is re-sealed under the current epoch after each rotation (see
  [Protocol](protocol.md#forward-secrecy-re-seal-acknowledge-drop)). Each device then drops the
  epoch keys below the record floor, which the server raises once every active device has
  acknowledged the current epoch. From that point a device that later leaks its keys cannot open a
  record that was sealed under an older epoch, because it no longer holds that epoch's key. The
  same holds for a removed device's copy of a record it could read: the record it can read is
  replaced, and the server refuses writes under the old epoch after the grace period.
- **Record ids and the keyword** use the pool's naming key, derived once from the first epoch key
  and carried in every wrap. The naming key stays with each device. So a leaked device can still
  tell which record id belongs to a collection and local id it guesses. Forward secrecy covers
  content, not ids. Ids and the keyword are not secret from a device that once held the pool.
- **Blobs.** A blob's chunks are sealed under a per-blob key, random, carried in the record that
  names the blob. The record is re-sealed, so the reference is still the same, but the blob key is
  not replaced. Forward secrecy for a blob holds once every record that names it is re-sealed, and
  the epoch keys from before are gone. Until then a device that kept old keys and the old record
  can still read the blob's key and chunks, as it could before the rotation.
- **Recovery kit.** A spent kit, after a veto or a completed recovery, gets no wrap of any epoch
  rotated after it was spent; the kit that replaces it is wrapped every epoch from the floor up.
  The kit gets wraps for every epoch from the record floor up, and the server
  deletes the older ones when the floor rises. A kit holder therefore reads the current epoch and
  any epoch the floor has not passed. It does not get the epochs below the floor, so it loses no
  current data. A holder who saved old wraps, or old epoch keys from a device, keeps those epochs.
  Recovery needs the kit's current wraps only, so a recovered device reads every live record.
- **Joining and recovery.** A device that receives its first epoch above the floor has no earlier key
  to check the epoch's auth against. It checks `SHA-512(u32(e) || PK_e || auth)` against the chain's
  rotate commitment and accepts the key. The commitment names the key, so a key substituted for the
  committed one is refused. It is signed by an active member, as any rotation is, so this trusts that
  member to have chosen the key, as it already does for every rotation. A server cannot
  forge that wrap, since it is sealed to the new device.
- **Window before the floor rises.** A device acknowledges an epoch once its records are re-sealed,
  but keeps its older keys until the floor has passed them. Until every active device has
  acknowledged, the floor stays where it was, and the older keys still work for the kit.
- **Rotation on removal.** Removing a device rotates the epoch in the same call when the remover
  holds the current key and either the recovery kit or sees the kit spent. Otherwise, or if that
  rotation fails, the pool stays
  due and the removal call says so when it can. While a rotation is due, every device holds its new
  writes and re-sealing, from the moment it sees the rotation due, so no data is sealed under a key
  a removed device may hold. Pending writes are pushed once the rotation lands.
- **Window that remains.** If the remover goes offline before its rotation lands, writes stay held
  until a member that holds the current key syncs and rotates. Records pushed under the old epoch
  before the removal stay readable to the removed device, as the first row above says.

## Fork detection

The server can show two devices different histories of the membership chain. Every record names
the chain head its writer had verified when it sealed the record: the sequence and hash. A reader
checks that head against its own verified chain, which keeps the hash of every entry it verified.

- A head whose hash differs from the reader's entry at that sequence is a fork.
- A head past the reader's chain is read after a fetch. It is a fork only if the chain still does
  not reach it. A stale device that catches up reports nothing.
- A fork is not applied: the record is skipped, its rev is not stored, and nothing from it reaches
  the app. The evidence (record id, writer device, writer head, and the reader's hash at that
  sequence, or none) goes into `SyncReport.forks` for that sync and into `PoolStatus.forks`. It is
  kept across restarts and is not cleared by a later answer.

What the evidence proves: the seal is the pool's key, so the server cannot forge a head, and the
writer named a head that is not on this device's chain. The evidence is two hashes, not a signed
entry, so a device cannot show a third party the other chain's entries from it alone.

Measured bound: a fork is found by the first member that reads a record written after the fork
point on the other chain. A pool whose members write nothing after a fork stays hidden until a
member writes. Signed head acknowledgements, which would bound this further, are not in protocol 2.

## Withholding

The server can keep a device from seeing new data. Devices refuse what they can detect; what they
cannot detect is listed under Limits.

- **Rollback refusal.** Each device stores the highest epoch and the verified chain head. A later
  answer below the epoch raises `IntegrityException`, and so does a chain that is shorter than the
  one verified. The counters survive a restart. They are raised only from verified data, never from
  a server claim:
  - the chain head is the verified chain, read entry by entry;
  - the epoch is raised only to the chain's epoch once the wrap for it has opened.
  A record seq is not refused on. Record seqs are server-assigned and unsigned, so a forged seq
  would otherwise lock out every honest answer. The device raises its record seq only from records
  it received and opened, or already holds at that rev. A record head below that seq, or above it,
  is reported in `SyncReport.serverWarnings` and `PoolStatus.serverWarnings`, and nothing is stored
  from it. A claimed epoch or chain above what was verified is reported the same way.
- **Pool protocol.** A server answer never changes the stored protocol. A protocol above this
  build's maximum makes sync throw `IncompatibleProtocolException` (update required). Nothing is
  stored, so the next answer that reports a supported protocol clears it. A protocol above the
  stored one, but within range, throws `IntegrityException`: the verified chain never raises the
  stored protocol in this build.
- **Stalled rotation.** While a rotation is due and has not landed, the device holds its writes (see
  above). The records stay pending and the sync report says `writesHeld`. They are pushed once the
  rotation completes. Due is read from the verified chain alone: a remove or rekey entry that leaves
  other active devices makes the next epoch due, and a rotate entry clears it. The server's
  `rotationDue` flag and `currentEpoch` cannot hold writes or steer a rotation. A server that claims
  either one against the chain is reported as `rotationDue` or `currentEpoch` in `serverWarnings`
  and otherwise ignored. A server that hides a due rotation does not stop this device from rotating
  it. The epoch is the one of the last rotate entry whose key the device opened.
- **Overwritten segments.** A folder copy of a segment that differs from the device's archive is not
  read. The archived copy stands in for it, so one overwrite does not stop sync for the pool, and the
  segment is reported in the sync report's `changedSegments`.
- **Freshness.** `PoolStatus.lastFullSync` is when the device last read the pool to its end. Anything
  it shows may be older than that. A device that has not synced for long cannot tell that the
  server is hiding newer writes.

What is closed: a rolled-back answer is refused; a device holds writes it would seal under a key a
removed device may hold; forward secrecy covers content from the floor's rise.

What is not closed:

- A server that withholds from a device that has not synced yet. The device cannot tell a withheld
  entry from one that never existed, and its first answer is accepted.
- A server that keeps the device's counters high by replaying an answer it held earlier. That answer
  is accepted, because no newer one shows it is old.
- A fork that no record has crossed. Records carry the writer's head, so a fork shows once a member
  reads a record written on the other chain. Until then it is hidden. Protocol 2 has no signed head
  acknowledgements, so a member cannot prove another member's view of the head.
- A server that stops the floor from rising by never delivering an ack. Devices keep their older keys
  for longer, and the kit cannot shed the older wraps. Stored content stays readable by devices that
  hold those keys.
- A server that withholds a device's wrap for an epoch the chain carries. The device holds its
  writes, and its pull stops at the first record sealed under that epoch, so it can re-read it once
  the wrap arrives. Later records wait behind it. This is a stall the server could cause anyway;
  no record is skipped and nothing is sealed under an older key.
- The rotation hold uses the device's own clock. A device whose clock is set back holds writes for
  longer, not shorter, so it fails safe.

## Limits

- **Hostile folder**: the folder provider and any writer can list, rename, withhold, delay or
  overwrite files, and see their names and sizes. Reads are capped (see modes.md, Personal
  storage), so an oversized file or listing refuses its feed rather than exhausting memory. A
  removed device's files stay in the folder and cost each sync a download up to the cap. Links
  inside the folder are not followed and written files are owner-only where the platform has
  file modes. Device ids are checked at admission, so a stranger cannot pick a path. A WebDAV base
  URL with userinfo is refused: credentials go only in the explicit `headers` parameter.
- **Keyword**: 22 bits. A person recognises it; an attacker can make pools until one matches. It
  is not a cryptographic check. The offer secret and the confirmation digits are.
- **Offer race**: whoever sees the QR within its life and runs a pool on the same server can
  answer first. The new device then shows confirmation digits that match no member's screen, and
  the real member reports `offer_taken`; no member's keys are sent. Apps must show both screens
  and ask the person to confirm on each that the digits match; the new device accepts nothing
  until the person confirmed on it. The digits are six decimal
  digits and the commit-then-reveal step allows one try per offer, so they stop a live race and
  grinding, not repeated fresh offers.
- **Rotation versus a colluding operator**: see the table. The operator can also replay a removed
  device's old member record, since record revisions are the server's to assign. Fixing both
  needs signed membership history, which protocol 2 does not have.
- **Availability and freshness**: the server can drop or roll back data. Devices keep their own
  copy. The conflict rule (`lastWriterWins`, which the app calls from `resolve`) never lets an older
  `modifiedMs` replace a newer one when both sides hold a change. A remote record at a newer rev with no
  local change is passed to `applyRemote` as it arrives, so a server that replays an older valid copy at a
  higher rev gets it applied unless the app's `applyRemote` checks `modifiedMs` itself.
- **Metadata**: record counts, padded sizes (the bucket: a coarse length class, never the exact length), write timing, device count, platforms, app and
  library versions.
- **Blob metadata**: the server sees each blob's random id, its chunk count, the times chunks are
  written, read and deleted, and which device asked. For `normal` the count reveals the file's
  length to within 4 MiB; for `high` it reveals only a power of two of chunks, a coarse class.
  Blob ids are random and unrelated to record ids, so the server cannot tell which record names
  a blob, though timing may suggest it.
- **Blob keys are not replaced on rotation**: a blob's key lives in its record and is random, not
  derived from the epoch key. Re-sealing the record keeps the key. See Forward secrecy for when a
  removed device's access to a blob ends.
- **Unnamed blobs**: an upload that fails deletes the chunks it stored. One cut off by a crash or
  a lost network leaves its chunks on the server, counted against the quota, until the app frees
  them with `deleteBlobId` using the id `onStart` gave it, or until the pool goes.
 Apps with location data should batch writes on a fixed schedule and mark them
  `Sensitivity.high`.
- **Compression**: deflating before sealing makes size depend on content. Padding into buckets hides
  most of it. Compression attacks need repeated attacker-chosen text in the same record, which these
  apps do not allow.
- **Full members only**: every member, a watch included, holds every key.
- **Recovery kit**: shown once. Lost kit and lost devices mean lost data. The kit is also the
  pool's root credential; see the controls above for what a holder can do and what stops them.
- **Pool creation**: closed unless `KODSYNC_ENTITLEMENT_KEYS` is set or `KODSYNC_OPEN_POOL_CREATION=true`
  is. A public server should set the keys. The gate covers creation only: joins, recovery and writes in an existing pool are not
  re-checked, so a lapsed subscription keeps its pool until the app's backend or an admin acts.
  A leaked app signing key lets anyone create pools for that app until the key is replaced.
  `KODSYNC_MAX_POOLS` caps the number of pools; at the cap creation answers
  `503 server_busy`.
- **Quantum margins**: with every public-key scheme assumed broken, what remains is symmetric:
  512-bit epoch secrets, the 256-bit recovery and backup words (Grover's search needs 2^128
  sequential runs of the key derivation, out of reach), and the 256-bit offer secret, so a
  recorded welcome stays closed too. A removed device that already held epoch keys and also breaks the KEMs could
  open the next wraps; removal assumes it cannot do both.
- **Transport**: all transport is TLS 1.3 through OpenSSL 3.5 or later, with `MLKEM1024` as the only
  key exchange, `mldsa87` as the only signature and `TLS_AES_256_GCM_SHA384` as the only cipher. Session
  tickets, 0-RTT, renegotiation and compression are off. HTTPS checks the server's X.509 chain against
  `SyncConfig.trustAnchorsPem` or the OpenSSL default paths, and checks the hostname. Plain `http` reaches
  loopback hosts only. Peer sessions are mutual TLS: each device presents a self-signed ML-DSA-87
  certificate, and the other side pins the raw key (a dialer pins one member's key, a listener admits
  any active member's key). Kit recovery sessions present the kit key, which members pin to the chain's
  kit. The relay is a WebSocket over TLS (`wss`) that carries the peers' own end-to-end TLS, so the
  relay never holds a session key. Records and wraps do not depend on the transport: they use
  ML-KEM-1024 and AES-256-GCM end to end.
- **Server certificate**: the client needs an X.509 chain with an ML-DSA-87 key to complete the TLS
  profile. No public certificate authority issues one, so the operator runs a private CA and gives
  clients its root in `trustAnchorsPem`. A classical certificate fails the handshake.
- **Side channels**: the package's primitives are OpenSSL's. The Dart code around them has no
  constant-time guarantee, and the compares go through `CRYPTO_memcmp`. Timing attacks need code
  running on the device itself.

- **Folder and peer pools, removal and recovery**: a removed device keeps the epochs it held and
  can still delete files; it does not read later epochs. A rekeyed device's superseded signing key
  signs nothing from the rekey's `fromSeq` on. Residual: in a peer pool a recovering device checks
  the member that serves it against the chain that member sends. A removed device that still holds
  a chain from before its removal can serve that chain and pass the check. The recovering device
  then starts from a stale chain and the epochs the removed device held. It learns the removal at
  its first exchange with an active member, which merges the longer chain; the removal cut drops
  what the removed device wrote after it. The kit gates the recovery itself, so a removed device
  alone cannot start or complete one. The recovery wait is described under
  [modes.md](modes.md#recovery-in-folder-mode) and its clocks below.

### Memory in a garbage-collected runtime

The Dart client zeroes the key buffers it owns when they leave use: epoch keys
and record keys below the record floor, and unconfirmed recovery-kit entropy
once the kit is confirmed or the pool is left. This is best effort. Dart's
runtime can copy a buffer while moving it, a `String` (such as a session token)
cannot be overwritten at all, and the garbage collector frees memory without
zeroing it. Copies made earlier, in swap or in a core dump, stay until the
operating system reuses them. Protection against memory disclosure on a device
therefore rests on the device, not on this library.

## Cryptographic inventory

Every place the package, the server and the bundled deployment use cryptography, for NSA's
advice to inventory cryptographic dependencies. All algorithms in use are quantum-resistant or
symmetric at 256 bits or more. The CNSA 2.0 column says whether the algorithm is on NSA's list;
validation is a separate question, answered under Compliance.

| Primitive | Where used | CNSA 2.0 |
| --- | --- | --- |
| ML-DSA-87 (FIPS 204, pure, empty context) | P1 signatures: chain entries, feed segments, session and delete proofs, epoch acks, entitlement tokens. Peer and server TLS certificates. The release signature (SECURITY.md) | Yes |
| ML-KEM-1024 (FIPS 203) | P2: epoch wraps, welcomes, recovery, anything sealed to a key. TLS key exchange (`MLKEM1024`) | Yes |
| AES-256-GCM | Content of P2 and P3: records, chunks, presences, kit package, backups, folder files, device-local state. TLS record layer | Yes |
| AES-256 key wrap (RFC 3394) | The content key inside every P2 and P3 | Yes |
| SHA-512 | P1 message digest, key identifiers (first 32 bytes), chain and segment hashes, session token storage, offer and epoch commitments, blob digest, release checksums | Yes |
| HMAC-SHA-512 | Epoch auth, recovery auth, the offer proof, rate-limit buckets on the server | Yes |
| HKDF-SHA-512 | Every key derivation: kit id and key, KEKs, topics, record names | Yes |
| SHA-384 | The offer QR's key fingerprint. The TLS transcript hash. Subresource hashes on the Swagger page | Yes |
| SHA-3 and SHAKE | Inside ML-KEM-1024 and ML-DSA-87, as FIPS 203 and 204 define them | Part of those algorithms |
| Random generator | OpenSSL's DRBG (`RAND_bytes`) in the client, `getrandom` on the server: seeds, nonces, secrets, tokens, ML-DSA and ML-KEM randomness | The client's DRBG is OpenSSL's, which a validated build supplies; not validated by this code |
| SHA-256, first byte | BIP39 word checksum (`codes.dart`) | Not a security function: it catches a mistyped word, nothing is hidden or authenticated by it |
| SHA-1 | RFC 6455 `Sec-WebSocket-Accept` (`tls/websocket.dart` on the client, the `axum` and `tungstenite` libraries on the server) | Not a security function: the protocol fixes it, and TLS and the peer pin carry the security |
| SHA-512, first 8 bytes | The Postgres advisory lock key of a pool (`server/src/db.rs`) | Not a security function: no secret depends on it, it only picks a lock number, so a collision makes two writers wait |
| TLS to Postgres | `rustls` with `aws-lc-rs`, when the database URL asks for it. `sqlx` also speaks SCRAM-SHA-256 or MD5 to the database | No: whatever both ends share |
| Platform secure store | Keychain, Android Keystore, Credential Manager, libsecret | Whatever the platform provides |

Tracked, not fixable in this code:

- Public certificate authorities issue no ML-DSA certificates, so a server certificate for the TLS
  profile comes from a private CA.
- The client's cryptography is OpenSSL 3.5 or later (4.1.1 bundled) and the server's is Rust crates,
  outside any FIPS
  140-3 validated module unless the operator links a validated OpenSSL build.
- The server's database link is outside the profile (see the Postgres row above). It carries
  sealed bytes and metadata, as the network does, and the database password.

## Compliance

Kodsync uses the CNSA 2.0 algorithm set and the CNSA 2.0 TLS profile, with no switch to turn
that off. That is the algorithm half of National Security Systems (NSS) compliance. It does not
make a deployment compliant. Three things remain that this code cannot supply:

- A FIPS 140-3 validated cryptographic module. CNSA 2.0 requires NSS to use validated modules. The
  client's crypto is OpenSSL 3.5 or later, which a validated build can supply, and the server's is
  Rust
  crates (`aws-lc-rs` only for database TLS). This release ships neither validated build.
- NIAP evaluation. NSS applications that protect data are evaluated against a NIAP protection
  profile. The app that embeds this package is the evaluated product, so this package is an input
  to an evaluation, not a certificate.
- An ML-DSA-87 server certificate from a private CA. The bundled nginx proxy needs one in
  `fullchain.pem` and `privkey.pem`, and the clients need that CA's root.

The proxy's TLS settings come from `server/proxy/default.conf.template`. The nginx image is pinned
by digest; whether it links OpenSSL 3.5 or later is the operator's to confirm with `nginx -V`.

## Rendezvous

The rendezvous stores sealed presences under opaque topics. It learns that some devices are
online at some addresses, and when. It learns no pool id, and it holds no signing key.

### Without the server

A peer pool runs with no server reachable, and it can be created that way. It has no clock, so its
recovery completes only with a member's countersign. Its members find each other through the
endpoints they remember, and through the rendezvous when a server is reachable.

Kit recovery is the one path where the joiner holds no chain yet. Its presences sit under a topic
and a key derived from the kit id, which the chain carries, so any member or reader of the chain can
read them or post endpoints. The joiner dials with the kit key and accepts the member's key from the
TLS handshake, but only from an active member of the chain the snapshot carries. That closes
off every device that was never a member. A kit session carries the feeds and the recovery entries
only. The epoch wraps reach the joiner over a member session, once a member's chain admits it. A device removed after the snapshot's chain was taken
still verifies, because that chain still lists it as active. Closing that needs a chain head the
joiner can trust, and a peer pool does not carry one.

A remembered endpoint comes from a session a member's key opened: the address that answered, or the
listen endpoint the member sent first in that session. A member can therefore point others at any address it
names, as it can through its presence.

### The relay

With `KODSYNC_PEERS=true`, the server pairs two peers that cannot reach each other and copies their
bytes. The bytes are a peer TLS session and then the peers' sync, under TLS keys the server never
holds, so the operator never sees plaintext, keys or record content. The operator does see, per
pairing: the two source addresses, the times the sockets open and close, the number and sizes of the
frames, and the relay token in the URL. A token is random and sits only in members' sealed presences,
so the operator learns it only as an opaque string. Anyone who has a token can take the listener's
place or hold its slot, but the TLS handshake still needs a member's key, so such a party reads nothing and
the session fails. Limits bound what a single source can do: the caps in server/README.md apply.

### The hole punch and the observed port

The rendezvous answer names the source port of the post, `observedPort`. The server already sees
that port on the socket, so the answer tells the caller nothing the server did not know. A post made
for a punch is an ordinary sealed presence under the pool's topic, so the server still learns only an
opaque topic, a time and an address.

The endpoints a punch uses travel inside the relayed TLS session. Only the two
members of that session learn them. The punch connects the devices directly, so the server never
sees its packets. A device that punches reveals its public address and port to the other member
only, and a member's key is still needed to open the session that carries them.

Endpoints come from other members, so a hostile member chooses where a device dials. The dial
refuses unspecified, link-local and multicast addresses, IPv4-mapped forms included. Loopback and
host names stay dialable, because pools on one machine use loopback and a name is not resolved before
the dial. A hostile member can therefore make a device open a TCP connection to a local port and
send a TLS ClientHello there. It learns nothing back: the session needs the pinned member key.

## Reporting

Report vulnerabilities privately, as [SECURITY.md](../SECURITY.md) describes. Do not open a public
issue.
