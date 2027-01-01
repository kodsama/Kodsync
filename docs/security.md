# Security

<img src="brand/mark.svg" alt="" height="64" align="right">

What Kodsync protects, against whom, and where it stops. The byte-level design is in
[protocol.md](protocol.md). The routes a pool uses are in [modes.md](modes.md).

## Goal

Only the devices in a pool, and whoever holds the pool's recovery kit, can read the pool's data.
A server route, a shared folder, a peer and their operators see sealed bytes and the metadata
listed below. None of them can forge data, keys or members.

## Assumptions

- The platform keeps the device's private keys and the pool's epoch keys in secure storage
  (Keychain, Android Keystore, Credential Manager, libsecret). A device whose storage is
  compromised gives up everything that device holds.
- TLS 1.3 protects transport. The package refuses plain `http`, loopback included.
- The device loads OpenSSL 3.5 or later: the bundled 4.1.1 unless the app supplies its own (the
  package refuses older versions).
- The person compares what both screens show while adding a device.
- Native apps keep keys in the platform's secure store.

## Who can do what

| Actor | Can | Cannot |
| --- | --- | --- |
| Network observer | See that a device talks to a route, sizes, timing | Read or change anything (TLS) |
| Stolen server database | Public keys, sealed feed segments, wraps, recovery files, sealed offer files, kit packages, device rows, hashed session tokens, activity days, counts | Open anything. No password hash or verifier exists to guess against. Kit packages are sealed under keys from the 256 random bits of the words |
| Server operator | Delete pools, withhold or replay old files, refuse service, see metadata, refuse a device's sign-in | Read data, forge a segment or chain entry, add a member that devices accept, remove a device (a removal needs a removal entry the device can verify), step into an offer without its secret |
| Someone who sees the offer QR in its 15 minutes | Read the hello (the new device's name and platform). Race the real member to answer, with a pool of their own | Read the member's pool. The confirmation digits and keywords differ on the two screens (see Controls) |
| Removed device | Keep every record and key it already had | Sign in again (refused at once), write a segment (the writer check finds no current key), read anything written after the removal's rotation lands |
| Removed device plus server operator | Keep reading what it already held. Mint a next epoch, or re-admit itself: the chain refuses a rotate or an add by a device that is not active | Read writes sealed after the removal's rotation lands, or any epoch the chain does not carry. If the remover went offline mid-rotation, new writes are held, not sealed under the old key (see Withholding) |
| Active member | Read every record, and seal a record under the current epoch that names any `writerDeviceId` and any `modifiedMs`. Every member holds the epoch keys, so a record's author and `modifiedMs` are not authenticated among members | Write a segment or chain entry for another device, or change membership without an active member's or the device's own signed entry |
| Holder of the recovery kit | Sign in as the kit, read the pool, and join it. The kit writes only `recover/` and `clock/` files, so it cannot write a feed | Nothing less: treat the kit like the data itself |
| Quantum computer, now or later, with recorded traffic and a copy of the database | Learn metadata and sizes. Nothing recorded rests on a scheme it breaks: transport is ML-KEM-1024 (`MLKEM1024`) under AES-256-GCM, and stored wraps and records are AES-256 | Open a stored wrap (each also needs a 512-bit epoch secret or the 256-bit words), read a record (512-bit epoch secrets under AES-256-GCM) |
| A break of ML-DSA-87 or ML-KEM-1024. There is no classical fallback | ML-DSA-87: forge chain entries, feed segments, sign-ins, entitlement tokens and peer certificates, and add a device that later rotations wrap keys to. ML-KEM-1024: open recorded TLS sessions and the KEM half of a wrap | Open a stored wrap or record, which also needs a 512-bit epoch secret or the 256-bit words. Break the AES-256 seals |
| Thief of a session token | Read pool files and write sealed files to the paths a device may write, for up to an hour | Write a feed segment (needs the device's signature), remove a device (a removal is a chain entry the device signs), or delete the pool (needs a fresh signature by the device key) |

### What a server route can do

A pool's server route is a blind file store with write checks. It can:

- store what members write, write once, and return it on request;
- refuse a device's sign-in, reads and writes;
- withhold, delay or delete what it holds, and replay an older copy of a file.

It cannot:

- read a segment, chain entry, wrap or record, since each is sealed or signed under keys it lacks;
- write a segment for a device that did not sign it with that device's key for its seq;
- write a chain entry it cannot sign for its actor. Entries are signed, and devices check them again;
- remove a device. A removed device's requests get `410 device_removed` with the signed removal
  entry. The device forgets the pool only when that entry verifies against the chain it holds:
  signed by a member active there. A removed device keeps its key, so a removal it signs does not
  count once the device has read that member's removal. A removal signed by a member the device
  has not yet read cannot be checked: the device keeps the pool and reports an integrity fault with
  code `removal_unproven` until the app calls
  `forgetPool`. A `410` with no
  valid removal entry keeps the keys and reports an integrity fault. The check reads the chain this
  device holds, so a removed member that kept its key, working with the server, can still sign a
  removal that a device behind that member's own removal takes as proven. The device then loses
  its pool keys, not its data, and pairs again. Only the server shows that device the chain, so
  it cannot tell this removal from a real one.

Write checks the server runs:

- A segment goes only into the feed of the device that signed it. The signature must match the
  key that device held for the segment's seq: its current key from the `fromSeq` of its last
  rekey on, the key before it below that. The device must not be removed. Any member may relay a segment. The
  relayer does not need to be the writer.
- Feed files of another device may be deleted only by an active member. A device may delete its own feed.
  Any member may delete a file under `wraps/`, `offers/`, `recover/`, `clock/` or `blobs/`, another
  member's included. The kit deletes only `clock/` files. A member that saw a recovery start writes
  a deleted start back while the recovery is open, so a delete does not hide the recovery.
- A recovery start or complete must be signed by the kit. The server applies it only after the
  signature checks.
- A chain entry in a stored segment changes the server's rows only when its actor is a device that
  is not removed (the kit, for recover-start and recover-complete alone; the kit's device id is no
  actor, so a kit-signed entry under it applies nothing). Any active member's `add`,
  `remove` of a device, `kit` and `rekey` apply, and the server's rows follow them; a `rekey` applies
  only when its new key signed it, and changes the actor's own keys. A `delete` applies when its
  actor is an active device, and it ends the pool. `rotate` and `upgrade` change no server row: the
  server stores their segments and the devices apply them. A refused entry changes nothing, and the
  segment is still stored: devices judge the chain. An add or a recovery start for a
  device id the pool has held, removed ones included, or for a public key a device of the pool has
  held, the creator's and the kit's from the genesis included, is refused. A rekey to a public key another device of the pool holds or has held is refused
  too, and so is a rekey at or below the seq of the device's last applied one, so an older rekey
  relayed again cannot roll its keys back, and a rekey whose `fromSeq` is not past the current key's. A kit entry naming a public key a device of the pool holds or has held is refused, since the
  kit's device row would sign in as that device. An add or a rekey naming the keys of an open recovery is refused
  too. A recovery complete admits the device it names and changes nothing else; the kit is spent only
  when that device got in.
- Within a segment, the entries after an applied `delete` apply nothing. A chain entry whose seq is
  past 2^63 - 1 is not an entry. Each chain entry of a segment costs the device that sends the
  request one write of its budget, since the server verifies it.
- An invited device (added, and not yet signed in here) keeps the authority its chain gives it, and
  its entries apply as an active member's do. Writes need a session, and signing in makes the device
  active, so such an entry reaches this server relayed by a member. Other routes of the pool may relay
  entries from devices that have never signed in here, and refusing an invited actor would drop their
  rekeys and removals on this server. The chain, not the server's rows, decides who is a member.
- `POST /v1/feed-pools` applies the `entries` it carries by the same rules. The registering device
  must then be a member with the keys it sent, else `403 device_not_member`. It must also sign
  `create-pool` over a fresh challenge with the key the chain holds for it, else `401
  signature_invalid`. A stranger who holds only the genesis entry cannot register: the genesis is
  public, and no key the stranger holds is the creator's.
- The kit session writes only `recover/` and `clock/` files. It deletes only `clock/` files.
- A recovery file is named by what it holds: a start or complete by the SHA-512 of its entry, and a
  countersign by its device and the SHA-512 of its signature. The server refuses a file under any
  other name, and a countersign written by any device but the one it names. A member therefore
  cannot squat the name a legitimate start or countersign needs.
- Names under `wraps/`, `blobs/`, `clock/` and `offers/` are not bound to a writer, on purpose. A
  wrap is sealed to its recipient and the client checks it, and a blob chunk is sealed and carries
  its blob id, so the server cannot tell a legitimate writer from a member by the name. A member who
  writes one of these names first makes the legitimate write answer `409 file_exists`. Any member may
  delete that file, which frees the name for a retry, so the squat costs time and not the data.
- A rekey counts only when its new signing key signs the rekey's position in the chain, as the
  devices require. A rekey the new key did not sign is stored with its segment and changes nothing.
- Device ids compare without case. A folder that folds case would hold two ids that differ only in
  case in one directory, so an id that differs from a known one only in case is refused, as the
  devices refuse it.
- A member's add is refused while a recovery of that device is open, as the devices refuse it.
- A deleted pool stores nothing new: a file write answers `410 pool_deleted`. Reads, listings,
  sign-in and file deletes still work, so a device reads the tombstone and removes the rest. The
  sweep purges the pool 90 days after the server applies its delete entry.
- Writes are checked again inside the write transaction, so a device removed while its request
  waited for the lock cannot write.

Chain entries that the server reads update its device rows. These rows decide who may write.
They do not decide membership. Devices judge membership from the chain they verify themselves.
A member cannot, through a server route, make the server accept an entry that its actor's key does not sign,
or an entry from a device that is neither active nor invited. A member can add a device, rekey itself, remove
a device, make a kit, relay another device's signed segment and write the shared paths. The server holds
none of these as proof of membership.

## Trust boundaries

Each line below is a boundary: what crosses it, and what checks it before anything on the inner
side acts on it.

- **Platform secure storage to the package**: device keys, epoch keys and the pool record. The
  package trusts the store's access control and refuses a pool record it cannot parse
  (`UnreadableStateException`).
- **App to package**: the `SyncAdapter` callbacks and the public API. The app is trusted: it runs
  in the same process and holds the same data. The package checks sizes and arguments at the API.
- **Package to every route** (server, shared folder, peer): the main boundary. Every segment and
  chain entry is checked by its ML-DSA-87 signature against the chain the device has adopted, and
  every record by AES-256-GCM, before it is applied. Reads are capped in files and bytes per sync.
  A route can withhold, delay or refuse; it cannot forge (see [Withholding](#withholding) and
  [Fork detection](#fork-detection)).
- **Network to server**: every request. The server checks the session token or the signed
  challenge, the device's status in the pool, rate limits and body sizes before it touches the
  database. It parses chain entries to apply membership changes and deletes, and checks their
  signatures first.
- **Proxy to server**: the client address. The server reads `X-Forwarded-For` only when
  `KODSYNC_TRUST_PROXY` is set and the connection comes from loopback or a private network, and
  then only its rightmost entry, which the proxy writes.
- **Operator to admin listener**: the admin token. The admin routes run only on their own
  listener (`KODSYNC_ADMIN_ADDR`), never on the public one, and that listener refuses a
  non-loopback address unless the operator opts in to a public bind. The compose file binds it to
  the sync service's `front` address, so only the proxy reaches it, not the Postgres container.
- **Peer to peer**: mutual TLS with pinned ML-DSA-87 keys. A listener admits only an active
  member's key, or the chain's kit key for a recovery session. A peer's segments are checked on
  arrival: one no device the local chain admits signed is dropped and never buffered for the read.
- **Repository to release**: the release workflow. Build jobs hold no secret or write token, the
  provenance is signed in a job that runs no build code, and the signing key is read in one step
  of a job that needs a reviewer's approval (see [SECURITY.md](../SECURITY.md), "Release signing").

## Controls

- Stored data depends on symmetric cryptography only. Records are sealed with AES-256 under keys
  derived from 512-bit epoch secrets. Every wrap of an epoch key mixes in a symmetric secret the recipient already holds: the
  previous epoch key for a device, a key derived from the kit for the recovery kit. Breaking every
  public-key algorithm in a recorded wrap still leaves a 512-bit secret to find, or the wrap's
  256-bit AES key, which a quantum search finds in no fewer than 2^128 runs.
- Algorithms are CNSA 2.0 only, with no switch: ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204),
  AES-256-GCM, AES-256 key wrap (RFC 3394), SHA-512, HMAC-SHA-512 and HKDF-SHA-512. Nothing else
  seals, signs or derives keys, and nothing else is offered on the wire or accepted on read. The
  inventory below lists the hashes used for non-security purposes. Containers are standard CMS
  (RFC 5652, DER): P1 SignedData with ML-DSA-87, P2 AuthEnvelopedData with a KEMRecipientInfo
  (ML-KEM-1024, HKDF-SHA-512), P3 AuthEnvelopedData with a KEKRecipientInfo (AES-256 key wrap,
  AES-256-GCM), and P4 RFC 5958 key packages. The layouts are in [protocol.md](protocol.md).
- Nothing negotiates an algorithm. Public keys are raw, fixed-length byte strings (2592 bytes for
  ML-DSA-87, 1568 for ML-KEM-1024). A key of any other length is refused. An ML-DSA key whose
  `t1` is all zero is refused too, by devices and the server: any message verifies under it with
  the signature `z = 0`, so anyone could sign as its holder. No reader exists for
  another seal, KDF or key type, so a downgrade has nothing to land on.
- Asymmetric key seeds come from libcrypto's DRBG (`RAND_bytes`, through `OpenSslRandom`) and never
  from a KDF, as FIPS 204 and FIPS 203 ask. Symmetric keys come from HKDF-SHA-512.
- Moving a device to new keys is `rotateDeviceKeys`. It schedules a pool key rotation, because the
  old keys may have leaked. A new algorithm set needs a new protocol number, which a pool takes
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
  Dart code holds no primitive of its own. The package vendors no crypto beyond the bundled
  OpenSSL build.
- The offer secret (256 bits, in the QR only) is never sent to a route. The hello and the welcome
  are sealed with keys derived from it. The welcome also uses a fresh KEM encapsulation. So a route
  cannot open or replace either file. A recorded welcome still needs the secret even if every
  public-key scheme breaks.
- A peer offer cannot rest on a key both sides already trust, and the CNSA 2.0 TLS profile forbids
  authentication by pre-shared key alone. So the new device presents a self-signed ML-DSA-87
  certificate, and the QR carries the SHA-384 of its raw key (offer QR version 3). The member pins
  that key, then sends HMAC-SHA-512 over a TLS exporter value (`kodsync offer proof`) as its first
  bytes. The fingerprint authenticates the joiner to the member. The proof, which needs the offer
  secret, authenticates the member to the joiner. The exporter value ties the proof to one session,
  so a recorded proof does not replay. Only someone who saw the QR can take part.
- Both screens show six confirmation digits. They derive from the secret, the hello, the member's
  answer and a nonce `N` that the new device commits to in its hello and reveals only after it
  holds the answer. The answer is fixed before `N` is revealed, and `N` is 256 bits. So an attacker
  who holds the offer secret gets one try per offer and cannot grind answers until the digits match.
  The member refuses a reveal that does not match the commitment.
- The digits come before any key. The member waits for the reveal, and seals the welcome, and so
  the pool's keys, only after the person approves the digits on the member's screen. A party that
  relays the code, such as an app's own backend, and answers or reveals in place of a real device
  makes the digits differ. The member then sends nothing. `acceptWelcome` also refuses unless the
  person's confirmed digits match.
- The person confirms the digits on both devices. The new device's confirmation stops a holder of
  the QR who answers first with a pool of their own. The real member then finds the name taken, and
  its call throws `OfferTakenException`. The new device accepts nothing until the person confirms
  on it. The answer names the pool, the member that will welcome and that member's device signing
  key, and the digits cover it. The welcome is signed with that key, so the new device refuses a
  welcome from anyone but the member that answered, even one written by another holder of the QR
  that opens under the QR secret. `acceptWelcome` also checks that the chain lists that key as the
  inviter's active key. The digits cover the answer, not the welcome's bytes: the signature is what
  binds the welcome.
- The offer layout is version 2. A joiner refuses an answer or welcome of another version, so a
  1.4 member's answer fails with an error naming an older Kodsync instead of opening with the
  wrong meaning. The pool's protocol is unchanged.
- A device the chain already admits, offering again without a pool, gets a re-welcome sealed to
  the box key the chain registers for it, not to its hello's one-time key. A hello names the
  device's public keys, which the chain shows to everyone, so copying them proves nothing. Only the
  holder of that box key opens the re-welcome, and a copying hello gets a welcome it cannot open.
  The re-welcome adds no chain entry, so the member list does not change for it.
- One offer travels on every route the new device has: the server's offer mailbox, each joined
  shared folder, and the direct listener. A holder of the QR may answer on a route the real member
  does not use. That changes nothing above. The first answer on any route fixes the route and the
  digits, and the new device closes the others at once. A welcome must list the pool's
  routes; one without them is refused as malformed.
- The new device listens on every interface while an offer is open, because it cannot know which
  network the member shares. With `directJoin: false` it opens no listener. A connection there gets
  nothing until it pins the device's key and proves the offer secret. At most eight handshakes run
  at once, each under a deadline. The listener closes when the offer ends or its first answer comes
  on another route.
- Confirmation digits are a human check, not a cryptographic one. Six decimal digits carry about
  20 bits. The commitment fixes the welcome before `N` exists, so an attacker gets one guess per
  offer. A second welcome for the same offer needs the member to approve again, and each approval
  gives fresh digits. To keep that one guess, `acceptWelcome` refuses every later attempt on an
  offer once one digit check has failed (keyed by pool, joining device and invite time). The refusal
  throws `DigitsMismatchException`. The record lives in the running client only, so a restart forgets it. Apps should not rely on a
  restart to retry. The keyword and the names on both screens defend against a race the attacker
  wins. The digits add nothing there beyond the one guess.
- Plaintext is padded into buckets before sealing (Padmé for `normal`, powers of two from 4096
  bytes for `high`), for records, hellos, welcomes and backups.
- Blob chunks are each sealed under a random key that travels only inside a sealed record. Each
  chunk is bound to its pool, blob id, position and count. A chunk moved, truncated, extended or
  altered fails to open, and the file's SHA-512 covers the whole. Every chunk is padded to 4 MiB, so
  the server cannot tell the last chunk from the others. A route stores chunks, and each route
  stores the same sealed bytes.
- The recovery kit is 24 words (256 bits of entropy). Two independent HKDF-SHA-512 outputs come
  from them: a kit id, which names the kit package, and a key that opens it. The kit's own ML-DSA-87
  and ML-KEM-1024 keys are random, not derived from the words. They sit in a key package (P4)
  sealed under the words' key (P3), and the chain carries that package. The server hands it out by
  kit id, rate limited. At 256 bits the words need no stretching, so a stored package gives a
  guesser nothing to grind.
- Each epoch key after the first carries an HMAC made with the previous epoch key and with the chain
  head of its rotate entry. A device accepts epoch `e > 1` only when its verified chain holds a
  rotate entry for `e`, written by a member active at that point. The entry's commitment,
  `SHA-512(u32(e) || key || auth_e)`, must match the wrap's epoch, key and auth. A removed device holds the previous key but cannot write a rotate entry, so
  it cannot mint an epoch the chain does not carry. The kit's epoch-1 wrap carries an HMAC keyed from
  the kit, so recovery refuses a first key the route sealed to the kit itself.
- A signing key changes only when the verified chain says so. A `signature_invalid` answer makes the
  device try its pending pair, left by an interrupted rotation. It installs that pair only when its
  verified chain holds the rekey entry for that key. Otherwise the device keeps the current key and
  reports the failure. A route can refuse sign-in, but it cannot make a device sign with a key the
  chain does not record.
- A device forgets its pool keys only on proof of its removal. A `410 device_removed` answer carries
  the signed remove entry. The device checks that the entry removes this device, and that the device
  that signed it is one the verified chain holds, under that device's key. Any other `410` keeps the
  keys and reports a server fault. A route can refuse a device. It cannot make a device drop its
  keys without a removal entry signed by a member active in the chain the device holds; the limit
  of that check is under [What a server route can do](#what-a-server-route-can-do).
- Every device keeps a verified chain. Clients read it from genesis when they join or recover, and
  extend it on every sync. Each entry must extend the head the client holds (sequence, previous
  hash). It must carry a signature by its actor's key as the chain holds it, and the actor must be
  allowed to make that entry. A route that rolls the chain back, or shows another chain at the held
  head, is refused.
- Membership, the kit's public keys and the epoch bindings come from that chain. A member
  record keeps only the display name, client and library versions and the protocol range. It
  confirms nothing.
- A joining device checks its welcome against the chain. The welcome's head hash must be the
  chain's entry at that sequence. The inviter must be active at that head, and that entry must admit
  the joiner's keys. Epoch keys in the welcome are checked against the chain's rotate entries. The
  epoch 1 key must name the pool, as feed reads check it: a welcome whose naming key differs is
  refused.
- Recovery opens with a kit-signed recover-start. The recovering device signs in as the kit, which
  reads the pool, its wraps included, and writes only `recover/` and `clock/` files. It gets no member
  session and no device row. The recover-start is verified under the kit the chain holds (genesis or the
  latest kit entry). So words that match no recorded kit cannot open a recovery. Only the kit's
  recover-complete admits the device. Clients refuse a complete until the wait has passed on the
  route's clock (see Recovery clocks).
- Members see every open recovery on sync and may veto it. A veto refuses the device. It holds the
  pool to no new recovery until a member's kit entry replaces the refused kit.
- A completed recovery spends the kit as a veto does: the words that recovered once open no other
  recovery. The recovered device holds new words from the moment it completes, and makes them live
  with `confirmRecoveryKit()`. Until then the pool cannot be recovered at all.
- The recovery kit is the pool's root credential. It opens every epoch from its floor to the newest, adds a
  device after the wait, and replaces itself. Its controls, in order:
  1. The wait. It is 72 hours, fixed in the client and measured on the route's store clock
     (`x-kodsync-written-ms` on a server route). A server route holds it too: it applies a complete
     only once 72 hours have passed from the start file's store time. Clients refuse a complete under
     72 hours.
  2. Veto. Any active member who syncs within the wait refuses the recovery. The pool then waits
     for a kit that replaces the refused one.
  3. Alert. Each sync shows every open recovery to every member. The server sends no push notice.
     An app should surface an open recovery as soon as it can. A member that stays offline for the
     whole wait gets no warning.
  4. Client minimum. The 72-hour wait holds on every device. No server setting changes it.
  5. Replacement. A new kit cancels any recovery the old kit left open. Any active member may replace
     the kit, spent or not. A member that makes a kit holds its words, and a recovery with them still
     waits the full 72 hours, during which every other member can veto it. Members hold the same
     epoch keys and can already add devices, so the kit adds no reach a member lacks.
  6. Age. `status()` reports `recoveryKitOld` once the kit is older than a year. The app can then ask
     the person to make a fresh kit and retire the old words.
  Residual: if every member stays offline for the whole wait, the recovery completes silently. A
  holder of the words can then take the pool. Keep the words offline and in one place.
- A kit replacement closes any recovery the previous kit left open. The chain rule clears it. The
  server ends the old kit's sessions in the same write. A recovery started under the old kit cannot
  be completed under the new one. A fresh recovery under the new kit may start at once. A member
  veto also closes a recovery, and holds the pool until a kit replaces the refused one.
- The welcome and the chain are checked in the joiner's own process. A route that lies about the
  chain can make a join fail. It cannot make a device accept a membership or key the chain does not
  carry. It can still withhold entries. A device that has not yet synced cannot tell a withheld
  entry from one that never existed. Forks are covered under Fork detection.
- Forks in the membership chain always settle, the same way on every device. An entry that more than
  half of the members active before it acknowledged wins. An entry whose signer acknowledged a sibling
  loses. The rest go by a total order: a removal of the other signer, then a member over the kit, then
  the more senior member, then, between entries of one signer, the smaller hash. So no member outranks
  another by hash, and every fork after genesis has a winner. A device follows the winner, so a member
  whose own change lost a race writes again instead of holding its writes. See the fork rules in
  [modes.md](modes.md).
- Any active member can remove another. So a stolen member device that is unlocked can remove the
  others, and take the pool. Remove a device that may be lost or stolen from another member as soon as
  possible.
- A removed device can still sign entries at the seqs where it was active. Such an entry loses when a
  majority of the members active there acknowledged the honest entry, when the removed device had
  acknowledged it itself, or when a device stored the honest entry and saw the removed device's ack
  of it. Acks ride in each member's signed seen entries and every device stores the newest one per
  member, so a route that withholds segments cannot erase them. The entry can win only in a race no
  other member saw: in a pool of two, a removal the stolen device signed before it ever read the
  other device's entry at that seq. Residual: in a pool of two, keep both devices syncing, since a
  device that never acknowledges the other's entries leaves every race to the order rules.
- A rotate names the epoch key its signer chose, so the signer knows that key, as every member of
  that epoch does. A removal rotates the key for the epochs after it, so a removed member gets no new
  key from the pool. Records a device sealed under a key that lost its rotate fork are sealed again
  under the winning key, so none stay unreadable.
  A removed device cannot keep an entry by signing many candidates. Every fork is reported with all
  its entries that verified.
- Deleting a pool needs a fresh signature by the device key, on top of the session token. A leaked
  token cannot destroy a pool. The tombstone keeps a copy of the chain, the kit package included, so
  every member can apply the delete. The kit package is sealed to the kit's words and the wraps are
  deleted, so it opens no record. A removal is a chain entry, which the removing device signs.
- An offer has an owner token (64 random bytes), which only the new device holds. The server keeps
  its SHA-512, and the token alone may delete the offer. The first hello sets that token, so anyone
  holding the offer id, a QR holder included, may post the first hello. A QR holder can read
  the hello, and can write a later file of the offer first. The write-once rule then blocks the
  real member's file of that name. The new device refuses that file, because the digits do not match
  the member's answer, so the pairing fails. It cannot read the member's pool.
- One recovery is open per pool, and only the kit's signature starts one. A start that does not
  verify, or that arrives while a recovery is open or the kit is spent, changes nothing. So a stranger
  who knows a pool id cannot open a recovery or lock the kit out. A start counts only as a file under
  `recover/`, whose store time starts the wait: a copy in a segment changes nothing.
- Ids of deleted pools are not reused. A device still holding an old cursor cannot land in a new pool
  under the same id. An entitlement token bound to the id creates that one pool: a replay before `exp` answers
  `409 pool_exists`.
- Record inflating stops before a write passes 8 MiB, so a small record cannot allocate more. A
  backup restore has its own 256 MiB cap. Pulls read file sizes before loading them, and stop near
  8 MiB.
- A head that fails under an epoch key this device holds is garbage: it is skipped and counted
  (`SyncReport.unreadable`), and the record folds from its other heads. Any member can write such a
  head, so one bad head cannot stop every device. A head sealed under an epoch this device lacks holds
  its record until the key arrives, since it may open then. A local edit made during a sync is held
  against a newer remote copy and settled through `resolve`. It is never overwritten unseen.
- Joining stores the new keys before erasing old data. It finishes an interrupted erase before
  anything else syncs.
- Load shedding on the server: live challenges and offers are capped per source (IPv6: per /48) and
  in all, and offer files are capped in bytes per source and in all, past which a write answers
  `507 quota_exceeded`. Requests past `KODSYNC_MAX_CONCURRENCY` in flight are refused once their body is read (at most
  10 seconds), so a slow sender holds its own body budget, not a request slot. Connections past
  `KODSYNC_MAX_CONNECTIONS` (1024) wait in the kernel's backlog until one closes, so a server with no
  proxy in front keeps its descriptors. Expiry sweeps delete in short batches.
- Several server processes on one Postgres database share their state through the database alone.
  The database URL carries the
  database password, and sqlx encrypts the connection only as the URL asks. Set `sslmode=require`
  (or stricter) whenever the database is not on the same host. `verify-ca` and `verify-full` check the
  certificate against the Mozilla root set. A private CA needs `sslrootcert=<pem file>` added to the
  URL. The bundled Postgres container serves no TLS, so `sslmode=require` fails there. Keep that
  container on the private compose network.
- Rate limits key IPv6 clients by /64. Challenges and sign-ins also count per /48, at ten times a
  /64's budget, so one site's /64s cannot multiply theirs; a /64's own refusal charges the site
  nothing. The intake layer reads a request body before the limits check,
  so a refused request has already cost its body, within the budget below. It refuses a body that
  declares more than the route takes. It reads the rest as it arrives, within a per-site memory
  budget (IPv6: per /48), and stops one byte past the route's size cap. A client that has not sent a
  whole request head 10 seconds after connecting, or after its last response, is dropped. Failed admin
  logins are limited to 10 a minute per address, per /48 for IPv6. The server never opens a record;
  a device refuses one whose envelope version or flags it does not know.
- The sync container runs without Linux capabilities, with a 1 GiB memory limit and 256 processes,
  on base images pinned by digest.
- The client never follows redirects, because the bearer token would follow them. It never follows a
  server that reports an older protocol than the pool reached.
- Records are bound to their pool, their opaque id and their epoch through the P3 key identifier and
  the HKDF context of their key. A ciphertext moved to another slot fails to open. The reader
  recomputes the opaque id from the sealed collection and id. Deletes are sealed tombstones.
- Sign-in is a signature over a single-use server challenge. Challenges last 60 seconds. Tokens are
  64 random bytes, last one hour, and are stored as SHA-512.
- Activity is kept as days. IP addresses are never stored. On Postgres the rate limiter keys its
  shared buckets by HMAC-SHA512 of the address under a random secret in `server_secrets`; on SQLite
  each process counts in memory by the address itself and stores nothing. On both backends the
  `source` columns of challenges, offers and presences hold the HMAC of the address's site. The secret
  lives in the same database, so a full copy lets anyone test a guessed address against those rows:
  keep backups private.
- Offers on the server expire 15 minutes after the hello. Each offer file is written once; reading it
  does not consume it, and its content is sealed. The server holds no invite expiry.
- A folder invite that never writes a segment is lapsed 15 minutes after this member first read its
  add entry, or wrote it, by this member's own clock. Provider file times are not read for it, so a
  provider cannot date an add back to have a fresh invite removed. Readers leave a lapsed invite out
  of the check that a rotation has passed, which drops epoch keys. The most senior active member
  then writes a signed remove entry for it, which rotates the epoch. A device whose segment this
  member has read from any route, or holds in its archive, is never lapsed. A provider that hides a
  new device's feed from every member from its first segment makes it look like an invite that
  never joined, and it is removed: with one route the provider controls, that is a loss of
  availability the device sees as a removal, and it pairs again. The chain alone does not show
  whether a device has joined. The clock and the proof check are the writer's. A later reader
  verifies only the signed remove.
- Nothing on the new device is wiped until the new pool has accepted it.

## Recovery clocks

A recovery of a device completes once 72 hours have passed on a route's clock. The clock is the
route's, never the recovering device's. A member countersign does not shorten that wait. It is needed
only when an active member has written a segment past the recover-start. That stops the route clock
from completing the recovery alone. Each clock is trusted as follows:

- **Member countersign**: the member's own clock, from its first sight of the recover-start entry.
  The member signs nothing before 72 hours have passed on that clock. A member that was offline for
  the whole window signs nothing and vetoes nothing. A fast member clock makes the countersign
  arrive early, not the completion.
- **Server route, no member**: the server's write time for the recover-start anchor
  (`recover/<hash>.start`, written once when the start is published), against the server's write time
  for a probe the recovering device writes to `clock/` and removes. The server sets both times, so a
  server could backdate the anchor. The server clock therefore completes a start only while no active
  member has written a segment past it. After that, only a countersign completes it.
- **Folder pools, no member**: the same rule with the storage provider's modification times. A local
  or OS-synced folder has no provider clock. Its file times are the device's own, so there the wait
  is a device policy, and a holder of the words can skip it.
- **Several routes**: each route's clock is read on its own. The wait has passed only when it has on
  every route, and a route that cannot be read, or lacks the start, holds it. Any route that shows a
  member write past the start, lacks the completion, or cannot be read contests the recovery. One
  route that dates files as it likes cannot end the wait or hide a member's write.

A recovery completes on a route's clock only when no other device's segment was stored after the start
and before the completion, by that route's clock. Otherwise a member was there to countersign or veto,
and the clock alone does not complete it. A start the route does not hold counts as contested. The
completion's end is the stored time of the recover-complete entry the chain accepted, found by its hash.
Any other recover file is ignored, so a planted file cannot end the window early. Every segment of every
other device counts, not only the newest, since a re-stored segment can carry an old time.

A complete without a countersign also needs that stored time to be at least 72 hours after the start's.
A complete written at once is contested, so it cannot end the window before the wait is over. The
window and the wait end at the same instant. A complete the route does not hold is contested too. The
recovering device writes its complete file only after its own probe shows the wait passed, so an honest
complete meets this rule. The rule relies on the route's times. A route that sets its own file times can
shorten the wait, as stated above.

A peer pool has no clock. Its recovery completes only with a member's countersign, and the chain
refuses a complete without one.

Holders of the 24 words who also control a route's clock can complete a recovery early. The
countersign path needs no outside clock.

## Forward secrecy

What a removal protects, and from when:

- **Content.** A device re-seals each record it authored under the current epoch, after a rotation.
  The most senior active member re-seals what a removed device authored, since that member is sure to
  still have the keys to read it. Each device then drops the epoch keys below the newest rotation that every active member has
  seen. A member's seen vector, kept in the feeds, shows that. From that point a device that later
  leaks its keys cannot open a record sealed under an older epoch. A removed device's copy of a record
  it could read is replaced. Writes under the old epoch are not refused by the server.
- **Record ids and the keyword** use the pool's naming key, derived once from the first epoch key and
  carried in every wrap. The naming key stays with each device. So a leaked device can still tell which
  record id belongs to a collection and local id it guesses. Forward secrecy covers content, not ids.
  Ids and the keyword are not secret from a device that once held the pool.
- **Blobs.** A blob's chunks are sealed under a per-blob key, random, carried in the record that names
  the blob. The record is re-sealed, so the reference stays the same, but the blob key is not replaced.
  Forward secrecy for a blob holds once every record that names it is re-sealed, and the epoch keys
  from before are gone. Until then a device that kept old keys and the old record can still read the
  blob's key and chunks.
- **Recovery kit.** The kit gets wraps for every epoch from the pool's key floor up. A holder who saved
  old wraps, or old epoch keys from a device, keeps those epochs. A kit made after pool creation
  names its floor, the lowest epoch its maker held, in a floor file signed by the kit's own key, so
  a route cannot move the floor. Recovery opens the kit's wraps from that floor to the newest, or from
  epoch 1 for a kit without a floor file. A missing wrap stops it with `recovery_wraps_incomplete`, so
  a recovered device never completes with an epoch it cannot read. A route that withholds the floor
  file, for a kit whose floor is above 1, leaves the kit to open under the creation kit's name, which
  refuses it with an `IntegrityException` that has no code. Nothing completes.
- **Joining and recovery.** A device that receives its first epoch above the floor has no earlier key
  to check the epoch's auth against. It checks `SHA-512(u32(e) || PK_e || auth)` against the chain's
  rotate commitment, and accepts the key. The commitment names the key, so a key substituted for the
  committed one is refused. The entry is signed by an active member, as any rotation is. So this trusts
  that member to have chosen the key, as it already does for every rotation. A route cannot forge that
  wrap, since it is sealed to the new device.
- **Rotation on removal.** Removing a device rotates the epoch in the same call when the remover holds
  the current key and the kit the chain names, or sees the kit spent. A remover that holds a replaced
  kit still removes the device: the removal lands and the pool stays due for the holder of the chain's
  kit to rotate. Otherwise, or if that rotation fails, the pool stays due and the removal call says so
  when it can. While a rotation is due, every
  device holds its new writes and re-sealing. The hold starts from the moment this device's own read
  shows the rotation due, so nothing it seals after that is sealed under a key a removed device may
  hold. A route that withholds the removal or the rotation hides the due rotation, and that window is
  listed under what is not closed. Pending writes are pushed once the rotation lands.
- **Window that remains.** If the remover goes offline before its rotation lands, writes stay held
  until a member that holds the current key syncs and rotates. Records pushed under the old epoch
  before the removal stay readable to the removed device, as the first row above says.

## Fork detection

Two members can hold two different histories of the membership chain. The chain is a fork when two
valid entries extend one head. The devices do not apply a fork's losing branch. They settle it by the
rules in [modes.md](modes.md).

- A fork is reported as a `fork` refusal at its seq, in `SyncReport.refusals` and in
  `PoolStatus.refusals` after each read. `ChainView.forks` holds all its entries.
- The entries are signed. So the evidence is checkable by a third device with the chain it holds.
- A kit entry that races a member's entry at one seq loses to it, so the recovery waits and the kit tries
  again at a later seq. Two entries by one device at one seq settle by their hash, so they never stop the
  chain.
- A route can show one branch to one device and the other to another. Each device then reports what it
  sees. A device that has not read the other branch sees nothing to report. Once both read both, they
  settle on the same winner.

Measured bound: a fork shows once a member reads an entry from the other branch. A pool whose members
write nothing after a fork stays hidden until a member writes.

A read is bounded (`docs/modes.md`, Authority): per seq it holds 32 candidates from other carriers and
checks at most 4 failed and 4 verified signatures per actor, and each entry's signature is checked once.
Entries in an actor's own segment go first, once that segment's signature verifies. A feed's segments are
checked in seq order and the first forgery ends that feed, so planted segments cost one check per feed. A
read makes at most 2048 such segment checks; past that no own segment is taken. A folder that plants
entries can delay the chain that way, and can pass over an honest entry that only other feeds carry, but
it cannot make the read check without bound or pick an unverified entry.

## Withholding

A route can keep a device from seeing new data. Devices refuse what they can detect. What they cannot
detect is listed under the last section below.

- **Own feed.** A device whose own feed shows less than the device archived is refused. The device
  throws `IntegrityException`, since its own feed is what it last signed. The archive holds the
  highest seq the device has seen.
- **Other feeds.** Each other device's feed is judged alone. A feed that rolls back, shows two
  segments for one seq, or has a gap or a broken hash link is refused. The refusal drops only that
  feed, and it is reported. One bad feed does not stop sync for the pool.
- **Protocol.** A route's answer never changes the stored protocol. A protocol above this build's
  maximum makes sync throw `IncompatibleProtocolException` (update required). Nothing is stored, so
  the next answer that reports a supported protocol clears it. A protocol above the stored one, but
  within range, throws `IntegrityException`. The verified chain never raises the stored protocol in
  this build.
- **Stalled rotation.** While a rotation is due and has not landed, the device holds its writes. The
  sync report says `writesHeld`. The writes are pushed once the rotation completes. Due is read from
  the chain this device adopted, not from a read it refused. A remove or rekey entry that leaves
  other active devices makes the next epoch due. A rotate entry clears it. A route's `rotationDue` or `currentEpoch` value cannot hold
  writes or steer a rotation. A device that a route leaves on a due rotation does not stop other
  devices from rotating it.
- **Changed segments.** A segment the device's archive holds is not read from the folder between full
  checks, so a copy a route changes after archiving is not reported until the next one. A full check
  runs once every 24 hours per pool, and on a pool's first sync after this version. It reads every copy
  and lists a copy that differs from the archive in `SyncReport.changedSegments`. The archived copy
  stands in for it. A full check also rewrites a torn or changed copy of this device's own segments. A
  route can delay that report or repair; it cannot plant a segment, since only verified bytes enter a
  feed.
- **Freshness.** `PoolStatus.lastFullSync` is when the device last read the pool to its end. Anything
  it shows may be older than that. A device that has not synced for long cannot tell that a route is
  hiding newer writes.
- **Refused reads.** A read that drops a stored chain entry no fork in that read settled (`staleChain`) is
  not acted on for membership, keys or rotation, and its rotation and countersign writes are not
  made. The sync holds its writes, as with a due rotation, and `writesHeld` says so. Only the adopted
  chain or a verified removal takes a device's keys away. The read adopts none of its routes, and
  applies no record from a device the held chain removed, since the read's older chain still counts
  that device as a writer.

What is closed: a rolled-back answer is refused for the device's own feed. Once a device reads a due
rotation, it holds writes it would seal under a key a removed device may hold. A route that shows a shorter chain than the device
adopted cannot make it write under an epoch the adopted chain has moved past, nor make it forget its
keys. Forward secrecy covers content from the point the floor rises.

What is not closed:

- A route that withholds from a device that has not synced yet. The device cannot tell a withheld
  entry from one that never existed, and its first answer is accepted.
- A route that keeps a device's counters high by replaying an answer it held earlier. That answer is
  accepted, because no newer one shows it is old.
- A fork that no member has read. Until a member reads the other branch, the fork stays hidden.
- A route that withholds the removal entry, or the rotation that answers it. Until a read shows the
  rotation due, a device seals writes under the current key, and records sealed before the removal
  stay readable to the removed device.
- A route that withholds a device's wrap for an epoch the chain carries. The device holds its writes,
  and its pull stops at the first segment sealed under that epoch. It can re-read once the wrap
  arrives. This is a stall a route could cause anyway. No segment is skipped, and nothing is sealed
  under an older key.

## Routes and pairing

Each route is one place a pool's files can live: the server, a shared folder, or a peer. A pool can
use several at once. A route can withhold, or plant a file that fails its checks. A device that reads a
feed or a wrap takes every distinct copy the pool holds, its replica's and each route's, and keeps the
one that verifies, so junk on one route does not stand in for an honest copy another store holds. A
route cannot forge the files a device reads, because every file is sealed or signed. The routes have
these limits:

- **Hostile folder**: the folder provider and any writer can list, rename, withhold, delay or overwrite
  files, and see their names and sizes. Reads are capped, so an oversized file or listing refuses its
  feed rather than exhausting memory. A walk of a folder tree, as a peer welcome or recovery sends one,
  goes three levels deep and refuses past 100000 paths, so a route that names a child in every folder
  cannot keep it going. An oversized or refused listing of the top-level `feeds` folder
  takes that route down for the sync, which reports its error, and the other routes carry on. A
  removed device's files stay in the folder and cost each sync a download up to the cap. Links inside
  the folder are not followed: the store refuses a link at any component, checks again right before each
  write and removal, removes a link inside a deleted folder as a link, and never sets a mode through one.
  Dart cannot open a file without following a link, so the checks narrow a race rather than close it. A
  local user with write access to a shared folder who swaps a parent directory for a link in the gap
  between a check and its call can still redirect that call: a write can land outside the folder, and a
  delete can remove what the link names. The folder's writer is trusted not to race its own store. A
  segment that Win32 would trim, open as a device or read as a drive path (a trailing dot or space, a
  `:`, `*`, `?`, `"`, `<`, `>`, `|`, `CON`, `CONIN$`, `NUL`, `COM1`) is refused on every OS, since a folder is shared across them. Written files
  are owner-only where the file system keeps file modes; one that refuses them, such as exFAT or some
  network mounts, keeps the default mode. Every file is sealed or signed, so the mode only hides metadata
  from other local users. Device ids are checked at admission, so a stranger cannot pick a path.
  A WebDAV base URL with userinfo is refused. Credentials go only in the explicit `headers` parameter.
- **Server route**: the operator sees each pool's file names, file sizes, write times and device rows.
  It can refuse service or delete a pool. It cannot read the files, and it cannot write a segment for a
  device without that device's key.
- **Peers route**: members dial each other directly, or through the relay. Nothing is written to a
  route, so a removed device's copy of a pool's data stays with it until the device forgets the pool.

What a hostile writer of a route can no longer do, since 1.4.0:

- **Plant a genesis.** A device pins the genesis entry it verified. Another genesis entry in a folder
  is ignored, so it cannot empty the chain a device reads. A joining device that pins none yet tries
  each genesis it finds and pins the one whose chain holds the entry its welcome names.
- **Drop routes.** A route a device holds goes only when that route's own record is deleted. A live
  record adds a route, and a delete of every route is ignored. A server route in a record or a
  welcome must be `https` with no path, or it is not read.
- **Speak for a member.** A device reads member records only from the device itself and from the
  member whose add entry admitted it.
- **Stop a feed with junk.** A device's own segment path holding bytes it never signed is overwritten
  from its archive. A different segment the device did sign still stops the feed, as readers judge two
  signed segments at one seq.
- **Plant odd keys.** Chain entries whose keys have the wrong size are refused: sign keys are 2592
  bytes and KEM keys 1568.

Pairing acts on nothing a welcome names before the person confirms the digits: no route it names is
opened or contacted, and no file moves into the device folder, until `acceptWelcome`. A member reading
a direct offer keeps that offer's files with the session, never on the pool's routes. A new device's
join snapshot is held to its device folder's `FolderLimits` (files and bytes per sync, 8 MiB per file).

Sign-in is bound to the server: the signed message ends with the origin the device dialed
(`https://host[:port]`). A server that relays another server's challenge gets a signature the real one
refuses. A server with `KODSYNC_PUBLIC_ORIGIN` takes that origin alone, whatever Host the request
carries. A server without one refuses to start on a public address; on a loopback development server
it takes `https://` and the request's Host. Never an `http` origin, and no signature without the origin.

## Limits

- **Keyword**: 22 bits. A person recognises it. An attacker can make pools until one matches. It is not
  a cryptographic check. The offer secret and the confirmation digits are.
- **Offer race**: whoever sees the QR within its life can answer first on any route. The new device
  then shows confirmation digits that match no member's screen. The real member gets `OfferTakenException`,
  and no member's keys are sent. Apps must show both screens and ask the person to confirm on each that
  the digits match. The new device accepts nothing until the person confirmed on it. The digits are six
  decimal digits. The commit-then-reveal step allows one try per offer, so the digits stop a live race
  and grinding. They do not stop repeated fresh offers.
- **Availability and freshness**: a route can drop or roll back data. Devices keep their own copy. The
  conflict rule (`lastWriterWins`, which the app calls from `resolve`) never lets an older `modifiedMs`
  replace a newer one when both sides hold a change. A remote record at a newer rev with no local
  change is passed to `applyRemote` as it arrives. So a route that replays an older valid copy at a
  higher rev gets it applied, unless the app's `applyRemote` checks `modifiedMs` itself.
- **Inbound peer slots**: a peer server holds at most eight inbound connections, each from its
  handshake to the end of its exchange. Until its TLS handshake completes, one source address may hold
  at most two of them, so a LAN host that opens sockets and sends nothing cannot take every slot and
  starve the members' dials. A source that completes its handshake is not counted again. An IPv6
  source counts by its /64, since a host holds a whole prefix, and an IPv4-mapped address counts as
  its IPv4 address. A relayed connection has no source address of its own, and a relayed dialer
  cannot be told apart before its handshake, so all relayed connections share one cap of four.
- **Device budget on a server route**: the files any member writes (feed segments, `wraps/`, `clock/`,
  `recover/`, `blobs/`, `offers/`) count against the device that wrote them. A device may hold half the
  pool's byte limit (`KODSYNC_POOL_BYTES`) on those; a write past it answers `507 device_quota_exceeded`.
  A member's removal of another live device, and its segment, are exempt, so a member can remove a device
  while others fill the pool; the other entries of that write, copies of the same removal, and a device
  removing itself pay like any write. The budget is per device id, and a pool holds at most `KODSYNC_MAX_DEVICES_PER_POOL` devices (32
  by default), a removed device counting while it still holds bytes, so a member cannot mint a fresh budget
  by adding and removing devices, or by recovering one after another: the chain's adds and recovery starts past the cap are not
  admitted, and an open recovery holds a slot. Writes that apply no chain entry stop
  at three quarters of the limit (`507 quota_exceeded`), so the rest stays free for chain entries. Only entries that apply count: an entry that verifies
  but changes nothing earns no more room than no entry, and a recovery file counts only when it
  applies as a start or complete. A member relaying another device's segment does not move its cost.
  Files written before these budgets count against nobody. A recovery file is at most one chain entry, 20 KB.
- **Read budget on a server route**: each device may make 20,000 file reads a minute, listing and
  reading alike, and past it answers `429 rate_limited`. A file read also costs its size: each device
  may read 128 MiB of files a minute, a file counted in KiB and one KiB more than its size. A read past
  that answers `429 rate_limited` before the file is loaded. Writes have their own budget.
- **Stalled responses on a server route**: a connection whose peer takes no bytes for 30 seconds while a
  response waits is closed. The response's in-flight slot and its bytes go with it. The timer runs on the
  socket, because the server stops producing a body while its peer reads nothing.
- **Metadata**: file counts, padded sizes (the bucket: a coarse length class, never the exact length),
  write timing, device count, platforms, app and library versions.
- **Blob metadata**: a server route sees each blob's random id, its chunk count, the times chunks are
  written, read and deleted, and which device asked. For `normal` the count reveals the file's length to
  within 4 MiB. For `high` it reveals only a power of two of chunks, a coarse class. Blob ids are random
  and unrelated to record ids, so the server cannot tell which record names a blob, though timing may
  suggest it.
- **Blobs on a peers-only pool**: a member that lacks a chunk fetches it from another member over a
  member session. The chunk travels sealed and is kept only once it opens under the reference's key at
  its own index: a member can withhold a chunk, never plant one. Any active member can fetch any chunk
  it names, as it holds the keys anyway. Deleting a blob frees the deleting device's copy only; each
  member keeps its copy until its app deletes it there.
- **Blob keys are not replaced on rotation**: a blob's key lives in its record and is random, not derived
  from the epoch key. Re-sealing the record keeps the key. See Forward secrecy for when a removed device's
  access to a blob ends.
- **Unnamed blobs**: an upload that fails deletes the chunks it stored. One cut off by a crash or a lost
  network leaves its chunks on the server, counted against the quota. It stays until the app frees it
  with `deleteBlobId`, using the id `onStart` gave it, or until the pool goes. Apps with location data
  should batch writes on a fixed schedule and mark them `Sensitivity.high`.
- **Compression**: deflating before sealing makes size depend on content. Padding into buckets hides most
  of it. Compression attacks need repeated attacker-chosen text in the same record, which these apps do
  not allow.
- **Full members only**: every member, a watch included, holds every key.
- **Recovery kit**: shown once. Lost kit and lost devices mean lost data. The kit is also the pool's root
  credential. See the controls above for what a holder can do and what stops them.
- **Pool creation**: closed unless `KODSYNC_ENTITLEMENT_KEYS` is set or `KODSYNC_OPEN_POOL_CREATION=true`
  is. A public server should set the keys. The gate covers creation only. Joins, recovery and writes in an
  existing pool are not re-checked. So a lapsed subscription keeps its pool until the app's backend or an
  admin acts. A leaked app signing key lets anyone create pools for that app until the key is replaced.
  `KODSYNC_MAX_POOLS` caps the number of pools. At the cap, creation answers `503 server_busy`.
- **Quantum margins**: with every public-key scheme assumed broken, what remains is symmetric:
  AES-256 seals and wraps under keys derived from 512-bit epoch secrets (a quantum search of an
  AES-256 key takes 2^128 runs), the 256-bit recovery and backup words (Grover's search needs 2^128 sequential runs of the
  key derivation, out of reach), and the 256-bit offer secret, so a recorded welcome stays closed too. A
  removed device that already held epoch keys and also breaks the KEMs could open the next wraps. Removal
  assumes it cannot do both.
- **Transport**: all transport is TLS 1.3 through OpenSSL 3.5 or later, with `MLKEM1024` as the only key
  exchange, `mldsa87` as the only signature and `TLS_AES_256_GCM_SHA384` as the only cipher. Session
  tickets, 0-RTT, renegotiation and compression are off. HTTPS checks the server's X.509 chain against
  `SyncConfig.trustAnchorsPem` or the OpenSSL default paths, and checks the hostname. Plain `http` is
  refused, loopback included. Peer sessions are mutual TLS: each device presents a self-signed ML-DSA-87
  certificate, and the other side pins the raw key. A dialer pins one member's key. A listener admits any
  active member's key. Kit recovery sessions present the kit key, which members pin to the chain's kit.
  The kit's own dialer pins nothing, since it holds no chain yet: it reads the responder's chain and
  sends nothing until the responder is an active member of it.
  TLS 1.2 is not offered, by the package or by the proxy in `server/proxy`: it has no ML-KEM key
  exchange, so a recorded session would rest on a scheme a quantum computer breaks. Every client is a
  Kodsync build, which speaks TLS 1.3, so no client needs 1.2.
  The relay is a WebSocket over TLS (`wss`) that carries the peers' own end-to-end TLS, so the relay never
  holds a session key. Records and wraps do not depend on the transport. They use ML-KEM-1024 and
  AES-256-GCM end to end.
- **Server certificate**: the client needs an X.509 chain with an ML-DSA-87 key to complete the TLS
  profile. No public certificate authority issues one, so the operator runs a private CA and gives clients
  its root in `trustAnchorsPem`. A classical certificate fails the handshake.
- **Local folders on a hung mount**: the library sets no timeout on local file-system calls. A folder
  the OS mounts from a network share that stopped answering blocks the call on it, so a sync waits
  until the OS gives up. The routes after it are read only once that call returns.
- **Side channels**: the package's primitives are OpenSSL's. The Dart code around them has no
  constant-time guarantee. The compares go through libcrypto's `CRYPTO_memcmp`. Timing attacks need code
  running on the device itself.
- **Peer pools, removal and recovery**: a removed device keeps the epochs it held and can still delete
  files. It does not read later epochs. A rekeyed device's superseded signing key signs nothing from the
  rekey's `fromSeq` on. Residual: in a peer pool a recovering device checks the member that serves it
  against the chain that member sends. A removed device that still holds a chain from before its removal
  can serve that chain and pass the check. The recovering device then starts from a stale chain and the
  epochs the removed device held. It learns the removal at its first exchange with an active member, which
  merges the longer chain. The removal cut drops what the removed device wrote after it, and by its hash
  any segment the removed device signs again at or below it. The kit gates the recovery itself, so a
  removed device alone cannot start or complete one. The recovery wait is described under
  [Recovery clocks](#recovery-clocks).

### Memory in a garbage-collected runtime

The Dart client zeroes the key buffers it owns when they leave use: epoch keys and record keys below the
record floor, and unconfirmed recovery-kit entropy once the kit is confirmed or the pool is left. This is
best effort. Dart's runtime can copy a buffer while moving it. A `String` (such as a session token) cannot
be overwritten at all. The garbage collector frees memory without zeroing it. Copies made earlier, in swap
or in a core dump, stay until the operating system reuses them. Protection against memory disclosure on a
device therefore rests on the device, not on this library.

## Cryptographic inventory

Every place the package, the server and the bundled deployment use cryptography, for NSA's advice to
inventory cryptographic dependencies. All algorithms in use are quantum-resistant or symmetric at 256 bits
or more. The CNSA 2.0 column says whether the algorithm is on NSA's list. Validation is a separate question,
answered under Compliance.

| Primitive | Where used | CNSA 2.0 |
| --- | --- | --- |
| ML-DSA-87 (FIPS 204, pure, empty context) | P1 signatures: chain entries, feed segments, session and delete proofs, entitlement tokens, peer and server TLS certificates. The release signature (SECURITY.md) | Yes |
| ML-KEM-1024 (FIPS 203) | P2: epoch wraps, welcomes, recovery, anything sealed to a key. TLS key exchange (`MLKEM1024`) | Yes |
| AES-256-GCM | Content of P2 and P3: records, chunks, presences, kit package, backups, folder files, device-local state. TLS record layer | Yes |
| AES-256 key wrap (RFC 3394) | The content key inside every P2 and P3 | Yes |
| SHA-512 | P1 message digest, key identifiers (first 32 bytes), chain and segment hashes, session token storage, offer owner token, offer and epoch commitments, blob digest, release checksums | Yes |
| HMAC-SHA-512 | Epoch auth, recovery auth, the offer proof, rate-limit buckets on the server | Yes |
| HKDF-SHA-512 | Every key derivation: kit id and key, KEKs, topics, record names | Yes |
| SHA-384 | The offer QR's key fingerprint. The TLS transcript hash. Subresource hashes on the Swagger page | Yes |
| SHA-3 and SHAKE | Inside ML-KEM-1024 and ML-DSA-87, as FIPS 203 and 204 define them | Part of those algorithms |
| Random generator | OpenSSL's DRBG (`RAND_bytes`) in the client, `getrandom` on the server: seeds, nonces, secrets, tokens, ML-DSA and ML-KEM randomness | The client's DRBG is OpenSSL's, which a validated build supplies. Not validated by this code |
| SHA-256, first byte | BIP39 word checksum (`codes.dart`) | Not a security function: it catches a mistyped word. Nothing is hidden or authenticated by it |
| SHA-256 | The build hook's check of each bundled OpenSSL file against `hook/openssl_assets.dart` (`hook/build.dart`). The files are this repository's own `openssl` workflow builds from the upstream tarball, which `tool/openssl/build.sh` checks against the SHA-256 upstream publishes | No: the pinned hashes name this repository's own build outputs. Only the source tarball's hash matches an upstream digest |
| SHA-1 | RFC 6455 `Sec-WebSocket-Accept` (`tls/websocket.dart` on the client, the `axum` and `tungstenite` libraries on the server) | Not a security function: the protocol fixes it. TLS and the peer pin carry the security |
| SHA-512, first 8 bytes | The Postgres advisory lock key of a pool (`server/src/db.rs`) | Not a security function: no secret depends on it. It only picks a lock number, so a collision makes two writers wait |
| TLS to Postgres | `rustls` with `aws-lc-rs`, when the database URL asks for it. `sqlx` also speaks SCRAM-SHA-256 or MD5 to the database | No: whatever both ends share |
| Platform secure store | Keychain, Android Keystore, Credential Manager, libsecret | Whatever the platform provides |

Tracked, not fixable in this code:

- Public certificate authorities issue no ML-DSA certificates, so a server certificate for the TLS profile
  comes from a private CA.
- The client's cryptography is OpenSSL 3.5 or later (4.1.1 bundled). The server's is Rust crates. Neither is
  a FIPS 140-3 validated module unless the operator links a validated OpenSSL build.
- The server's database link is outside the profile (see the Postgres row above). It carries sealed bytes
  and metadata, as the network does, and the database password.

## Compliance

Kodsync uses the CNSA 2.0 algorithm set and the CNSA 2.0 TLS profile, with no switch to turn that off. That
is the algorithm half of National Security Systems (NSS) compliance. It does not make a deployment
compliant. Three things remain that this code cannot supply:

- A FIPS 140-3 validated cryptographic module. CNSA 2.0 requires NSS to use validated modules. The client's
  crypto is OpenSSL 3.5 or later, which a validated build can supply. The server's is Rust crates
  (`aws-lc-rs` only for database TLS). This release ships neither validated build.
- NIAP evaluation. NSS applications that protect data are evaluated against a NIAP protection profile. The
  app that embeds this package is the evaluated product, so this package is an input to an evaluation, not
  a certificate.
- An ML-DSA-87 server certificate from a private CA. The bundled nginx proxy needs one in `fullchain.pem`
  and `privkey.pem`, and the clients need that CA's root.

The proxy's TLS settings come from `server/proxy/default.conf.template`. The nginx image is pinned by digest.
Whether it links OpenSSL 3.5 or later is the operator's to confirm with `nginx -V`.

## Rendezvous

The rendezvous stores sealed presences under opaque topics. It learns that some devices are online at some
addresses, and when, and the epoch number each presence carries in clear. It learns no pool id, and it holds
no signing key. Recovery presences are the exception to the sealing: their key derives from the kit id, which
the chain carries and the server stores with the kit package. The server, and anyone who reads the chain, can
open them and learn the posting members' device ids and endpoints. The rendezvous runs only with
`KODSYNC_PEERS=true`.

### Without the server

A peer pool runs with no server reachable, and it can be created that way. It has no clock, so its recovery
completes only with a member's countersign. Its members find each other through the endpoints they remember,
on the local network when the app passes a `LocalDiscovery`, and through the rendezvous when a server is
reachable.

### Local network

A DNS-SD advert names the app's service type, a host address and a port, and an instance name that is a
hash of the offer topic or of the pool's rendezvous topic and the device id. A device on the same network
learns that some device of the app is listening there. It cannot tell the pool or the device, but a
member's name stays the same while the pool keeps its naming key, so an observer can tell the same
device came back. An advert is only an address hint: the session that follows runs the same TLS handshake,
pinned to the offer's certificate or to a member's key, as any other dial.

Kit recovery is the one path where the joiner holds no chain yet. Its presences sit under a topic and a key
derived from the kit id, which the chain carries. So any member or reader of the chain can read them or post
endpoints. The joiner dials with the kit key and accepts the member's key from the TLS handshake. It accepts
only an active member of the chain the snapshot carries. The check runs on the feeds, before the joiner
stages the recover files, so a device that is no member gets no recovery bytes staged. That closes off every device that was never a member.
A kit session carries the feeds and the recovery entries only. The epoch wraps reach the joiner over a member
session, once a member's chain admits it. A device removed after the snapshot's chain was taken still verifies,
because that chain still lists it as active. Closing that needs a chain head the joiner can trust. A peer pool
does not carry one.

A remembered endpoint comes from a session a member's key opened: the address that answered, or the listen
endpoint the member sent first in that session. A member can therefore point others at any address it names,
as it can through its presence. The one address class refused is loopback: an endpoint another member
supplies, in a presence, a session, a recovery presence or an offer, is never dialed at a loopback address,
so a member cannot make a device probe its own machine. The recovery's epoch wraps fetch and the offer's
dial follow the same rule. A host name that resolves to loopback is refused the same way.
The same holds for a server origin a member's route record names: the API client and the relay dial it with
loopback refused. The origin the app configured in `SyncConfig.server` may be loopback, since the app chose
it, and so may a WebDAV store the app builds with `WebDavStore(allowLoopback: true)`. Every other dial
refuses loopback by default, including a WebDAV address read from a descriptor a member sealed into a
welcome. Tests run their peers on loopback and are the only other exception. A device on one machine therefore
reaches another through its LAN address or the relay, not through loopback.

### The relay

With `KODSYNC_PEERS=true`, the server pairs two peers that cannot reach each other and copies their bytes. The
bytes are a peer TLS session and then the peers' sync, under TLS keys the server never holds. So the operator
never sees plaintext, keys or record content. The operator does see, per pairing: the two source addresses,
the times the sockets open and close, the number and sizes of the frames, and the relay token in the URL. A
token is random and sits only in members' sealed presences, so the operator learns it only as an opaque
string. Anyone who has a token can take the listener's place or hold its slot. The TLS handshake still needs a
member's key, so such a party reads nothing and the session fails. Limits bound what a single source can do.
The caps in [server/README.md](../server/README.md) apply.

### The hole punch and the observed port

The rendezvous answer names the source port of the post, `observedPort`. The server already sees that port on
the socket, so the answer tells the caller nothing the server did not know. A post made for a punch is an
ordinary sealed presence under the pool's topic. The server still learns only an opaque topic, a time and an
address.

The endpoints a punch uses travel inside the relayed TLS session. Only the two members of that session learn
them. The punch connects the devices directly, so the server never sees its packets. A device that punches
reveals its public address and port to the other member only. A member's key is still needed to open the
session that carries them.

A punch dials the address the other member reports for itself inside that session, so a member can name any
public address as a punch target. The rule is kept as it is. The same member can already name any public
address as an endpoint in its presence, which the device dials directly, so a punch adds no reach. A device
that cannot punch to a target waits an hour (`kPunchRetryAfter`) before it tries that peer again, so one
target costs one punch window of 10 seconds per hour per peer. A narrower rule would have to match the
address the relay saw, and no device learns that address.

Endpoints come from other members, so a hostile member chooses where a device dials. Name lookups are bounded by
the dial's own timeout, so a resolver that never answers holds a dial for no longer than the dial itself. The dial refuses
unspecified, link-local and multicast addresses. An IPv6 form that carries an IPv4 address (IPv4-mapped,
NAT64 `64:ff9b::/96`, or IPv4-compatible) is refused when the IPv4 address inside it is. A host name, and a numeric
IPv4 form such as `0x7f.1` or `2130706433`, is resolved first: every address it resolves to must pass, and
each is tried in order. Loopback is refused for every endpoint a member supplies, as described above, so a hostile member cannot
make a device open a TCP connection to a local port. A peer that stops reading cannot hold a device: a write
that does not flush within 20 seconds fails, and an empty chunk that is not the last is refused. A read
of a message waits 20 seconds plus its bytes at 16 KiB/s in all, so a peer cannot hold the sync lane by
trickling bytes one at a time.

## Reporting

Report vulnerabilities privately, as [SECURITY.md](../SECURITY.md) describes. Do not open a public issue.
