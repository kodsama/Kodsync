# Pool modes: hosted, personal storage, peer to peer

<img src="brand/mark.svg" alt="" height="64" align="right">

Status: all three modes are built (protocol 2). Every mode uses CNSA 2.0 algorithms only, CMS
containers and TLS 1.3 through OpenSSL 3.5 or later.

| Mode | Where sealed data lives | What a server does | Works when |
| --- | --- | --- | --- |
| Hosted | The Kodsync server | Stores, orders, enforces removal | Any device is online |
| Personal storage | A folder the person controls: WebDAV, or a local or OS-synced folder | Nothing | The folder is reachable |
| Peer to peer | Only on the devices | Helps devices find each other; with its relay on, copies their sealed bytes when no direct path exists | Two devices are online at once |

Personal storage and peer to peer share one data model and can be combined in one pool (a folder
plus direct transfer between devices). Hosted pools are documented in
[protocol.md](protocol.md).

Everything sealed in these modes uses the same primitives as hosted mode: CMS containers (signed
data for signatures, authenticated enveloped data for sealed values), SHA-512 for every hash except the SHA-384 key fingerprint in an offer code,
`framePadded` buckets for record plaintext, and ML-DSA-87 and ML-KEM-1024 for signatures and key
encapsulation. The record envelope, record ids, epochs and the chain entry layout are the hosted
ones, byte for byte, so an app's data moves between modes without re-sealing.

## Data model: signed device feeds

Without a server to order writes and refuse removed devices, ordering and authority come from the
data. Each device appends to its own feed: a sequence of segments, each signed by the device and
linked to the segment before it by hash.

```
segment   = CMS SignedData (profile P1) over body
body      = header || entries
header    = "KSFD" || u8(2) || lp(app) || lp(poolId) || lp(deviceId) || u64(seq) || prev(64) || u32(count)
entry     = u8(kind) || u32(len) || bytes
prev      = SHA-512 of the previous segment's bytes as stored, 64 zero bytes when seq = 0
```

The signature covers the body, so it binds the app, the pool, the device and the position.
Hashing the stored bytes, never a re-encoding, is what makes `prev` and version ids stable.

Entry kinds (frozen for protocol 2 folder pools):

| Kind | Number | Bytes |
| --- | --- | --- |
| Record version | 1 | `lp(recordId) || u16(n) || n x parent(64) || u32(len) || envelope` |
| Chain entry | 2 | the entry's bytes exactly as [chain.dart](../kodsync/lib/src/chain.dart) builds them |
| Removal cut | 3 | `lp(deviceId) || u64(cut)` |
| Seen vector | 4 | `u32(n) \|\| n x (lp(deviceId) \|\| u64(seq))`, sorted by device id |
| Generation | 5 | `u64(generation)`, in a snapshot segment only |

- A record version's `envelope` is the hosted record envelope (a clear header, then the AES-256-GCM seal), sealed
  under the pool's epoch as today. Its `recordId` is the hosted opaque id.
- A version's id is SHA-512 of its payload (the bytes after kind and length). A version names the
  versions it replaced as parents. Tombstones are versions too.
- Entries are unpadded beyond the envelope's own padding. The chain entries are unpadded in hosted
  mode too.
- Kinds 6 and up are reserved. A reader refuses an unknown kind, so the segment is rejected.
- A segment holds at most 1024 entries and at most 8 MiB. Writers split more changes over segments.

What signed feeds give:

- **No write conflicts in storage.** A device writes only its own files, so a dumb folder needs no
  locking or compare-and-swap.
- **Authority without a server.** Membership comes from the chain (below). A segment counts only if
  its signature verifies under the key the chain gives its device.
- **Merges by history, not by clock.** Concurrent versions are merged through the app's existing
  `resolve`, in an order fixed by version id, so every device computes the same result.

## Authority: the membership chain as a feed

The membership chain is the one in [protocol.md](protocol.md#membership-chain), with the same entry
layout, the same types and the same signing rules. Each entry is signed by its actor and names the
hash of the entry before it. Entries are carried inside device segments, so the chain needs no
server to order it.

A reader builds the chain from the entries it can verify, whichever segment carries them:

- Each entry must verify under its actor's key and follow the rules for its type (below). An entry
  is self-authenticating, so a chain entry is trusted by its signature, not by the segment that
  carried it.
- Entries extend the chain from genesis by `seq` and `prev`. When two valid entries extend the same
  head (a fork), the winner is picked from their actors and kinds, never from their hashes:
  1. An entry that removes the actor of the other entry wins.
  2. Otherwise the owner's entry wins over a member's.
  3. Otherwise the kit's entry wins over a member's.
  4. Otherwise, two ordinary members' rotates tie-break by the smaller SHA-512. A member's kit
     entry is refused outright, so kit entries never fork.
  5. Otherwise, adds by different members, each for a different new device, commute. Every one is
     applied, in ascending SHA-512 order, each on the state the others left: its actor must still
     be active and its device still new. The smallest hash is the head that the next entry names.
     Each device reads the same head from the same entries, so the order is not a choice anyone
     makes. An add that fails in that order is not admitted, and the fork stops as in the rule below.
  Any other pair of ordinary entries has no winner, because a membership or ownership change must
  not depend on hash order. Two adds by one member at one seq stay a fork, so a member cannot
  admit two devices under one head.

  Rule 4 is the only place a hash decides a fork, and it is grindable: the member picks its new
  key, so it can retry until its entry hashes smaller. The tie-break therefore chooses which
  member's rotate the pool follows. It cannot change membership or ownership.

  The loser is ignored. When no entry wins and the adds do not commute, the chain stops at that
  head until a member signs a decisive entry at the same seq; the owner's entry always decides. Every fork is listed in
  `ChainView.forks` with all the competing entries and the winner, or none. A commuting pair is
  listed too, with the head as its winner. An app must show them.
  Hash order is not a defence against grinding, only a tie-break for rule 4. A removed device can
  sign any number of entries at the removal's seq, and none of them beats the removal, since rule 1
  applies whatever their hashes are. Its only remaining choice is a rotate that lands before its
  removal, which the rule above allows.

Rules applied to each type in folder mode:

| Type | Accepted when |
| --- | --- |
| genesis | seq 0, signed by the creator's own key, the first owner |
| add | actor is an active device; the new device id is unused, including ids of removed devices |
| remove | actor is the owner, or removes itself; the owner cannot remove itself while another device is active, so it transfers ownership first |
| owner | actor is the owner; the target is another active device |
| kit | actor is the owner |
| rotate | a rotation is due (a remove or rekey left another active member); actor is the owner, or the device whose rekey made it due; epoch is the next one; the wraps sit at the path its `SHA-512(auth)` names, and `auth` binds the head the entry follows |
| rekey | actor is the device; the new key signs its own position and `fromSeq`; `fromSeq` never moves back |
| recover-start | actor is the kit, signed by its key; no other recovery is open; the device is not a member |
| recover-cancel | actor is an active member; names the open recovery |
| recover-complete | actor is the kit; names the open recovery; carries an active member's countersign of that recovery's start, or, in a folder pool, the wait has elapsed on the provider's clock (below); then adds the device and makes it the owner |

Only the kit starts or completes a recovery, and only members sign anything else. A recovery is
one at a time.

Keys and eras. A rekey names `fromSeq`, the first feed seq the new key signs. The device's
history of signing keys is therefore a list of eras, each a key and the seqs it covers: the
superseded key covers seqs below `fromSeq`, the new key covers seqs from it. A segment counts
only under the key whose era covers its seq. A stolen superseded key that writes at or after the
rekey point is refused, and so is a later rekey that moves `fromSeq` back. Segments carry no
key field: the signature selects the era, so the format of a segment is unchanged.

Removal cut. A removed device keeps writing its own segments until the other devices know it is
gone, so its later segments must be ignored from a cut point. The cut is recorded in a removal cut
entry (kind 3) in the same segment as the remove entry, signed by the same key. It names the last
segment of the removed device that counts. The chain payload stays frozen, so the cut cannot live
there.

- Record versions in the removed device's segments with a seq above the cut are ignored.
- Chain entries a removed device signed before its removal still count, since they are signed by
  their actor and the rules already reject any entry it signs after its removal.
- A cut entry counts only when it is in a segment signed by the owner (removing another device) or
  by the removed device itself (leaving), and only when the chain holds the matching remove entry.

## Merging record versions

For each record id, the valid versions form a graph. The heads are the versions no other valid
version names as a parent.

- One head: that version is the record.
- Several heads (a concurrent edit): the heads are sorted by version id and folded through the
  app's `resolve`: the first two resolve to one value, which resolves with the third, and so on.
  `KeepLocal` and `KeepRemote` pick one of the two sides in that order. `Merged(body)` takes the
  body, with the larger `modifiedMs`. The fold does not write anything. Every device computes the
  same record from the same heads.
- A device that edits a record names every current head as the parents of its new version, which
  ends the conflict for everyone.

`SyncAdapter` stays as it is. The app sees the merged value through `applyRemote`, as in hosted
mode.

## Rollback, equivocation and gaps

- **Archive.** Each device keeps a local archive of every segment it has verified: per pool and
  feed, the highest seq and the bytes of each segment. The archive is the device's own record of what the
  folder showed. `package:kodsync/directory.dart` ships a durable one, `DirectoryFeedArchive`.
- **Rollback.** A folder that shows a feed with a lower highest seq than the archive holds is
  refused and not applied. For this device's own feed, `sync` throws `IntegrityException`. For another device's feed, the refusal is not listed (see Reporting). A device never reuses a
  seq it has archived, so a rolled-back own feed does not fork.
- **Equivocation.** Two valid segments from one device with the same seq and different bytes mean
  the device signed two histories. The feed is refused and the conflict reported.
- **Gaps.** Seqs in a feed must be contiguous from the first one present. A missing seq in the
  middle refuses the feed. A feed may start above 0 only after compaction (below): it must hold the
  snapshot segment compaction writes, and then `prev` is checked against the archive where the
  archive has the predecessor. A prefix deleted without a snapshot refuses the feed.
- **Tampering.** A segment whose signature fails, or whose entries do not parse, is dropped and
  counted. A chain entry in a dropped segment still counts if it verifies, and a gap it leaves in
  the chain stops the chain there. A malformed entry costs only its own segment, whoever signed it.
- **Reporting.** Every refusal and flag above except rollback is listed in `SyncReport.refusals`
  and `status().refusals` as a `FolderRefusal`: a kind (`malformed`, `forged`, `badSignature`,
  `changedSegment`, `equivocation`, `broken`, `fork`, `refusedChainEntry`, `overLimit`, `emptied`, `staleChain`), the device id when there is one, and the seq
  when there is one. Nothing else is thrown for them, so one bad feed never stops the pool. A
  rollback of this device's own feed still throws; another device's rollback refuses only its feed.
  `status().refusals` holds the last read's refusals of this session and is
  not persisted. A refused chain entry is listed as `refusedChainEntry`, with its actor and seq. Entries behind a stopped head are never tried and are not listed.

## Personal storage

The app supplies a `FolderStore` with five operations: list, read, write once, delete, and modified time (`modifiedMs`). The package
ships `DirectoryStore` (a local or OS-synced folder, with a file watch where the OS has one) and
`WebDavStore` (pure Dart, the `http` package). Apps wrap their existing iCloud, Google Drive,
OneDrive and Dropbox clients in the same interface.

Layout under the folder root the app gives its store:

```
feeds/<deviceId>/<seq>.seg      one segment per file, never rewritten except a torn write its writer repairs
blobs/<blobId>/<index>.chunk    sealed 4 MiB chunks, as in hosted mode (4194504 bytes each)
offers/<offerId>.hello          the new device's sealed hello
offers/<offerId>.answer         the member's sealed answer
offers/<offerId>.reveal         the new device's sealed nonce, written after it opens the answer
offers/<offerId>.welcome        the member's sealed welcome, written once the digits are confirmed
recover/<hash>.start            the recover-start entry, its file time is the recovery clock's anchor
recover/<hash>.complete         the recover-complete entry
recover/<startHash>.attest.<deviceId>.<sigHash>  a member's countersign of that recover-start
clock/<probe>.probe              a probe file the recovery clock writes and removes at each read
```

- **Write once.** A segment name is never reused by its writer. Some providers ignore write-once,
  so `WebDavStore` checks with a HEAD before its conditional PUT, because rclone's WebDAV server
  ignores `If-None-Match`. The check and the PUT are not atomic; a device never writes a name twice,
  so two writers would have to pick the same name, which the layout rules out. After each segment
  write the writer reads the file back and fails the write if the folder holds other bytes. Readers
  compare every folder segment with their archive. A copy that differs was overwritten or torn: the
  archived copy is used, the feed stays applied, and the sync report lists the segment under
  `changedSegments`. `DirectoryStore` claims the name with an exclusive create, then renames a fully
  written temp file over the claim. A crash before the rename leaves an empty claim, which fails
  its signature on read. The writer archives a segment before it writes the folder. A mark
  is set before each segment write and cleared after its read-back. When a mark is left, or the
  folder lacks the device's newest archived segment, the writer rewrites its own missing or torn
  archived segments (`FeedWriter.repair`) before it reads or appends. A clean feed costs one
  listing and no reads, so a failed PUT does not block its feed. Other bytes at its own name are left as they are for readers
  to report.
- **Hostile folder.** Listings and files are untrusted and every read is capped before it is
  buffered: a file at 8 MiB, a listing at 16 MiB, 10,000 files per feed, 100,000 files
  and 512 MiB per sync (`folder_store.dart`). A feed over a cap is refused for that sync with an
  `overLimit` refusal and not applied, and the rest of the folder still reads. Hrefs that name
  another origin or path are ignored. A name that is not one entry (`..`, a `/`, a NUL or other
  control character) is refused as `malformed` and skipped. A feed directory that is not a device
  id, or that the store refuses (a link), is refused as `malformed` and read as the archive holds
  it. Links inside the folder are refused when the store checks a path (`DirectoryStore`); a writer that swaps a checked component during the call is outside this check, so the folder's writer is trusted not to race its own store. Device ids are checked at admission: 22 canonical base64url
  characters, no case-insensitive collision with a known device.
- **Polling.** Storage has no live notices. A device lists the folder on a fixed interval, and
  `DirectoryStore` also re-lists on any OS file event. The events feed carries no counters in this
  mode.
- **Blobs** use the hosted chunk format and key derivation, with the chunk files as storage. A chunk
  name is written once: a name that already holds other bytes fails the put, and a read fails on a
  missing chunk or a chunk that does not open. Delete removes the blob's folder. The
  record that names a blob is written after its chunks, so a reader never finds a reference without
  its chunks.

### Pairing with a folder

A new device never picks a mode: one offer goes out on every route it has (see
[integration.md](integration.md#3-new-device-showing-the-offer)), and the pool's member takes the
route its pool uses. For a folder pool that is the folder, when the new device reaches it through
the constructor's `joinFolders`, or else the direct offer session described under peer pools below,
which needs the two devices on one network. Over the session the member still writes the hello,
answer, reveal and welcome files into the folder, and sends the welcome alone: the new device reads
the pool from the folder, which it opens from the descriptor in the welcome.

Pairing needs no Kodsync server. It follows the hosted offer exactly (see
[protocol.md](protocol.md#offers-adding-a-device)): the QR carries the 256-bit offer secret, the
hello and the welcome are sealed under keys derived from it, the welcome also under a fresh KEM
encapsulation, and the six confirmation digits come from the member's answer and the
commit-then-reveal nonce, before any key is written. The only difference is the transport: the
new device writes its hello to `offers/`, the member reads it and writes its answer, the new
device opens it and writes its sealed nonce to `offers/`, both show the digits, and only after the
person confirmed them does the member write the welcome. Each file is written once, so a second
answer to one offer is refused: the member whose answer is not the one in the folder shows no
digits and writes no welcome. The storage provider sees sealed files and the offer id, never the secret.

The calls are the same for folder and peer offers. The member runs `approveOffer`, then
`confirmationDigits`, then `admitDevice` once the person confirmed the digits; `addDevice(qrText,
confirmDigits:)` runs all three. The new device runs `joinPool(confirmDigits:)`, or `openOffer` with
`waitForWelcome(onDigits:)` and `acceptWelcome`.

A folder offer lasts 15 minutes. A hosted one lasts 10. A folder has no server to expire it, so each member
refuses a hello whose `createdAtMs` is older than that, and the new device deletes its own
`offers/` files when its wait runs out. A device that closes without waiting leaves its hello until
someone deletes it, but no member answers it after the window.

Folder credentials travel inside the sealed welcome, so the new device does not retype them. The
library keeps the descriptor with the pool's keys and opens the folder through `openFolder` on
every start.

An invite that never completes lapses after the 15-minute window, and the owner removes it. A device
that has written any segment to the folder is proven and never lapses; its own member record is one
such segment. The provider's modified time of the add entry is read only for a device with none.

### Compaction by generation

Feeds grow with every change. A device compacts its own feed by writing a snapshot: one ordinary
segment, at the next seq, that carries what still matters:

- the record versions it heads (its own versions that no counted version replaces),
- every chain and cut entry in its own segments, whoever signed them,
- a generation entry (kind 5), one more than the newest snapshot's before it,
- its seen vector (kind 4): the highest seq it has verified for each device feed.

A snapshot holds at most 1024 entries. A device whose live state needs more refuses to compact and
keeps its feed; splitting one snapshot over several is not built.

After the snapshot, the device deletes its segments at or below the lowest seq that every other
active member has verified in its feed, read from each member's latest seen entry. A member with no
seen entry, or one that verified less, blocks every deletion. A member that has written no segment
is skipped: it has read nothing, and it reads the snapshot when its first segment arrives. Status lists such
a member as silent (`PoolStatus.silentMembers`), so the owner can remove a device that will never write. A seen entry counts only for a device
whose segments the folder holds, and only up to that device's newest one: a claim past it is ignored,
so the compactor waits instead of deleting history the member may never have read. The archive keeps every segment, so
a rolled-back folder is still refused. Repair starts at the newest snapshot, so a deleted segment is
never written back.

A new device never needs old segments. Its join reads the chain and the current heads.

### Epoch wraps

A rotation is two writes, in this order. First the wraps, one file per active member and one for
the kit, each written once at `wraps/<epoch>/<b64u SHA-512(auth_epoch)>/<recipient>.wrap`. Then the
segment with the rotate entry, which commits to that same `SHA-512(auth_epoch)`. `auth_epoch` is the
same value as in hosted mode (`docs/protocol.md`, "Wraps"): an HMAC over the epoch, the new key and
the rotate entry's `prev`, the chain head it follows. A reader opens a
wrap only where the chain says the epoch is, and refuses a wrap whose auth does not hash to the
committed value, even when the auth verifies against the previous key. A rotator holds the
previous key, so it could make such an auth; the chain's commitment is what refuses it.

Epoch 1 has no rotate entry. The kit's wrap of epoch 1 sits at `wraps/1/genesis/recovery.wrap` and
carries the kit's proof of the first key, as hosted mode does. A device joining the pool gets its
epoch key from its welcome, not from a wrap.

A removal triggers rotation exactly as in hosted mode: the remover writes the removal, then the
rotation, so the removed device has no wrap for the new epoch. The removed device still holds the
old keys, so it reads what it wrote before the rotation and nothing after. The storage provider can
still delete files, and the app still advises changing the storage password after a removal.

### Recovery in folder mode

The kit's keys are random, not derived from the words. The 24 words give a kit id and a kit key
encryption key, as in hosted mode; the sealed kit package travels in the chain's genesis and kit
entries, and the words open it to the kit's keys. A recovery is a chain
entry signed by the kit: `recover-start` names the new device, `recover-complete` adds it. Any
active member can veto the open recovery with `recover-cancel`, which names the recovery it stops.
A veto and a completion both spend the kit: no recovery starts until a kit entry replaces it, and
the recovered device holds the new words to confirm.
The recovering device opens the epoch wraps that the kit can open and checks the first key against
the kit's root, then reads every epoch the folder holds.

The wait is 72 hours, and a recovery completes in one of two ways.

- **A member countersigns.** An active member signs `chainRecoverAttestMessage` over the
  recovery's recover-start hash, and the kit's recover-complete carries that signature. The member
  signs only after 72 hours on its own clock from its first sight of the start, and never once it
  has vetoed the recovery (`countersignRecovery`). Every device checks the countersign against the
  chain, so a countersign for another recovery of the same device is refused.
- **No member answers (folder pools).** The complete carries no countersign and is valid only when the provider's
  clock says 72 hours have passed since the start. The chain cannot check that clock; the reader
  supplies it as `recoveryElapsed` and each device says which clock it uses in
  [security.md](security.md#recovery-clocks). The chain refuses this path once an active member has
  written a segment past the start: the folder read checks that per start (a segment of another
  device, or a later segment of the device that holds the start, counts as past it), and from then
  on only a countersign completes the recovery.

A member that is offline for the whole window cannot veto, so the countersign needs a member to be
online at the end of it. A complete without either is not part of the chain.

A completed recovery makes the recovered device the owner. The kit proves it, and the lost device
may have been the owner.

### Removed devices

A removed device still has the folder credentials. It cannot forge entries (signatures, the chain
rules and the cut), it can delete files, and it can still write its own feed until the cut. It does
not read new epochs.

### Deleting a folder pool

The owner's delete entry (chain kind 12) goes in one segment, which stays in the folder as the
tombstone. Every other file is removed. A device that reads the tombstone forgets the pool and throws
`DeviceRemovedException`; the app decides whether to wipe, as after a removal. A folder with the tombstone plus some files reads as deleted. A folder
with no feed left, while a device's archive holds one, is refused as `emptied`: nothing is wiped,
and it is not a rollback. The tombstone is what lets deletion stand without emptying the folder.

## Peer to peer

Devices exchange missing feed segments directly. A server, when one is reachable, helps them find
each other. A peer pool also works with no server at all: it is created, paired and synced between
devices that can reach each other.

A peer pool is registered nowhere on the server. Its chain and recovery kit stay on the devices that
hold them. The server holds no pool, chain, record or blob for it and sees only rendezvous presences
and its clock, and, with the relay on, the sealed bytes of relayed sessions. Creating one needs no server, and a pool made while the server is unreachable recovers
like any other: a member's countersign completes the recovery (see Recovery with the kit below).
Pairing a device into a peer pool is built. Recovering one with the kit is built too: a joiner takes a
member's snapshot over a session, and checks the member's key against the chain it received.

Each round finds members two ways: the rendezvous and the
endpoints the device remembers. None is required, and the failure of one does not fail the round.
There is no local-network or multicast discovery: a device on the same LAN is found only through the
rendezvous or a remembered endpoint.

- **Rendezvous.** A device posts a presence under an opaque topic derived from the pool key
  (`derive(NK, "rendezvous", [], 32)`, where NK is the pool's naming key; 32 bytes is the server's
  topic size). The presence is sealed under the current epoch key with the label `peer-presence`, and is not
  device-signed. It names the device's endpoints and the chain seq the device has verified, and it
  is bound to its topic, epoch and device id in the AAD. The `PUT` answer returns the caller's
  observed address. The `GET` answers only the presences. A reader keeps a presence only when an active member's id opens it under the reader's
  current epoch key, and drops the rest, naming the reason. A removed device holds no later epoch
  key, so after a rotation it cannot post a presence that opens. A member that missed a rotation
  posts under the older epoch, which readers drop until it catches up through a session. Device
  identity is proven by the TLS handshake, not by the presence. Any active member holds the
  epoch key and so can seal a presence that names another member's id; that presence points at an
  address, and the handshake then fails unless the named member answers there. The server learns that some devices are online at
  some addresses, and nothing about the pool. Two pools never share a topic, and a request names
  only its own topic. Requests are rate limited per address and per topic. A round that cannot
  reach the server, or that the server refuses, names `server` among its drops and asks the server
  nothing more that round. Each request waits at most 10 seconds.
- **Remembered endpoints.** A device keeps, per member, the last four endpoints it reached the member
  on or that the member named as its listen endpoint, newest first, in its stored pool. A member also keeps
  the endpoint a new device answered its QR on. A device listens again on the port it last
  listened on, its offer included, so those endpoints stay right after pairing and across
  restarts; it takes a free port when that one is busy. A removed member is not dialed and is
  dropped from the store at the next change.
- **Round.** A round posts the device's presence, reads the other active members' presences, and
  dials up to four members (`kPeerDialCap`): first those the rendezvous showed, in device
  id order, then remembered ones. A member's endpoints are tried in that order too: the presence's, then the remembered. Each dialed peer gets one exchange over its own session. A peer no endpoint reaches, or that refuses the handshake, is
  reported for that peer; the rest of the round still runs. An inbound connection is served by
  one exchange as well. Its TLS handshake has 10 seconds from its first byte
  (`kInboundHandshakeMax`). Once admitted, the exchange has 10 minutes (`kPeerConnectionMax`),
  counted from admission, and a peer that runs past it is cut off. At
  most 8 inbound connections wait or run at once (`kInboundQueueMax`); one past that is closed
  unread. A peer pool's `sync` runs a round, then the folder sync, and
  `servePeers` runs the inbound side while the app is in the foreground. See
  [integration.md](integration.md#peer-pools).
- **Messages.** A session message longer than one frame is sent as ordered chunks of at most 192 KiB,
  each with a flag byte. The receiver refuses a message over 8 MiB as it reads them
  (see protocol.md, Peer sessions).

Transport is pluggable. The package ships TCP to any directly reachable
address, and a relay for peers that cannot reach each other. A dial tries the presence's direct
addresses first, each with a 5 second connect timeout, then the relay.

- **Relay.** A device that serves peers listens on a relay token, a fresh random 32 bytes per
  serve, carried in its sealed presence. A dialer whose direct addresses all fail pairs with that
  listener through the server's WebSocket relay (see protocol.md, Relay). The client opens TLS 1.3
  to the server, upgrades to a WebSocket on the token, and runs the peer TLS session inside it. The relay copies bytes it
  cannot read, so the peer TLS session inside it is end to end. The server must run with
  `KODSYNC_PEERS=true`; without it the rendezvous and relay routes answer `404`, so devices dial and listen directly only. The relay is capped per
  pairing (64 MiB, 10 minutes) and per address.
- **Hole punch.** Runs only inside a relayed session, so it needs the relay. Once the handshake
  over the relay completes, each side posts a presence from a fresh source port (it binds one
  port, so the server's answer names the NAT mapping of that port), and both sides send the
  endpoint the server saw to each other inside the relayed session. Then both connect from their
  bound port to the other's endpoint for up to 10 seconds, one attempt every 250 ms. On the first socket that connects, the lower device id is the TLS client: the peer TLS handshake
  runs there, and the sync moves to that socket.
  The relay closes only after that handshake. If no socket lands, or the new handshake fails, the
  sync stays on the relay. Symmetric NAT, which gives each destination its own port, falls back to
  the relay. So does any NAT that drops the mapping before both sides punch. A server without
  the relay gets no punch, and a device that cannot read its own observed port does not punch. A
  punch target must be a routable unicast IP address: an unspecified, loopback, link-local or
  multicast address, or a host name, is not punched.

Each connection runs mutual TLS 1.3 through OpenSSL 3.5 or later. The profile is fixed:
`TLS_AES_256_GCM_SHA384` only, group `MLKEM1024` only, signature `mldsa87` only. Session tickets,
0-RTT, renegotiation and compression are off.

- Each device presents a self-signed X.509 v3 certificate with an ML-DSA-87 key, built from its
  device sign key seed. The dialer pins the member's key from its chain and refuses any other. The
  listener admits any active member's key and learns the device id from it.
- A recovering joiner presents its kit key. Members admit only the pool's kit key.
- Each side sends its listen endpoint, then the sync, as messages inside the session. There is no
  custom handshake and no pool key in the transport. The frames are in protocol.md, Peer sessions.

Segment exchange is a request for the seqs a peer has not archived. The receiver verifies every
segment with the same rules as the folder. A peer's data is never trusted on its word.

Limits to state plainly: data moves only while two devices are online together. Phones sleep in
the background. Some networks block every direct path. A pool that needs its data everywhere
should combine a folder with peer transfer.

### Peer pools and pairing

A peer pool is a folder pool whose folder is device-local. Its chain is a feed like any folder
pool's, so a peer round carries it. The server holds nothing for it, and only the rendezvous
uses the server.

Pairing reuses the folder pairing (`folder_pairing.dart`). The offer files `offers/<id>.hello`,
`offers/<id>.answer`, `offers/<id>.reveal` and `offers/<id>.welcome` keep their bytes and paths. A peer offer moves
them as frames over one offer session. The member writes what it receives into its pool's folder
under those paths; the new device, which holds no pool folder yet, keeps the offer files and a
peer pool's feed files in memory, and moves the feed files into its device folder, under
`pools/<pool id>/`, once the welcome names the pool:

- QR text: `kodsync:offer?v=3&app=<app>&s=<b64u secret>[&f=<b64u SHA-384 of the device's raw key>][&server=...][&e=<host:port>]...` with one `e` per
  address the new device listens on, at most 8, each at most 256 bytes and percent-encoded. The
  new device finds its addresses itself, IPv4 first, and listens on every interface. The member
  connects to all of them at once, then to the endpoints the new device posted under the offer
  topic (below), and runs the handshake on the first connection only: the new device serves the
  first session that proves the secret, so a second handshake would race it. `f` is present exactly
  when `e` is present. The same offer is also posted on the server, so one code reaches any kind of
  pool. v=1 and v=2 codes are refused.
- Offer rendezvous: the new device posts its endpoints on the server's rendezvous under the topic
  `derive(secret, "peer-offer-topic", app, 32)`, sealed under `derive(secret, "peer-offer-blob", app)`.
  The member reads the topic and opens what its secret opens. A blob sealed under another offer's key
  is dropped. The post is repeated every minute while the offer lasts, since a presence lives two
  minutes. When the server cannot be reached, the offer goes on without the post and the QR's
  endpoints are the only route, and the post is tried again at the next minute. A server that
  refuses the post, such as one without `KODSYNC_PEERS=true`, gets no more posts, and the offer goes
  on. The member reads the topic on its own pool's server, and a failed read leaves it the QR's
  endpoints. The server holds only that blob under a topic no pool can be linked to.
- Session: TLS 1.3 as in protocol.md, Peer sessions. The new device presents a fresh self-signed
  ML-DSA-87 certificate, and the member pins the key whose SHA-384 is `f`. The member presents no client
  certificate. The new device listens; the member dials. The member's first application bytes are the
  offer proof, 64 bytes: HMAC-SHA-512 keyed with the offer secret over the TLS exporter value for the
  label `kodsync offer proof`. The new device closes the session when the proof does not match.
- Frames over the session, after the proof, each sent as one length-prefixed frame:
  1. new device to member: the hello blob, as the file holds it.
  2. member to new device: `0x05 || answer blob`.
  3. new device to member: `0x04 || reveal blob`. Both sides show the digits.
  4. member to new device, only after the person confirmed the digits: `0x01 || welcome blob`,
     then, for a peer pool, one `0x02 || lp(path) || file bytes` for each file under `feeds/` in
     the member's store, then `0x03`, and the session closes. A folder pool's member sends no
     files. The welcome says which: a peer pool's carries `"peer": true` and an empty `folder`.
- Commit order is the folder order and is not changed. The member appends the admission to its
  chain only after the person confirmed the digits. The new device moves the received feed files into its device folder once it opens the
  welcome, then the digits are checked, and only after a match does it keep the pool. A mismatch
  or a cancel removes the files that pairing wrote and keeps no pool.
- The welcome frame is sent first, and the new device writes the welcome file last, after the feed
  files, when the end frame arrives. The folder join reads a welcome as the
  signal that the snapshot is complete. A folder reader treats an empty welcome file as not yet
  written, since a store claims the name before it renames the whole file over the claim.
- A session whose proof does not check, such as one without the offer secret, is closed. The new
  device keeps listening until one member completes the session or the offer ends.
- A file over the message limit (8 MiB) is not sent, and the pairing is refused for that pool.
- Epoch wraps are not in the snapshot. The welcome carries the epoch keys.

### Recovery with the kit

A joiner with the kit words finds the members under the recovery topic, derived from the kit id.
Every member's recovery presence carries the chain's current sealed kit package, which the words
open. Recovery presences are sealed under the kit id as key, so anyone who knows the kit id
can read or post one. A joiner therefore trusts the member's key from the
TLS handshake, checked against its chain, never the presence.

1. The joiner dials an endpoint and presents its kit key as its client certificate. Members admit
   only the pool's kit key, and only while the kit is live.
2. The member sends the pool's feeds and recovery entries. It sends no epoch wraps.
3. The joiner writes the snapshot, checks that its chain extends this pool's kit, and accepts the
   member's key only when an active member of that chain holds it. It pushes its start, and any
   other endpoint is tried next.
4. Members countersign the start once their own clock has passed 72 hours from first sight. The
   joiner then completes with a countersign, found in the snapshot, and pushes its complete. The
   member applies it to its chain before it acknowledges.
5. The recovered device dials a member as itself, with its device key. The member's chain now admits
   that key, so it sends the epoch wraps. The joiner opens them with the kit. A member that has not
   applied the complete refuses the session, and the joiner tries another member or retries later.
   A retry pushes the complete again and asks for the wraps again.

A member removed after the chain the joiner received was taken is still active in that chain, so
its key checks out. The joiner cannot tell that chain from a current one without a trusted
head. See [security.md](security.md#without-the-server).

## Live notices

The server's live event stream is for hosted pools only. `changes({pollEvery})` on a folder or peer
pool polls the pool's folder instead and emits `resync` every `pollEvery` (30 seconds by default),
with `records` and `membership` when a read shows a change. A peer pool's folder changes only when
this device syncs or serves a peer, so the notices there follow the device's own exchanges. Keep the
timer too.

## For third-party apps

The same `Kodsync` API covers all modes: `createPool(mode: ...)`, offers, recovery and `sync`.
Hosted stays the default. Apps choose the modes they offer, and the person chooses one when the
pool is made; a joining device follows the pool it joins.

Large files: a file becomes sealed 4 MiB chunks plus a reference record, in all modes (see
[Blobs](protocol.md#blobs-files-too-large-for-a-record)).

## Limits

- The 72-hour wait is enforced by members' signing policy. In folder pools, without a member, the
  outside clock each reader supplies also applies: the provider's file time (`folderRecoveryClock`).
  The chain holds no time. A peer pool has no outside clock, so a recovery there needs a member.
- Concurrent membership changes with no owner or removal among them stop the chain at that seq,
  except rotates (the smaller hash wins) and adds of different devices by different members (all
  applied); see the fork rules above. The
  owner's next entry at that seq resolves it: the owner's entry beats every member's entry at the
  same seq, so the chain moves on and the members' entries are dropped. A member cannot resolve it,
  and a device that is not the owner, and is offline, can leave such a fork open until the owner
  returns.
- The owner leaves by transferring ownership first. The last device may leave; on a hosted pool, `deletePoolIfLast` deletes the pool with it.
- A device that leaves writes its tombstone, its remove entry and a cut naming that same segment in
  one segment. Its records stay counted for later readers, as after a removal.
- Rollback is detected only against a device's own archive. A device that joins after a rollback
  sees the folder's version, and so cannot tell a rollback from a quiet folder.
- A device that joins after compaction starts each feed at its first segment present. It cannot
  tell a compacted history from older segments the folder withholds, so records that exist only in
  those withheld segments do not appear to it.
- A device that signs two segments with one seq is refused, and so is its feed. A removed device
  can use that to make the owner's view of its feed disappear until the owner handles it. The
  record data of the other devices is not affected.
- The storage provider sees feed sizes, segment counts and timing, the same kind of metadata the
  hosted server sees, and the names of the feed folders.
- Peer transfer needs both devices online at once and a network path between them.
- A hostile folder can still withhold or delay any file, make each sync download a feed up to its
  caps, and refuse a feed by writing it over a cap. The caps bound memory and bandwidth per sync,
  not the number of devices a removed device's feed can hold or the storage it uses.
