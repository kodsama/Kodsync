# Routes: where a pool's files live

<img src="brand/mark.svg" alt="" height="64" align="right">

Status: routes are built (protocol 2). Every pool is a feed pool. A pool lists one or more routes.
Every route uses CNSA 2.0 algorithms only, CMS containers and TLS 1.3 through OpenSSL 3.5 or later.

| Route | Where the files live | What the route does | Works when |
| --- | --- | --- | --- |
| Server (`PoolRoute.server()`) | The Kodsync server | Stores files write-once, checks who writes, runs the offer mailbox | The server is reachable and the device is a member |
| Folder (`PoolRoute.folder(...)`) | A folder the person controls: WebDAV, or a local or OS-synced folder | Nothing | The folder is reachable |
| Peers (`PoolRoute.peers()`) | Only on the devices | Helps devices find each other; relays sealed bytes when no direct path exists, with the server relay on | Two members are online at once |

A pool can mix routes. A pool with a server and a folder goes on when one of them is down.

Everything sealed in a route uses the same primitives: CMS containers (signed data for signatures,
authenticated enveloped data for sealed values), SHA-512 for every hash except the SHA-384 key
fingerprint in an offer code, `framePadded` buckets for record plaintext, and ML-DSA-87 and
ML-KEM-1024 for signatures and key encapsulation. The record envelope, record ids, epochs and the
chain entry layout are the ones [protocol.md](protocol.md) defines. A route stores those bytes as
they are. It never re-seals them.

## Data model: signed device feeds

A route can refuse, withhold or delay a file, so ordering and authority come from the data. Each
device appends to its own feed: a sequence of segments, each signed by the device and linked to the
segment before it by hash.

```
segment   = CMS SignedData (profile P1) over body
body      = header || entries
header    = "KSFD" || u8(2) || lp(app) || lp(poolId) || lp(deviceId) || u64(seq) || prev(64) || u32(count)
entry     = u8(kind) || u32(len) || bytes
prev      = SHA-512 of the previous segment's bytes as stored, 64 zero bytes when seq = 0
```

The signature covers the body, so it binds the app, the pool, the device and the position.
Hashing the stored bytes, never a re-encoding, keeps `prev` and version ids stable.

Entry kinds (frozen for protocol 2):

| Kind | Number | Bytes |
| --- | --- | --- |
| Record version | 1 | `lp(recordId) \|\| u16(n) \|\| n x parent(64) \|\| u32(len) \|\| envelope` |
| Chain entry | 2 | the entry's bytes exactly as [chain.dart](../kodsync/lib/src/chain.dart) builds them |
| Removal cut | 3 | `lp(deviceId) \|\| u64(cut) \|\| hash (64)`, or without `hash` in a device's cut of itself |
| Seen | 4 | `u64(headSeq) \|\| headHash (64) \|\| u32(n) \|\| n x (lp(deviceId) \|\| u64(seq))`: the chain head the writer adopted, then its vector sorted by device id |
| Generation | 5 | `u64(generation)`, in a snapshot segment only |

- A record version's `envelope` is the record envelope, sealed under the pool's epoch.
- A version's id is SHA-512 of its payload (the bytes after kind and length). A version names the
  versions it replaced as parents. Tombstones are versions too.
- Kinds 6 and up are reserved. A reader refuses an unknown kind, so the segment is rejected.
- A segment holds at most 1024 entries and at most 8 MiB. Writers split more changes over segments.

What feeds give:

- **No write conflicts in storage.** A device writes only its own files, so a plain folder needs no
  locking or compare-and-swap.
- **Authority without a server.** Membership comes from the chain (below). A segment counts only if
  its signature verifies under the key the chain gives its device.
- **Merges by history, not by clock.** Concurrent versions merge through the app's `resolve`, in an
  order fixed by version id, so every device computes the same result.
- Record versions in a removed device's segments with a seq above its cut are ignored. A cut of
  another device carries the SHA-512 of that device's segment at the cut, as the remover verified it.
  When the folder's segment at the cut is missing or hashes otherwise, none of the removed device's
  records count. Segments link by hash, so the cut fixes every segment up to it, and a removed device
  that signs its old seqs again cannot pass new records to a device that never read the first copies.
  A reader at 1.5.0 or older refuses a cut with a hash as malformed. A cut of another device written
  at 1.5.0 or older carries none. It counts only where the reader archived the removed device's
  segment at the cut before, and the folder's segment there is that one; a reader that never held it
  counts none of the removed device's records.
- Chain entries a removed device signed before its removal still count, since they are signed by
  their actor and the rules already reject any entry it signs after its removal.
- A cut entry counts only when it is in a segment signed by an active member (removing another device)
  or by the removed device itself (leaving), and only when the chain holds the matching remove entry.

## Authority: the membership chain as a feed

The membership chain is the one in [protocol.md](protocol.md#membership-chain), with the same entry
layout, the same types and the same signing rules. Each entry is signed by its actor and names the
hash of the entry before it. Entries are carried inside device segments, so the chain needs no
server to order it.

A reader builds the chain from the entries it can verify, whichever segment carries them:

- Each entry must verify under its actor's key and follow the rules for its type (below). An entry
  is self-authenticating, so a chain entry is trusted by its signature, not by the segment that
  carried it.
- Entries extend the chain from genesis by `seq` and `prev`. When two or more valid entries extend
  the same head (a fork), one of them wins. Every device picks the same one from the same entries and
  acks, whatever order it read them in:
  1. Adds by different members, each for a different new device, commute. Every one is applied, in
     ascending SHA-512 order, each on the state the others left: its actor must still be active and
     its device still new. The smallest hash is the head that the next entry names. The stored chain
     keeps every add applied at the seq, not only the head: a later read finds each one by its hash,
     and a fork that settles on one of the others is admitted.
  2. Acknowledged. A member's ack is the head named in the newest seen entry of its feed. Only a
     member whose feed this read accepts votes: a stored ack of a member whose feed the read refuses
     (equivocation, rollback, broken) counts for nothing, as its fresh ack would not. Each
     remaining member active before the fork votes for the entry on the path from its ack back down to the
     fork's seq. An entry that more than half of those members voted for wins. A member with no
     ack past the fork counts against every entry. So an entry the pool has built on keeps its seq
     against a sibling that arrives later.
  3. Withdrawn. An entry loses when its own signer acknowledged a sibling: its ack votes for
     another entry at that seq, or this device's stored chain holds the sibling there and the
     signer's ack has named that stored entry or a later one. A signer that took a sibling has
     given its own entry up, or signed it after the fact. If every entry is withdrawn, none is.
  4. Order. The rest settle by a total order, first rule that differs:
     - An entry that removes the signer of another, while that one does not remove its signer
       back, wins over it. A mutual removal, or a cycle of removals, leaves the next rules to decide.
     - A member's entry beats an entry of the recovery kit. A removed device may still hold the kit,
       and a kit entry that won would orphan the members' branch. The kit only retries at a later seq.
     - Between two members, the more senior one wins. A member's seniority is the seq that admitted
       it: 0 for the creator, the add's seq for an added device, and the recover-complete's seq for a
       recovered one. Members admitted at one seq order by device id, ascending.
     - Two entries of one signer: the smaller SHA-512 wins.

  Every fork after genesis has a winner. Only a fork among the genesis entries of a read that pins no
  genesis has none, and it reads as an empty view. A folder join pins the genesis whose chain holds
  the entry its welcome names, so a genesis planted in the folder cannot stall it.

  The hash decides only between entries of one signer, and that signer can grind it by retrying.
  So the hash only picks which of one member's own entries stands. It never ranks one member over
  another.

  Acks are stored with the chain on each device, and a device keeps the newest ack it verified of
  each member, so a route that withholds or compacts segments cannot make it forget one. A read
  merges the acks of the segments it verifies and settles its forks again with them. A stored ack
  votes in a read only while its member's feed is accepted there, so the fork settles the same on a
  device that stored the ack and on one that never did.

  A device follows the chain the rules pick. When its stored head lost a fork, it stores the winner
  and writes on from there. A read that would drop a stored entry that no fork in that read settled
  is refused: that is a route withholding entries, not a fork. Every fork is listed in
  `ChainView.forks` with all the competing entries and the winner. A commuting fork is listed with
  the head as its winner. An app must show them.

  A read is bounded. It holds at most 32 candidates for a seq from carriers other than the actor's
  own segment. An entry in its actor's own segment is held without that cap, since a folder can
  plant forged segments under any device's name. The own-segment entries are tried first, and only
  when that segment's signature verifies under the actor's key at the state the read has reached. A
  feed's segments are checked in seq order, and the first forgery in a feed ends its checks; a read
  makes at most 2048 segment checks, and past that no own segment is taken. An
  actor gets 4 entries whose signature fails and 4 whose signature verifies, per seq, counted
  separately. A failed signature is charged only when it fails, and a verified entry is never charged
  against the failed budget. An entry whose actor holds no key is refused without a check. Signature
  checks run once per entry and signing key. Entries past those budgets are neither verified nor
  listed, so a folder that plants entries can delay the chain but cannot make the read check without
  bound or pick an entry that does not verify. An honest entry that only other members' feeds carry
  can still be passed over by 4 failed signatures naming its actor at its seq. An entry in its
  actor's own feed cannot be.

  A removed device keeps its key and can sign entries at the seqs where it was active. Where its entry
  does not commute with the honest one (rule 1 above), it loses when more than half of the members
  active there acknowledged the honest entry, when the removed device itself had acknowledged it, or
  when this device stored the honest entry and the removed device's ack named it. An add that commutes
  is applied beside the honest one, whatever the acks say. Otherwise it can win only where none of
  that holds: a race that no other
  member saw, which in a pool of two is a race between the two devices.
- A write that loses its seq is written again on the new head, up to 3 times, until its effect is in
  the chain: a removal until the device is gone, a leave until this device is gone, a kit until the
  chain names it, a veto until no recovery is open, a delete until the pool is deleted. After the
  third loss the call throws `KodsyncException('the chain entry did not land')` and nothing is
  forgotten. A removal rotates the epoch only when the chain it lands in makes a rotation due.
- A device that left or deleted forgets the pool, so it cannot write again when its entry loses a
  fork later. The most senior active member other than the losers applies it instead: it removes a
  device whose own removal lost while it stays active, and deletes the pool for a delete that lost
  while its signer stays active.

Rules applied to each type in a feed pool:

| Type | Accepted when |
| --- | --- |
| genesis | seq 0, signed by the creator's own key; the creator is the first member, admitted at seq 0 |
| add | actor is an active member; the new device id is unused, including ids of removed devices, and is not the device of an open recovery; neither of its keys is the open recovery's, and neither belongs to a device the chain ever admitted, including the keys that device held before a rekey, nor to a kit the chain named |
| remove | actor is an active member; the device is an active member, the actor itself or another. Any member may remove any member, the creator included, and the last active member may leave |
| kit | actor is an active member, whether or not a veto stands; neither of its keys belongs to a device the chain admitted or to an earlier kit, except that the live kit, not yet spent, may be stated again |
| rotate | a rotation is due (a remove or rekey left another active member); actor is any active member; epoch is the next one; the wraps sit at the path its commitment `SHA-512(u32(epoch) \|\| key \|\| naming \|\| auth)` names, and `auth` binds the head the entry follows |
| delete | actor is an active member; the pool is gone after it |
| rekey | actor is the device; the new key signs its own position and `fromSeq`; `fromSeq` is past the current key's; neither new key belongs to another device the chain admitted, to a kit the chain named, or to the open recovery |
| recover-start | actor is the kit, signed by its key; no other recovery is open; the chain does not know the device id (no member, removed device or earlier recovery used it), nor either of its keys |
| recover-cancel | actor is an active member; names the open recovery |
| recover-complete | actor is the kit; names the open recovery; carries an active member's countersign of that recovery's start, or the recovery clock has passed the wait with no contest (see Recovery); then adds the device as an active member, admitted at this seq |

Only the kit starts or completes a recovery, and only members sign anything else. A recovery is
one at a time.

Keys and eras. A rekey names `fromSeq`, the first feed seq the new key signs. The device's history
of signing keys is therefore a list of eras, each a key and the seqs it covers: the superseded key
covers seqs below `fromSeq`, the new key covers seqs from it. A segment counts only under the key
whose era covers its seq. A stolen superseded key that writes at or after the rekey point is
refused, and so is a later rekey whose `fromSeq` is not past the current key's. Segments carry no key field: the
signature selects the era, so the format of a segment is unchanged.

A rekey is backed by the segment that carries it: a segment of the device at seq `s` backs a rekey whose
`fromSeq` is at most `s + 1`, which is where the device's own writer puts it. A carrier backs its rekey
while its signature verifies, whether or not the folder applies its feed. A device that deletes its own
feed therefore cannot unback a rekey it made: the archive keeps the segments the device verified, and
a stored chain entry the folder no longer holds is read from the archives of the stored members. A rekey
that no segment backs is left out of the chain, so a route that hides a feed cannot back a key. A rekey
that names a seq beyond its carrier is refused and reported as a refused chain entry.

Removal cut. A removed device keeps writing its own segments until the other devices know it is
gone, so its later segments must be ignored from a cut point. The cut is recorded in a removal cut
entry (kind 3) in the same segment as the remove entry, signed by the same key. It names the last
segment of the removed device that counts, by seq and by hash. A device's own cut, written when it leaves, names
the segment that carries it, and counts only there. The chain payload stays frozen, so the cut cannot live
there.

## Merging record versions

For each record id, the valid versions form a graph. The heads are the versions no other valid
version names as a parent.

- One head: that version is the record.
- Several heads (a concurrent edit): the heads are sorted by version id and folded through the
  app's `resolve`: the first two resolve to one value, which resolves with the third, and so on.
  `KeepLocal` and `KeepRemote` pick one of the two sides in that order. `Merged(body)` takes the
  body, with the larger `modifiedMs`. Each side carries its own writer, so a tie in `lastWriterWins`
  breaks on the writers, never on the device that folds. The fold does not write anything. Every
  device computes the same record from the same heads.
- A head sealed under an epoch key this device does not hold holds its whole record: the record is not
  folded from the heads it can open, and the app's value and the record's base stay as they are until
  the key arrives. A head that fails under a key the device holds is garbage. It is skipped, and the
  record folds from its other heads, so it cannot hold the record. Every head that fails is counted
  as unreadable.
- A device that edits a record names every current head it can open as the parents of its new version,
  which ends the conflict for everyone. A head it cannot open stays standing: a garbage head is never
  superseded, and a head this device lost the key for is not superseded unseen, so both fold through
  `resolve` on the devices that read them.

`SyncAdapter` is the same for every route. The app sees the merged value through `applyRemote`.

## Rollback, equivocation and gaps

- **Archive.** Each device keeps a local archive of every segment it has verified: per pool and
  feed, the highest seq and the bytes of each segment. The archive is the device's own record of what
  the routes showed. `package:kodsync/directory.dart` ships a durable one, `DirectoryFeedArchive`.
- **Full check.** A sync reads only the segments its archive lacks, so a route that changes a copy of
  a segment already archived is not seen by that sync. A full check runs once every 24 hours per pool,
  and on the first sync of a pool stored before full checks existed. It reads every copy of every
  listed segment, lists a copy that differs as `changedSegment`, refuses a feed whose differing copy
  verifies as equivocation, and reads back this device's own feed.
  Between full checks a sync still checks each segment it reads (signature, position, cut), each feed
  against the archive for rollback, and the chain. It does not compare archived segments with the
  folder. Nothing a route shows is taken into a feed unverified, so a route can delay the report of a
  changed copy but cannot plant one.
- **Rollback.** A route that shows a feed with a lower highest seq than the archive holds is refused
  and not applied. For this device's own feed, `sync` throws `IntegrityException`. For another
  device's feed, the refusal is listed (see Reporting). A device never reuses a seq it has archived,
  so a rolled-back own feed does not fork. A refused feed does not unmake what the chain took from it:
  the chain entries of its archived segments still count, and a stored chain entry the folder no
  longer holds is read from the archive. On a device that holds the stored chain, deleting a device's
  own files cannot remove an entry or the membership it gave. A device that starts with no stored chain
  reads what the folder and its archive hold.
- **Equivocation.** Two valid segments from one device with the same seq and different bytes mean
  the device signed two histories. The feed is refused and the conflict reported.
- **Gaps.** Seqs in a feed must be contiguous from the first one present. A missing seq in the
  middle refuses the feed. A feed may start above 0 only after compaction (below): it must hold the
  snapshot segment compaction writes, and then `prev` is checked against the archive where the
  archive has the predecessor. A prefix deleted without a snapshot refuses the feed.
- **Tampering.** A segment whose signature fails, or whose entries do not parse, is dropped and
  counted. A chain entry in a dropped segment still counts if it verifies, and a gap it leaves in
  the chain stops the chain there. A malformed entry costs only its own segment, whoever signed it.
- **Reporting.** Every refusal and flag above except rollback is listed in `SyncReport.refusals` and
  `status().refusals` as a `FolderRefusal`: a kind (`malformed`, `forged`, `badSignature`,
  `changedSegment`, `equivocation`, `broken`, `fork`, `refusedChainEntry`, `overLimit`, `emptied`,
  `staleChain`), the device id when there is one, and the seq when there is one. Nothing else is
  thrown for them, so one bad feed never stops the pool. A rollback of this device's own feed still
  throws; another device's rollback refuses only its feed. `status().refusals` holds the last read's
  refusals of this session and is not persisted. A refused chain entry is listed as
  `refusedChainEntry`, with its actor and seq. Entries behind a stopped head are never tried and are
  not listed.

## Replica

Every device keeps a replica of each pool in its device folder. The app gives this folder to the
constructor as `deviceFolder`. Every pool needs it. Without it, `open` throws
`FolderRequiredException` for a stored pool, and making or joining a pool throws it too.

- A pool's replica lives under `pools/<pool id>/`. The archive is kept per pool too, so a device
  that leaves one pool and joins another does not read the old pool's record of its own feed as a
  rollback of the new one (`pool_scope.dart`).
- The replica holds the pool's feeds, wraps and recovery files. A segment reaches the replica only
  after the archive has verified it. A route can withhold a segment from a device, or plant junk at
  its path. Junk fails the archive's check and never reaches the replica.
- Offers, clock probes and blobs are not kept on the replica, except for a pool with no store route
  (see Peers route) and for blob chunks fetched from a member (see Blobs per route).

## Read and write rules

The feed engine sees one store, `PoolStore`: the replica and the pool's routes, as one.

Reads:

- Feed segments, wraps and recovery files come from the first route that has the file. When no route
  has it, the replica answers. The engine judges what the routes show, as it judges a folder.
- A route whose top-level listing (`feeds`, `recover`) is refused is down for the sync: its names are
  not listed, and the other routes and the replica answer.
- During a sync, a server's refusal (`SyncApiException`), a protocol it does not speak, or its claim
  that this device was removed takes that route down too, so one hostile route cannot stop the sync
  over the others. Once the sync ends, a claim whose removal entry the chain proves ends the pool
  whichever route made it. When every route failed and the first failure is such a refusal, the sync
  throws it, as it does with one route (an unproven claim throws `removal_unproven`).
- Offers, clock probes and blobs come from the routes only. A pool with no store route reads them
  from the replica.
- A recovery wait reads each route's time on its own, never the device's, and passes only when it
  has passed on every route; any one route that shows a member write in the window contests it (see
  Recovery clocks).

Writes:

- Feed segments, wraps and recovery files go to the replica, and to every route that is up.
  The replica keeps them whether or not a route takes them.
- Offers, clock probes and blobs go to every route that is up.
- Outside a sync, a write that no route took throws, so the call can be tried again. Within a sync,
  the failure is reported instead (see Failover).

## Catch-up and the lowest-seq rule

At the end of each sync, the replica pushes to each route that is up what the route lacks.

- **Segments.** A writer's segments go to a route only from its newest snapshot on, and only above the
  lowest seq that route holds of that writer. Segments below the snapshot were compacted away, so they
  are not brought back to a route, and the replica does not copy them in from the archive either. A
  route that holds none of a writer's segments gets the rest of the feed, from the snapshot. This
  device's own segments from the snapshot on are not held to that lowest seq: a route that lost an
  early one gets it back.
- **Wraps and recovery files.** Each file the route lacks is copied.
- **Own feed.** After it pushes this device's own segments, the device lists them on the route
  again. A route that takes a segment and does not show it is reported as a `RouteUnavailableException`
  for that route. Other devices would read the gap as a rollback.

A route added with `addRoute` gets the replica's files at once. That catch-up is strict: an error
from the new route throws from `addRoute`, and the route is listed anyway. It then catches up on a
later sync.

## Failover

- During a sync, a route that fails is skipped for the rest of that sync. A dead server costs one
  timeout per sync, not one per file.
- The sync still commits locally. The replica carries the pool.
- `SyncReport.routes` holds one `RouteOutcome` per route, with the route and the error, or no error
  when the route worked.
- The next sync tries the route again. Catch-up then fills what it lacks.
- Outside a sync, a write or delete that no route took throws. Admit, leave and blob calls can be retried.
- A store that refuses one file (a `KodsyncException` other than `RouteUnavailableException`)
  refuses that feed only. The server route does this for the statuses
  400, 403, 409 and 413. Any other error, `507 quota_exceeded` for one, makes the route
  unavailable for the rest of that sync.
- An app-written `FolderStore` throws `RouteUnavailableException` when the whole store is
  unreachable. The library's own stores do the same for a DNS miss, a refused connection, a timeout
  or a TLS refusal, whatever error class it arrives as. A refusal of one file is any other
  `KodsyncException`.

## Route list records

The pool's routes are part of the pool. Each member can read them and change them.

- The route list is kept in the feeds as reserved records in the `_ks.route` collection, one per
  route. A route's record id comes from the route. A removed route is written as a tombstone version.
- Route records are records, not chain entries. They merge like other records.
- The welcome carries the same list in its `routes` field, so a joining device knows the routes
  before it reads the feeds.
- `addRoute(route)`, `removeRoute(route)` and `moveRoute(from, to)` change the list. Every member
  learns the change at its next sync through a route it reaches. A pool keeps at least one route.
- An app cannot write records into a `_ks.*` collection. The package refuses them with
  `ArgumentError`, on every pool.

## Server route

The server is a blind file store for the pool. It keeps what members write, write-once, and returns
what they ask for. It opens nothing and checks only who may write. The server's own code is in
[protocol.md](protocol.md#routes); this section covers what the route does to the pool.

- **Registration.** `createPool` with a server route, or `addRoute` with one, registers the pool on
  the server with `POST /v1/feed-pools`. The request carries the genesis entry, the chain entries after it, the device, a
  challenge with the device's signature over it, and an optional entitlement. The registering device must be a member
  once the entries apply, else `403 device_not_member`, and its signature must verify with the key the chain holds for it. An `addRoute` on a server that does not know the pool pushes every file the
  replica holds (see Catch-up).
- **Roots.** A pool's files live under `feeds`, `wraps`, `recover`, `offers`, `clock` and `blobs`.
  Other paths are refused. A file is at most 8 MiB (`413 file_too_large`). Each pool has a byte quota on the server (`507 quota_exceeded`).
- **Reads and writes.** `GET /v1/pools/{id}/files?dir=` lists one level. `GET`, `PUT` and `DELETE`
  on `/v1/pools/{id}/files/{path}` read, write and remove one file. A `PUT` answers `201` when it
  writes, and `409` when the path already holds a file. A `GET` carries the header
  `x-kodsync-written-ms`, the server's write time for the file.
- **Who may write a segment.** A segment goes into a feed only when all of these hold:
  - the feed belongs to the device that signed the segment, and the segment names the same app,
    pool, device and seq as its path;
  - the device is in the pool and not removed;
  - the signature verifies under the device's key for that seq: its current key from the seq a
    rekey named on, and below it the key it held then, so a route that lacks an old segment can
    still take it.

  The chain entries inside an accepted segment are applied to the server's view of the members,
  under the server's authority rules (see [protocol.md](protocol.md#enforcement)). An entry that
  fails them changes nothing, and the segment is still stored. Anyone may relay a segment. A device deletes only its own feed's files. Any active member may delete
  another device's feed, since a pool delete by any member needs it.
- **Removal.** A removed device's session gets `410 device_removed` with the signed removal entry.
  The client drops the pool only when that entry verifies against the chain the device already holds
  (`RemovalClaim`). A server alone cannot remove a device. A claim that does not verify raises
  `IntegrityException`.
- **Recovery kit.** A kit signs in to the server as the reserved device `kodsyncRecoveryKitAAAA`, with
  the kit's sign key. It reads the pool. It writes only `recover/` and `clock/` files. `GET
  /v1/kits/{kitId}` serves the kit package from the chain.
- **Clock.** The server's write time is the recovery clock on this route (see Recovery clocks). The
  server does not give a time for offer files.
- **Offers.** The server holds offers for pairing too, as a mailbox (see Pairing over each route).

## Folder route

The app supplies a `FolderStore` with five operations: list, read, write once, delete, and modified
time (`modifiedMs`). The package ships `DirectoryStore` (a local or OS-synced folder, with a file
watch where the OS has one) and `WebDavStore` (pure Dart, the `http` package). Apps wrap their
existing iCloud, Google Drive, OneDrive and Dropbox clients in the same interface.

Layout under the folder root the app gives its store:

```
feeds/<deviceId>/<seq>.seg      one segment per file, never rewritten except a torn write its writer repairs
wraps/<epoch>/...               epoch wraps, each written once
recover/<hash>.start            the recover-start entry; its file time is the recovery clock's anchor
recover/<hash>.complete         the recover-complete entry
recover/<startHash>.attest.<deviceId>.<sigHash>  a member's countersign of that recovery start
blobs/<blobId>/<index>.chunk    sealed 4 MiB chunks (4194504 bytes each)
offers/<offerId>.hello          the new device's sealed hello
offers/<offerId>.answer         the member's sealed answer
offers/<offerId>.reveal         the new device's sealed nonce, written after it opens the answer
offers/<offerId>.welcome        the member's sealed welcome, written once the digits are confirmed
clock/<probe>.probe             a probe file the recovery clock writes and removes at each read
```

A device reads as recovery entries only the `recover/` files named `<hash>.start` or `<hash>.complete`
whose bytes hash to `<hash>` (SHA-512, base64url); other names do not count toward the sync's caps. A
member keeps the start of a recovery it saw open, and writes it back while its chain still holds that
recovery open, so a member who deletes the file cannot hide the recovery from the devices that saw it.
A start written back gets a new file time, which only lengthens the provider clock's wait.

- **Write once.** A segment name is never reused by its writer. Some providers ignore write-once,
  so `WebDavStore` checks with a HEAD before its conditional PUT, because rclone's WebDAV server
  ignores `If-None-Match`. The check and the PUT are not atomic; a device never writes a name twice,
  so two writers would have to pick the same name, which the layout rules out. After each segment
  write the writer reads the file back and fails the write if the folder holds other bytes. Readers
  take a segment the archive holds from the archive, and read nothing from the folder for it. A full
  check (see Rollback, equivocation and gaps) reads every folder copy against the archive. A copy that
  differs is either torn or signed again. The archived copy stays, and a copy that does not verify is
  dropped while the feed stays applied. A copy that verifies is a second signed segment with one seq,
  which is equivocation: the feed is refused, as on every device. The sync report lists the segment
  under `changedSegments` in both cases. `DirectoryStore` claims the name with an exclusive create, then renames a fully
  written temp file over the claim. A crash before the rename leaves an empty claim, which fails its
  signature on read. The writer archives a segment before it writes the folder. A mark is set before
  each segment write and cleared after its read-back. When a mark is left, or the folder lacks the
  device's newest archived segment, the writer rewrites the archived segments its folder listing lacks,
  and the marked one, before it reads or appends (`FeedWriter.repair`). A clean feed costs one listing
  and no writes, so a failed PUT does not block its feed. A torn or changed copy that a listing cannot
  show is rewritten by a full check, which reads back every own segment. Other bytes at its own name
  are left as they are for readers to report.
- **Hostile folder.** Listings and files are untrusted and every read is capped before it is
  buffered: a file at 8 MiB, a listing at 16 MiB, 100,000 entries per listing, 10,000 files per feed,
  and 512 MiB per sync (`folder_store.dart`). A feed over a cap is refused for that sync with an
  `overLimit` refusal and not applied, and the rest of the folder still reads. A top-level listing
  over its cap takes its route down instead (see Reads). Hrefs that name another
  origin or path are ignored. A name that is not one entry on every OS is refused as `malformed` and
  skipped: `.` and `..`, a `/` or `\`, a NUL or other control character, a `:`, a `*`, `?`, `"`, `<`, `>` or `|`, a name that ends in a
  dot or a space (Win32 trims them, so `.. ` names the parent), and a Windows device name (`CON`,
  `CONIN$`, `CONOUT$`,
  `NUL`, `COM1`, `LPT9`, with or without an extension, in any case). A folder path is refused the same way. A feed directory that is not a device id, or that
  the store refuses (a link), is refused as `malformed` and read as the archive holds it. The recovery
  clock and a route add read the same way: a name that is not a device id is no member, a feed the
  store refuses to list keeps a recovery's wait going, and a route add skips that feed. Links inside
  the folder are refused when the store checks a path and again before each write or removal
  (`DirectoryStore`). The device's own archive on disk (`DirectoryFeedArchive`) takes the same checks
  and never counts a link as a segment. A writer that swaps a component for a link in the gap after a check is outside
  this check, so the folder's writer is trusted not to race its own store (see Hostile folder in
  `security.md`). Device ids are checked at admission: 22 canonical base64url characters, no
  case-insensitive collision with a known device.
- **Change polling.** A folder route has no live notices. `changes({pollEvery})` reads the pool's
  routes every `pollEvery` (30 seconds by default, and never under 100 ms: a shorter one throws
  `ArgumentError`, since each poll reads the routes under the app's lane). It emits `resync` at once, then `records` and
  `membership` when a read shows a change. `DirectoryStore` also re-lists on any OS file event.
- **Blobs** use the chunk format and key derivation of [protocol.md](protocol.md#blobs-files-too-large-for-a-record),
  with the chunk files as storage (see Blobs per route).

## Peers route

Devices exchange missing feed segments directly. A peers route keeps no files on any store. The
members hold the data, and a sync with a member moves only what the other side lacks.

A pool with the peers route alone needs no store. It is made, paired and synced between devices
that can reach each other. The server, when one is reachable, helps them find each other. The
server sees only rendezvous presences and its clock, and, with the relay on, the sealed bytes of
relayed sessions. It holds no pool, chain, record or blob for a peers-only pool. Blobs move between
members on demand (see Blobs per route).

Each round finds members three ways: the local network, the rendezvous and the endpoints the device
remembers. None is required, and the failure of one does not fail the round.

- **Local network.** With the constructor's `localDiscovery`, a serving device advertises its port
  under the instance name `b64u(SHA-512("kodsync-local-member" || topic || deviceId)[0..16])`, where
  topic is the rendezvous topic below. A round browses for two seconds and matches each active
  member's name, so only members can tell which device a name stands for. A new device's offer is
  advertised the same way under `"kodsync-local-offer" || offer topic`. The app's DNS-SD
  implementation supplies the service type and the host addresses.

- **Rendezvous.** A device posts a presence under an opaque topic derived from the pool key
  (`derive(NK, "rendezvous", [], 32)`, where NK is the pool's naming key; 32 bytes is the server's
  topic size). The presence is sealed under the current epoch key with the label `peer-presence`, and
  is not device-signed. It names the device's endpoints and the chain seq the device has verified, and
  it is bound to its topic, epoch and device id in the AAD. The `PUT` answer returns the caller's
  observed address. The `GET` answers only the presences. A reader keeps a presence only when an
  active member's id opens it under the reader's current epoch key, and drops the rest, naming the
  reason. A removed device holds no later epoch key, so after a rotation it cannot post a presence
  that opens. A member that missed a rotation posts under the older epoch, which readers drop until it
  catches up through a session. Device identity is proven by the TLS handshake, not by the presence.
  Any active member holds the epoch key and so can seal a presence that names another member's id;
  that presence points at an address, and the handshake then fails unless the named member answers
  there. From these presences the server learns that some devices are online at some addresses, and
  each presence's epoch number, which travels in clear. Recovery presences are weaker: they are sealed
  under a key derived from the kit id, which the chain carries and the server stores, so the server and
  any reader of the chain can open them and learn the posting members' device ids and endpoints.
  Two pools never share a topic, and a request names only its own topic. Requests are rate limited per
  address and per topic. A round that cannot reach the server, or that the server refuses, names
  `server` among its drops and asks the server nothing more that round. Each request waits at most 10
  seconds.
- **Remembered endpoints.** A device keeps, per member, the last four endpoints it reached the member
  on or that the member named as its listen endpoint, newest first, in its stored pool. A member also
  keeps the endpoint a new device answered its QR on. A device listens again on the port it last
  listened on, its offer included, so those endpoints stay right after pairing and across restarts; it
  takes a free port when that one is busy. A removed member is not dialed and is dropped from the store
  at the next change.
- **Round.** A round posts the device's presence, reads the other active members' presences, and dials
  up to four members (`kPeerDialCap`): first those the rendezvous or the local network showed, in
  device id order, then remembered ones. A member's endpoints are tried in the order its presence names
  them, then the remembered ones, then the local network's, capped at eight. A local endpoint that names
  a host the presence also names goes before the other local ones, because anyone on the network can
  advertise under a member's name. Each dialed peer gets one exchange over its own session. A member that
  an earlier exchange of the same round showed as removed is skipped. A peer no endpoint reaches, or that
  refuses the handshake, is reported for that peer; the rest of the round still runs. Only a dial or
  handshake that fails moves on to the peer's next address or the relay: an exchange that breaks
  once its session is open is reported, and the peer gets no second session that round, so a member
  cannot hold the lane for its 10 minutes once per address. An inbound connection is served by one exchange as well. Its first read is due within one second
  and its TLS handshake within 10 seconds (`kInboundHandshakeMax`), both counted from accept. Once
  admitted, the exchange has 10 minutes (`kPeerConnectionMax`), counted from admission, and a peer that
  runs past it is cut off. At most 8 inbound connections wait or run at
  once (`kInboundQueueMax`); one past that is closed unread. A pool's `sync` runs a round, then the
  folder sync, and `servePeers` runs the inbound side while the app is in the foreground. See
  [integration.md](integration.md#peer-pools).
- **Messages.** A session message longer than one frame is sent as ordered chunks of at most 192 KiB,
  each with a flag byte. The receiver refuses a message over 8 MiB as it reads them, and cuts off a
  message that arrives slower than 16 KiB/s after its 20 second grace (see
  [protocol.md](protocol.md#peer-sessions)). A member therefore cannot hold the sync lane by trickling
  bytes; it must sustain at least 16 KiB/s, and a connection still lasts at most 10 minutes.

Transport is pluggable. The package ships TCP to any directly reachable address, and a relay for
peers that cannot reach each other. A dial tries the presence's direct addresses first, each with a 5
second connect timeout (`kPeerDirectTimeout`), then the relay. A direct address that connects gets 10
seconds for the TLS handshake (`kInboundHandshakeMax`), the time a member's listener waits for it, so an
address that takes the connection and says nothing costs the round at most 15 seconds.

- **Relay.** A device that serves peers listens on a relay token, a fresh random 32 bytes per serve,
  carried in its sealed presence. A dialer whose direct addresses all fail pairs with that listener
  through the server's WebSocket relay (see [protocol.md](protocol.md#relay)). The client opens TLS 1.3
  to the server, upgrades to a WebSocket on the token, and runs the peer TLS session inside it. The
  relay copies bytes it cannot read, so the peer TLS session inside it is end to end. The server must
  run with `KODSYNC_PEERS=true`; without it the rendezvous and relay routes answer `404`, so devices
  dial and listen directly only. The relay's bring-up (TCP, TLS to the server and the WebSocket upgrade) gets
20 seconds in all, so a server that trickles bytes cannot hold the sync lane. After the upgrade a dialer's
relay runs for at most 10 minutes, and a listener's for an hour of waiting plus 10 minutes. The relay is
capped per pairing (64 MiB, 10 minutes) and per address.
- **Hole punch.** Runs only inside a relayed session, so it needs the relay. Once the handshake over the
  relay completes, each side posts a presence from a fresh source port (it binds one port, so the
  server's answer names the NAT mapping of that port), and both sides send the endpoint the server saw
  to each other inside the relayed session. Then both connect from their bound port to the other's
  endpoint for up to 10 seconds: each attempt waits up to 1 second, then 250 ms pass before the next. On the first socket that connects, the lower
  device id is the TLS client: the peer TLS handshake runs there, and the sync moves to that socket. The
  relay closes only after that handshake. If no socket lands, or the new handshake fails, the sync stays
  on the relay. Symmetric NAT, which gives each destination its own port, falls back to the relay. So
  does any NAT that drops the mapping before both sides punch. A server without the relay gets no
  punch, and a device that cannot read its own observed port does not punch. A punch target must be a
  routable unicast IP address: an unspecified, loopback, link-local or multicast address, or a host
  name, is not punched.

Each connection runs mutual TLS 1.3 through OpenSSL 3.5 or later. The profile is fixed:
`TLS_AES_256_GCM_SHA384` only, group `MLKEM1024` only, signature `mldsa87` only. Session tickets,
0-RTT, renegotiation and compression are off.

- Each device presents a self-signed X.509 v3 certificate with an ML-DSA-87 key, built from its device
  sign key seed. The dialer pins the member's key from its chain and refuses any other. The listener
  admits any active member's key and learns the device id from it.
- A recovering joiner presents its kit key. Members admit only the pool's kit key.
- Each side sends its listen endpoint, then the sync, as messages inside the session. There is no
  custom handshake and no pool key in the transport. The frames are in
  [protocol.md](protocol.md#peer-sessions).

Segment exchange is a request for the seqs a peer has not archived. The receiver checks each segment
as it arrives: one that does not parse, or that no device the local chain admits signed, is dropped
and not held, and its bytes still count against the sync's 512 MiB. The read then verifies every
segment it kept with the same rules as the folder. A peer's data is never trusted on its word.

Limits to state plainly: data moves only while two devices are online together. Phones sleep in the
background. Some networks block every direct path. A pool that needs its data everywhere should
combine a store route with the peers route.

### Peers route and pairing

A pool with the peers route keeps its feeds in each member's replica. Its chain is a feed like any
other, so a peer round carries it.

Pairing over the peers route uses the same offer files as pairing over a folder
(`offers/<id>.hello`, `.answer`, `.reveal`, `.welcome`). They move as frames over one offer session.
The new device keeps the offer files and the pool's feed files in memory until the welcome names the
pool. Then it moves the feed files into its replica, under `pools/<pool id>/`.

- QR text: `kodsync:offer?v=3&app=<app>&s=<b64u secret>[&f=<b64u SHA-384 of the device's raw key>][&server=...][&e=<host:port>]...`
  with one `e` per address the new device listens on, at most 8, each at most 256 bytes and
  percent-encoded. The new device finds its addresses itself, IPv4 first, and listens on every
  interface. The member connects to all of them at once, then to the endpoints the new device posted
  under the offer topic (below), and runs the handshake on the first connection only: the new device
  serves the first session that proves the secret, so a second handshake would race it. `f` is present
  exactly when `e` is present. The same offer is also posted on the server, so one code reaches any
  kind of pool. v=1 and v=2 codes are refused.
- Offer rendezvous: the new device posts its endpoints on the server's rendezvous under the topic
  `derive(secret, "peer-offer-topic", app, 32)`, sealed under `derive(secret, "peer-offer-blob", app)`.
  The member reads the topic and opens what its secret opens. A blob sealed under another offer's key
  is dropped. The post is repeated every minute while the offer lasts, since a presence lives two
  minutes. When the server cannot be reached, the offer goes on without the post and the QR's endpoints
  are the only route, and the post is tried again at the next minute. A server that refuses the post,
  such as one without `KODSYNC_PEERS=true`, gets no more posts, and the offer goes on. The member reads
  the topic on its own pool's server, and a failed read leaves it the QR's endpoints. The server holds
  only that blob under a topic no pool can be linked to.
- Session: TLS 1.3 as in [protocol.md](protocol.md#peer-sessions). The new device presents a fresh
  self-signed ML-DSA-87 certificate, and the member pins the key whose SHA-384 is `f`. The member
  presents no client certificate. The new device listens; the member dials. The member's first
  application bytes are the offer proof, 64 bytes: HMAC-SHA-512 keyed with the offer secret over the TLS
  exporter value for the label `kodsync offer proof`. The new device closes the session when the proof
  does not match.
- Frames over the session, after the proof, each sent as one length-prefixed frame:
  1. new device to member: the hello blob, as the file holds it.
  2. member to new device: `0x05 || answer blob`.
  3. new device to member: `0x04 || reveal blob`. Both sides show the digits.
  4. member to new device, only after the person confirmed the digits: `0x01 || welcome blob`, then,
     when the pool has the peers route, one `0x02 || lp(path) || file bytes` for each file under
     `feeds/` in the member's replica, then `0x03`, and the session closes. A pool without the peers
     route sends no files. The welcome says which: it carries `"peer": true` when the pool has the
     peers route.
- Commit order is the folder order and is not changed. The member appends the admission to its chain
  only after the person confirmed the digits. The new device moves the received feed files into its
  replica once it opens the welcome, then the digits are checked, and only after a match does it keep
  the pool. A mismatch or a cancel removes the files that pairing wrote and keeps no pool.
- The welcome frame is sent first, and the new device writes the welcome file last, after the feed
  files, when the end frame arrives. A reader treats an empty welcome file as not yet written, since a
  store claims the name before it renames the whole file over the claim.
- A session whose proof does not check, such as one without the offer secret, is closed. The new device
  keeps listening until one member completes the session or the offer ends.
- A file over the message limit (8 MiB) is not sent, and the pairing is refused for that pool.
- Epoch wraps are not in the snapshot. The welcome carries the epoch keys.

## Blobs per route

A blob is a file too large for a record. It is split into sealed 4 MiB chunks, and a record holds the
reference (see [protocol.md](protocol.md#blobs-files-too-large-for-a-record)).

- Chunks are stored at `blobs/<blobId>/<n>.chunk` on each store route. A chunk is written to every
  route that is up. A read takes it from the first route that has it.
- A chunk name is written once. A name that already holds other bytes fails the put. A read fails on a
  missing chunk or a chunk that does not open.
- Delete removes the blob's chunks from each route that is up, and the copies in this device's
  replica.
- The record that names a blob is written after its chunks, so a reader never finds a reference
  without its chunks.
- **Peers route.** A pool with the peers route and no store route keeps its blobs in the replica of the
  device that stored them. A member that reads a chunk it holds on no route and not in its replica
  fetches it from the other members, as a sync dials them, at most 16 chunks a session. A chunk is
  kept in its replica only once it opens under the reference's key at its own index, so a member can
  withhold a chunk but never plant one. When no member that holds it answers, the read throws
  `BlobUnavailableException`. Delete frees this device's copy only: each member frees its own when its
  app deletes the blob there. The frames are in [protocol.md](protocol.md#peer-sessions).

## Pairing over each route

A new device does not know which route its pool uses. Its offer goes out on every route it has, and the
member takes the route the pool uses (see [integration.md](integration.md#3-new-device-showing-the-offer)).

- **Server mailbox.** `openOffer` posts the hello to the server's offer mailbox, the app's server by
  default. The mailbox takes the four files of one pairing, each written once and sealed under the QR
  secret. The hello comes first and opens the offer. It needs the owner token the new device keeps. The
  other files need a live hello. `DELETE /v1/offers/{offerId}` ends the offer. The server keeps an
  offer for the pairing window, 15 minutes. A file not yet written reads as `404`. An offer that
  ended reads as `410 offer_gone`.
- **Folder.** `openOffer` writes the hello into each folder the constructor lists as `joinFolders`. A
  member that the folder reaches answers there, and writes the same four files. A folder offer lasts 15
  minutes too. Each member refuses a hello whose `createdAtMs` is older than that. The new device deletes
  its own `offers/` files when its wait runs out.
- **Direct.** `openOffer` also starts a listener at the device's network addresses, which the QR names,
  unless the constructor's `directJoin` is false. A member that reaches the device directly dials it.
  With the constructor's `localDiscovery`, the listener is also advertised on the local network
  under a tag of the offer topic, and a member dials what it finds there after the QR's addresses
  and before the server's address post. See Peers route for the session. The listener takes the same
  inbound bounds: its first read within one second, its TLS handshake within 10 seconds, and at most
  two handshakes per source address and eight in all.

The member answers on the first route that gives it a hello. Its answer fixes the route, and the other
routes close. A route that fails is left out, so an unreachable server still leaves the other routes
running. `openOffer` throws the server's error only when no route works. With `viaServer: false` the
offer skips the server mailbox and the address post, and the QR names no server.

The pairing code is the same on every route. The QR carries the 256-bit offer secret. The hello and the
welcome are sealed under keys derived from it, the welcome also under a fresh KEM encapsulation, and the
six confirmation digits come from the member's answer and the commit-then-reveal nonce, before any key is
written. The transport differs only: the new device writes its hello, the member reads it and writes its
answer, the new device opens it and writes its sealed nonce, both show the digits, and only after the
person confirmed them does the member write the welcome. Each file is written once, so a second answer to
one offer is refused: the member whose answer is not the one held shows no digits and writes no welcome.
The route provider sees sealed files and the offer id, never the secret.

The calls are the same on every route. The member runs `approveOffer`, then `confirmationDigits`, then
`admitDevice` once the person confirmed the digits; `addDevice(qrText, confirmDigits:)` runs all three.
The new device runs `joinPool(confirmDigits:)`, or `openOffer` with `waitForJoin` and `acceptWelcome`.
The welcome carries the pool's `routes`. The new device opens each route it can, and syncs its replica
with them. A folder the device reached with its own login stays with the device as a stand-in for that
folder route, so the person does not retype credentials. The library keeps the route descriptors with
the pool's keys and opens each route on every start.

An invite that never completes lapses on a folder route after the 15-minute window, and the most senior active member removes it. The server does not lapse an invite. A device whose feed the folder no longer holds or refuses is not lapsed while this device's archive holds one of its segments, since the archive proves the device joined. A device that
has written any segment is proven and never lapses; its own member record is one such segment.

## Compaction by generation

Feeds grow with every change. A device compacts its own feed by writing a snapshot: one ordinary segment,
at the next seq, that carries what still matters:

- the record versions it heads (its own versions that no counted version replaces),
- its own versions that a counted version of another device names as a parent. Such a version is
  not a head while that version counts, but if the other feed later stops counting (a rollback, a
  removal) it would leave the record with no head at all,
- every chain and cut entry in its own segments, whoever signed them,
- a generation entry (kind 5), one more than the newest snapshot's before it,
- its seen entry (kind 4): its chain head and the highest seq it has verified for each device feed.

A snapshot holds at most 1024 entries. A device whose live state needs more refuses to compact and keeps
its feed; splitting one snapshot over several is not built.

When no member blocks it, the device writes the snapshot and deletes its segments at or below the lowest seq
that every other active member has verified in its feed, read from each member's latest seen entry. The
deletion never passes the newest seq this device's own feed verified in the read, and it removes what the
folder still holds, so each run starts where the last one stopped. A member with no seen entry, or one
that verified less, blocks every deletion, and then no snapshot is written either. A member that has written no segment is skipped: it has
read nothing, and it reads the snapshot when its first segment arrives. Status lists such a member as
silent (`PoolStatus.silentMembers`), so a member can remove a device that will never write. A seen entry
counts only for a device whose segments the route holds, and only up to that device's newest one: a claim
past it is ignored, so the compactor waits instead of deleting history the member may never have read. The
archive keeps every segment, so a rolled-back route is still refused. Repair starts at the newest snapshot,
so a deleted segment is never written back.

A new device never needs old segments. Its join reads the chain and the current heads.

## Epoch wraps

A rotation is two writes, in this order. First the wraps, one file per active member and one for the kit,
each written once at `wraps/<epoch>/<b64u commitment>/<recipient>.wrap`, where the commitment is
`SHA-512(u32(epoch) || key || naming || auth_epoch)`, with `naming` the pool's naming key. Then the
segment with the rotate entry, which commits to that same value. A rotation written by 1.5.0 or older
commits to `SHA-512(u32(epoch) || key || auth_epoch)`; a device still accepts that form, but not for
an epoch after one whose rotation binds the naming key. `auth_epoch` is an HMAC over the epoch, the
new key and the rotate entry's `prev`, the chain head it follows (see
[protocol.md](protocol.md#wraps-an-epoch-key-sealed-to-one-recipient)). A reader opens a wrap only where the
chain says the epoch is, and refuses a wrap whose auth does not hash to the committed value, even when the
auth verifies against the previous key. A rotator holds the previous key, so it could make such an auth; the
chain's commitment is what refuses it.

Epoch 1 has no rotate entry. The kit's wrap of epoch 1 sits at `wraps/1/genesis/recovery.wrap` and carries
the kit's proof of the first key. A device joining the pool gets its epoch key from its welcome, not from a
wrap.

A removal triggers rotation: the remover writes the removal, then the rotation, so the removed device has no
wrap for the new epoch. The removed device still holds the old keys, so it reads what it wrote before the
rotation and nothing after. The route provider can still delete files, and the app still advises changing the
storage password after a removal.

Two members can rotate at one seq, and a device can adopt one rotate before the fork settles for another. A
key whose epoch the adopted chain binds to another commitment, or does not reach, becomes an orphan: the
device keeps it, persisted with its keys, and opens the chain's wraps for that epoch. Each device then seals
again, under the current epoch, every head it wrote that opens only under an orphan, as a new version that
names that head as its parent. A record with other heads keeps them, so a conflict stays the app's to
settle. The senior active member does the same for the heads of a removed device
when it holds the orphan, since a removed device never seals again. The others read the new version, and the
head they cannot open is no longer a head. An orphan is dropped once no head this device seals again still
needs it. So records written under a key that lost its fork reach every member that holds the winner.

## Recovery clocks

The kit's keys are random, not derived from the words. The 24 words give a kit id and a kit key encryption
key. The sealed kit package travels in the chain's genesis and kit entries, and the words open it to the
kit's keys. A recovery is a chain entry signed by the kit: `recover-start` names the new device, and
`recover-complete` adds it. Any active member can veto the open recovery with `recover-cancel`, which names
the recovery it stops. A veto and a completion both spend the kit: no recovery starts until a kit entry
replaces it, and the recovered device holds the new words to confirm. The recovering device opens the epoch
wraps that the kit can open, checks the first key against the kit's root, then reads every epoch the pool
holds.

`recover(poolId:, words:, route:)` opens the recovery through a route, and `completeRecovery(...)` finishes
it through the same route. The route is the server (the default), a folder descriptor, or the peers route.
Nothing is wiped and no member key is used until the wait has passed. On a folder or server route the
joiner opens the kit's wraps from the folder before it writes the recover-complete, so a kit that does not
open admits nothing. Once the chain admits the device, the pool is kept; if the store then fails before it
is kept, the next `completeRecovery` finds the device admitted and keeps the pool without a second complete.
On the peers route the wraps come from the members after admission, so the same retry applies there.

The wait is 72 hours. Clients enforce it, and a server route enforces the same wait and contest rule on its own clock. It runs on a clock the route provides, never on the recovering device's clock. A
recovery completes in one of two ways.

- **A member countersigns.** An active member signs `chainRecoverAttestMessage` over the recovery's
  recover-start hash, and the kit's recover-complete carries that signature. The member signs only after 72
  hours on its own clock from its first sight of the start, and never once it has vetoed the recovery
  (`countersignRecovery`). Every device checks the countersign against the chain, so a countersign for
  another recovery of the same device is refused.
- **No member countersigns.** The complete carries no countersign. It is valid when the route's clock shows
  the 72 hours have passed since the start, and the recovery is not contested (below). The clock is the
  route's:
  - **Server route:** the server's write time for the start file.
  - **Folder route:** the provider's file time for the start file (`folderRecoveryClock`).
  - **Peers route:** no clock. A member must countersign.

  Each reader supplies its clock as `recoveryElapsed`. The recovering device writes a random probe file under
  `clock/`, reads its time, and deletes it. The wait runs from the start's time to the probe's time. The
  chain holds no time. Each device says which clock it uses in [security.md](security.md#recovery-clocks).

**The contested start.** A start is contested when another device's segment was stored after the start and
before the completion, by the route's clock. Then a member had a chance to countersign or veto, so the clock
alone does not complete it. The recovering device's own writes do not count. Writes after its completion do
not count. A start the route does not hold counts as contested.

A completion without a countersign also counts only when the route holds its completion file and that file
is at least 72 hours after the start, by the same clock. The contest window ends at that same instant, so a
completion written at once cannot end the window early. A completion the route does not hold counts as
contested. Without a contest and with that full wait, the recovery can complete once the clock has passed
the wait. A pool whose members are all gone can therefore recover. The check reads the route's clock only, so
it needs no member.

A member that is offline for the whole window cannot veto. A complete with neither a countersign nor an
elapsed, uncontested wait is not part of the chain.

A completed recovery adds the recovered device as an active member, admitted at the seq of its recover-complete. The kit
proves it. Its seniority is that seq, so it ranks after every member admitted before. The lost
device, if it is still in the chain, is an ordinary member: any member may remove it.

## Recovery with the kit over the peers route

A joiner with the kit words finds the members under the recovery topic, derived from the kit id. Every
member's recovery presence carries the chain's current sealed kit package, which the words open. Recovery
presences are sealed under the kit id as key, so anyone who knows the kit id can read or post one. A joiner
therefore trusts the member's key from the TLS handshake, checked against its chain, never the presence.

1. The joiner dials an endpoint and presents its kit key as its client certificate. Members admit only the
   pool's kit key, and only while the kit is live.
2. The member sends the pool's feeds and recovery entries. It sends no epoch wraps.
3. The joiner stages the snapshot in memory (at most 64 MiB less what its `recover/` folder holds), checks that
   its chain extends this pool's kit, and accepts the member's key only when an active member of that chain holds
   it. Only then does it write the snapshot. It pushes its start, and any other endpoint is tried next.
4. Members countersign the start once their own clock has passed 72 hours from first sight. The joiner then
   completes with a countersign, found in the snapshot, and pushes its complete. The member applies it to its
   chain before it acknowledges.
5. The recovered device dials a member as itself, with its device key. The member's chain now admits that key,
   so it sends the epoch wraps. The joiner opens them with the kit. A member that has not applied the complete
   refuses the session, and the joiner tries another member or retries later. A retry pushes the complete again
   and asks for the wraps again.

A member removed after the chain the joiner received was taken is still active in that chain, so its key checks
out. The joiner cannot tell that chain from a current one without a trusted head. See
[security.md](security.md#without-the-server).

## Removed devices

A removed device still has the route credentials. It cannot forge entries (signatures, the chain rules and the
cut). It can delete files, and it can still write its own feed until the cut. A segment it rewrites at or
below the cut does not match the cut's hash, so its records stop counting. It does not read new epochs.

On a server route, a removed device's session is refused with the signed removal entry (see Server route).

## Deleting a pool

A member's delete goes in the tombstone: a copy of every entry of the deleter's chain, genesis first, then the
delete entry (chain kind 12), split over several segments when the chain needs more than one. The tombstone stays in
the routes. Every other file is removed. A route refuses new writes to the pool from then on (`410 pool_deleted`) and purges it 90 days after the delete. A device that reads the tombstone forgets the pool and throws `DeviceRemovedException`;
the app decides whether to wipe, as after a removal. A route with the tombstone plus some files reads as deleted.
A route with no feed left, while a device's archive holds one, is refused as `emptied`: nothing is wiped, and it
is not a rollback. The tombstone is what lets deletion stand without emptying the route. `deletePool` first
checks that every route is reachable and fails, writing nothing, when one is not: a route without the
tombstone would keep the pool for the members that read it alone. With peers alone there is no route to check. The deleting
member writes the tombstone, then sends it to every other active member; a member that takes it forgets the pool. A member
missed keeps the pool until a retry reaches it, and a retry skips the members that took it. A device settles the
tombstone's chain with its stored chain, so it applies the delete even when it never read the deleting member's
admission. The deleter writes the delete again on the new head when it loses its seq, before any file is removed.

## Leaving a pool

Any device may leave, whatever the others do. While other devices are active, the leave writes its removal and the pool
goes on without it; a remaining member rotates the epoch at its next sync. The last active device may leave alone;
`deletePoolIfLast` deletes the pool instead. A device that leaves writes its tombstone, its remove entry and a cut naming that same segment in one
segment. Its records stay counted for later readers, as after a removal. `leavePool` fails, and keeps the pool,
when the removal reaches no route. A server that already refuses the device after its removal counts as done.
A route that is down then gets the removal from a member that reaches it, since catch-up pushes every feed.
With peers alone, the leaving device sends its feed through the removal to a member in a session. The member takes
the removal and relays it on its later exchanges. The leave throws, keeping the pool, when no member takes it.

## For third-party apps

The same `Kodsync` API covers every route: `createPool(routes: ...)`, offers, recovery and `sync`. `createPool()`
makes a pool on the app's server. The app picks the routes it offers when it makes a pool. A joining device
follows the routes the pool has.
A `createPool` that fails before its first segment lands leaves no pool on this device: calling it again makes a new one.

Large files: a file becomes sealed 4 MiB chunks plus a reference record, on every route (see
[Blobs](protocol.md#blobs-files-too-large-for-a-record) and Blobs per route).

## Limits

- The 72-hour wait is enforced by members' signing policy, and on a server route by the server too. Without a member, the outside clock each reader
  supplies also applies: the route's time (see Recovery clocks). The chain holds no time. A pool with the peers
  route and no store route has no clock, so its recovery needs a member.
- A race that no other member saw settles by the order rules alone. In a pool of two devices no entry can hold a
  majority, so a race between the two goes to the removal of the other signer, then to the more senior device.
- A device removed before it seals again its records under a rotate that lost its fork leaves them to the
  senior member, which seals them again only when it holds that losing key: it adopted the losing rotate
  before the fork settled. Otherwise a member that never held that key cannot read them.
- Rollback is detected only against a device's own archive. A device that joins after a rollback sees the route's
  version, and so cannot tell a rollback from a quiet route.
- A device that joins after compaction starts each feed at its first segment present. It cannot tell a compacted
  history from older segments the route withholds, so records that exist only in those withheld segments do not
  appear to it.
- A device that signs two segments with one seq is refused, and so is its feed. A device can use that to
  make its own feed refused until a member removes it. The record data of the other devices is
  not affected.
- A store route's provider sees file sizes, segment counts and timing, and the names of the feed folders. The
  server route sees the same, with device ids in the paths.
- The peers route needs both devices online at once and a network path between them.
- A hostile folder can still withhold or delay any file, make each sync download a feed up to its caps, and refuse
  a feed by writing it over a cap. The caps bound memory and bandwidth per sync, not the number of devices a removed
  device's feed can hold or the storage it uses.
- A route can withhold. It cannot forge: every segment and chain entry is checked by its signature. A pool that
  loses a route keeps its data on the replica of each device that synced.
