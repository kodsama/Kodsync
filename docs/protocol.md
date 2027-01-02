# Kodsync protocol, version 2

<img src="brand/mark.svg" alt="" height="64" align="right">

This is the contract between the Dart package (`kodsync/`), the server (`server/`) and any
future client. The server never holds a key, a password or readable data: it stores public keys,
sealed bytes and the counters it needs to order and limit them.

Three version numbers exist. They move independently.

| Name | Where | Now | Changes when |
| --- | --- | --- | --- |
| API | URL path `/v1/` | 1 | an HTTP route or JSON field breaks. Additive changes stay in v1. |
| Protocol | `pool.protocol`, every envelope's first byte, `kProtocolVersion` | 2 | anything a device must understand to read another device's bytes: keys, envelopes, offers, wraps. |
| Library | `kodsync` semver, `client` and `library` strings | 1.6.1 | every release. A library supports a closed range of protocols. |

A pool reaches its devices through routes: a Kodsync server, shared folders and peers. The route
model is in [modes.md](modes.md). The server route is a blind file store; its API is in
[HTTP API v1](#http-api-v1).

## Terms

- **Pool**: the set of devices that share one copy of an app's data. Identified by a pool id. A
  device belongs to at most one pool per app. A person can have several pools.
- **Route**: one place a pool's files live and reach the devices: a server, a shared folder or
  peers. A pool can use several routes at once.
- **Replica**: the copy of each pool that a device keeps on its own disk.
- **Keyword**: two words derived from the pool's first key, for example `amber butterfly`. Every
  member shows the same keyword. The server cannot compute it.
- **Offer**: what a new device shows (a QR) to be pulled into a pool.
- **Welcome**: what a member answers to an offer: the pool's keys, sealed for the new device.
- **Epoch**: one generation of the pool key. A new epoch starts when a device leaves.
- **Recovery kit**: the pool id and 24 words. It joins a device to the pool with no other device.

## Encodings

- `b64u(x)`: base64url without padding. JSON carries all binary this way. Decoders reject padding
  and non-canonical input.
- `u8(n)`, `u16(n)`, `u32(n)`, `u64(n)`: unsigned big-endian integers.
- `lp(x)`: `u16(len(x)) || x`. Strings are UTF-8 first.
- Crockford base32 alphabet: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, used for pool ids. Normalising
  typed input: uppercase, drop spaces and `-`, read `O` as `0`, `I` and `L` as `1`. `U` is invalid.
- `app`: 2 to 32 of `a-z`, `0-9`, `-`, starting with a letter. Examples: `notes`, `photos`.
- Times on the wire are Unix seconds unless named `...Ms`. Dates the server keeps about activity
  are days (`YYYY-MM-DD`, UTC), never times.

## Primitives

Every secret rests on CNSA 2.0 algorithms (NSA's Commercial National Security Algorithm Suite
2.0), and on nothing else.

| Use | Primitive |
| --- | --- |
| Signatures | ML-DSA-87 (FIPS 204), pure, empty context, hedged with 32 fresh random bytes from OpenSSL's DRBG |
| Key encapsulation | ML-KEM-1024 (FIPS 203) |
| Content encryption | AES-256-GCM: 12 random nonce bytes, 16-byte tag, under a single-use key |
| Key wrap | AES-256 key wrap (RFC 3394) |
| Key derivation | HKDF-SHA-512 (RFC 5869) |
| MACs and record names | HMAC-SHA-512; record names truncated to 16 bytes |
| Hashes | SHA-512 for the protocol. SHA-384 for the QR key fingerprint, which TLS pins. Outside the protocol: SHA-256 inside the BIP39 checksum, which is not a security function, and for the pinned OpenSSL download the build hook checks; SHA-384 for the subresource hashes of the server's Swagger page. |
| Words | BIP39 English list, 24 words for 32 bytes of entropy |
| Transport | TLS 1.3, see [Transport](#transport) |
| Containers | CMS, see [CMS profiles](#cms-profiles) |

Design rules:

- Stored data depends on symmetric cryptography only. Records are sealed with AES-256 under keys
  derived from 512-bit epoch secrets, and every wrap of an epoch key also mixes in a symmetric secret the recipient already
  holds (see Wraps). Someone who records everything and later breaks every public-key
  algorithm, post-quantum ones included, still faces symmetric keys.
- Seeds come from the random bit generator (the platform's secure random) and nowhere else. A
  signing key's 32-byte seed and a KEM key's 64-byte seed (`d || z`) are drawn, stored and never
  derived from another secret, so no KDF output becomes a signing or decapsulation key. Symmetric
  keys may come from HKDF-SHA-512.
- ML-KEM-1024 and ML-DSA-87 are NIST category 5, the highest level.
- Crypto agility lives in the protocol number. Every label and context starts `kodsync/2/`, so an
  object of another protocol version never verifies or opens. A new suite is a new protocol, and
  a pool is created on the newer protocol and no older pool moves to it in this build.
- The client's ML-KEM and ML-DSA are OpenSSL's, version 3.5 or later (the build hook bundles 4.1.1), which no FIPS-validated build is required to
  supply, and they are checked against NIST's ACVP vectors
  (`kodsync/test/vectors`), and its composition (`derive`, keys, wraps, kit roots) against vectors
  an independent Python implementation computes (`kodsync/tool/crypto_vectors.py`). Every
  end-to-end run has the server verify the package's signatures with independent code.

Sizes, in bytes:

| Item | Size |
| --- | --- |
| `signPub` on the wire | 2592: the raw ML-DSA-87 public key |
| raw ML-DSA-87 signature | 4627 |
| `boxPub` on the wire | 1568: the raw ML-KEM-1024 public key |
| KEM ciphertext | 1568 |
| ML-DSA-87 seed | 32 |
| ML-KEM-1024 seed | 64 |
| P1 overhead (signature container) | 4869 for empty content, 4881 from 64 KiB up; bound 4884 |
| P2 overhead (seal to a key) | 1813 for empty content, 1822 at 64 KiB; bound 1830 |
| P3 overhead (seal under a symmetric key) | 188 for empty content, 200 at 4 MiB; bound 200 |
| kit package | 366 |

A CMS signer names its key by the first 32 bytes of SHA-512 over the raw key. A reader refuses a
key of any other length.

`derive(ikm, label, parts..., L = 64)` is HKDF-SHA-512 with salt = 64 zero bytes and
`info = utf8("kodsync/2/" + label) || lp(part1) || lp(part2) || ...`. A part is a string (UTF-8)
or a byte string. Some calls ask for another length: 32 for kit keys and KEKs, 16 for the offer id,
3 for the keyword, 8 for the confirmation digits. Every HMAC is HMAC-SHA-512.

### CMS profiles

Every signature and every sealed object is a CMS container (RFC 5652) in strict DER: definite
minimal lengths, single-byte tags, no trailing bytes. Four profiles exist. Each OID below was
checked against the RFC that defines it.

| OID | Name | Defined in |
| --- | --- | --- |
| 1.2.840.113549.1.7.1 | id-data | RFC 5652 |
| 1.2.840.113549.1.7.2 | id-signedData | RFC 5652 |
| 1.2.840.113549.1.9.3 | contentType attribute | RFC 5652 |
| 1.2.840.113549.1.9.4 | messageDigest attribute | RFC 5652 |
| 1.2.840.113549.1.9.16.1.23 | id-ct-authEnvelopedData | RFC 5083 |
| 2.16.840.1.101.3.4.1.45 | id-aes256-wrap | RFC 9936 |
| 2.16.840.1.101.3.4.1.46 | id-aes256-GCM | RFC 5084 |
| 2.16.840.1.101.3.4.2.3 | id-sha512 | RFC 5754 |
| 2.16.840.1.101.3.4.3.19 | id-ml-dsa-87 | RFC 9882, RFC 9881 |
| 2.16.840.1.101.3.4.4.3 | id-alg-ml-kem-1024 | RFC 9936, RFC 9935 |
| 1.2.840.113549.1.9.16.3.30 | id-alg-hkdf-with-sha512 | RFC 8619 |
| 1.2.840.113549.1.9.16.13.3 | id-ori-kem | RFC 9629 |
| 2.16.840.1.101.2.1.2.78.5 | id-ct-KP-aKeyPackage | RFC 5958 |

P1, signed (SignedData, RFC 5652 with ML-DSA-87 as RFC 9882 specifies). `ContentInfo{id-signedData}`,
version 3, `digestAlgorithms {id-sha512}`, `encapContentInfo {id-data, eContent attached}`, no
certificates and no CRLs, and one SignerInfo of version 3. Its `sid` is `[0]` the signer's key
identifier, its digest algorithm is id-sha512, and its `signedAttrs` are exactly contentType
(`id-data`) then messageDigest (SHA-512 of eContent), as a DER SET, each with one value. A verifier
refuses any other or repeated attribute, and any encoding in the SignedData that is not DER. Its signature algorithm is
id-ml-dsa-87 with parameters absent. The signature is ML-DSA-87 over the DER SET of `signedAttrs`
(the explicit SET tag, not the `[0]` one). The signed message of each object is its eContent, so
a verifier first checks the label and fields inside it, then the signature. P1 signs chain entries,
session and create-pool proofs, entitlement tokens and feed segments.

P2, sealed to a public key (AuthEnvelopedData, RFC 5083, with KEMRecipientInfo, RFC 9629, and ML-KEM
in CMS, RFC 9936). `ContentInfo{id-ct-authEnvelopedData}`, version 0, one `OtherRecipientInfo`
`[4] {id-ori-kem, KEMRecipientInfo}`. The KEMRecipientInfo is version 0, `rid [0]` the recipient's
key identifier, `kem` id-alg-ml-kem-1024, `kemct` 1568 bytes, `kdf` id-alg-hkdf-with-sha512,
`kekLength` 32, no `ukm`, `wrap` id-aes256-wrap, and `encryptedKey` the AES key wrap of the CEK.
The CEK is 32 random bytes and used once. The KEK is HKDF-SHA-512 with the ML-KEM shared secret as
IKM, an empty salt and the DER `CMSORIforKEMOtherInfo{wrap id-aes256-wrap, kekLength 32}` as info.
The content is `authEncryptedContentInfo {id-data, id-aes256-GCM with GCMParameters{nonce 12 random
bytes, icvLen 16}, encryptedContent [0]}` with the 16-byte tag as `mac`. P2 seals welcomes and the
inner layer of every epoch wrap.

RFC deviation: RFC 9936 makes HKDF-SHA-256 the mandatory KDF. P2 uses HKDF-SHA-512 in its place,
because CNSA 2.0 has no SHA-256. Another implementation must support id-alg-hkdf-with-sha512 to
read a P2 object.

P3, sealed under a symmetric key (AuthEnvelopedData with KEKRecipientInfo). The content layer is
P2's. The one recipient is `[2] KEKRecipientInfo`, version 4, `kekid {keyIdentifier}` with the
caller's identifier bytes, `keyEncryptionAlgorithm` id-aes256-wrap, and `encryptedKey` the AES key
wrap of a fresh 32-byte CEK under the 32-byte KEK. A reader refuses any other identifier than the
one it expects. For a content type other than id-data, `authAttrs [1]` carries the contentType
attribute, and its DER SET is the GCM AAD.

P3 binds the slot an object belongs to. The sealer never uses a key directly:

```
kek      = derive(key, label, [context], L = 32)        key: any length
keyId    = SHA-512(context)[0..32]
sealed   = P3(kek, keyId, content)
```

`context` names the app, pool, object and position (the sections below give each one). A sealed
object opens only under the same label and context, because the label and context are inside the
HKDF info and a hash of the context is the key identifier. Moving a ciphertext to another slot
fails on the identifier first and on the KEK second. A fresh CEK per seal means the random 96-bit
GCM nonces never share a key, so the birthday bound does not limit how many records an epoch holds.

P4, private keys (RFC 5958 `OneAsymmetricKey`, version 0). The ML-DSA-87 `privateKey` is the
`[0]` seed CHOICE with 32 bytes (RFC 9881). The ML-KEM-1024 `privateKey` is the `[0]` seed CHOICE
with 64 bytes, `d || z` (RFC 9935). No expanded private key and no public key is stored. The kit
package is a `SEQUENCE` of two of them, the sign key then the box key, with content type
id-ct-KP-aKeyPackage, sealed with P3.

Padding applies to everything sealed with a plaintext chosen by the writer. `framePadded(data) =
u32(len(data)) || data || zeros` up to a bucket. For `normal` sensitivity the bucket is Padmé over
`max(length, 64)`: at most about 12% overhead, and the length leaks O(log log n) bits. For `high`
it is the next power of two, with a 4096-byte floor. A size therefore reveals only its bucket, a
coarse length class; the exact length stays hidden within it. Hellos, welcomes and backups use
this framing. A record pads the same way without the `u32` prefix: its fields carry their own
lengths, so it is `plain || zeros`, with the bucket taken over the unpadded length.

Labels and contexts are frozen for protocol 2. Changing one makes existing data unreadable. The
HKDF labels are `naming`, `keyword`, `record`, `blob-chunk`, `epoch-auth`, `wrap`,
`recovery-auth`, `kit-kek`, `kit-id`, `kit-wrap`, `recovery-topic`, `offer-id`, `offer-hello`,
`offer-psk`, `offer-answer`, `offer-reveal`, `offer-sas`, `welcome`, `peer-offer-topic`, `peer-offer-blob`,
`peer-offer`, `peer-presence`, `peer-recovery-presence`, `rendezvous` and `backup`. The signed-message and
context prefixes are `kodsync/2/` followed by `chain\n`, `chain-rekey\n`, `recover-attest\n`, `entitlement\n`, `session\n`, `create-pool\n`, `peer-offer\n`,
`peer-recovery\n`, `presence\n`, `offer-answer`, `offer-commit`, `offer-hello`, `offer-reveal`, `offer-welcome\n`
and `kit-wrap`.

## Identities

### Device

Made once, the first time the app opens the library, before any sync choice. Kept in the
platform's secure storage. Never leaves the device except the public halves.

- `deviceId`: `b64u(16 random bytes)`, 22 characters.
- Signing key: an ML-DSA-87 key from 32 random bytes. `signPub` is its public key.
- Box key: an ML-KEM-1024 key from 64 random bytes. `boxPub` is its public key.
- Only the two seeds are stored.
- The signing seed also builds the device's TLS certificate (see Transport).

### Pool

- `poolId`: 16 random Crockford symbols (80 bits), uppercase, no dashes on the wire. Shown as
  `XXXX-XXXX-XXXX-XXXX`.
- Epoch secrets `PK_1, PK_2, ...`: 64 random bytes each. Members keep every epoch so old records stay
  readable.
- Naming key `NK = derive(PK_1, "naming", app, poolId)` (64 bytes).
- Keyword: `k = derive(NK, "keyword", app, poolId, L = 3)`. Word one is the BIP39 word at the top
  11 bits of `k`, word two at the next 11 bits. Written lowercase with one space.
- Record key for epoch `e`: `RK_e = derive(PK_e, "record", app, poolId)` (64 bytes).
- Peer topic: `derive(NK, "rendezvous", L = 32)`.

### Recovery kit

Shown once, when made. No device keeps it. The kit has two parts: the words, and a package that
holds the kit's keys. The package is public, because only the words open it.

```
E       = 32 random bytes from the RBG
words   = BIP39(E): 24 words, 256 bits of entropy
kitKek  = derive(E, "kit-kek", L = 32)
kitId   = derive(E, "kit-id", L = 32)
sign    = ML-DSA-87 key from a random 32-byte seed
box     = ML-KEM-1024 key from a random 64-byte seed
package = P3(kitKek, keyId = kitId, content type id-ct-KP-aKeyPackage,
             P4 package of sign seed and box seed)                   (366 bytes)
W       = derive(sign seed, "kit-wrap", L = 64)
```

- The kit's keys are random. The words only open the package, so nothing about the kit's keys
  follows from the words. The words carry 256 bits and need no stretching: `kitKek` and `kitId`
  are independent HKDF-SHA-512 outputs, so the id that names a package reveals nothing about the
  key that opens it.
- The kit signs as the actor `recovery`. The kit's auth key is `derive(sign seed, "recovery-auth",
  app, poolId)`. `W` is the kit's wrap key.
- `kitId` and the package travel in the chain: the genesis entry and every kit entry carry both
  (see Membership chain). Every member therefore holds the current package.
- Server route: the server indexes the package of the chain's current kit under `kitId`. A
  recovering device calls the public `GET /v1/kits/{kitId}` and gets `{"package": b64u}`. A retired
  or unknown id answers `404 kit_not_found`. An id that another pool holds refuses the kit entry,
  which then applies nothing; its segment is still stored. A registration that names such an id
  answers `409 kit_exists`. On Postgres, two pools writing one new id at the same instant can still
  answer `409 kit_exists` for the segment, which is then not stored.
- Shared folders: the package is read from the chain's kit entry in a feed.
- Peers: members post a recovery presence under the recovery topic, and each carries the package
  (see Rendezvous).
- Recovery: words, then `E`, then `kitId` and `kitKek`, then the package, then the kit keys, then
  the kit-signed recovery calls described under Membership chain. A wrong word or a package of
  another kit fails to open (`WrongRecoveryWordsException`).
- The server holds the kit's two public keys and the package. The kit made at pool creation is
  recipient `recovery` in every wrap; a kit made later is `recovery-<tag>`, the tag the first 16
  bytes of the SHA-512 of its sign key in base64url, so the wraps of both kits can sit side by side.
- A kit made later also writes a floor file, `wraps/recovery-<tag>.floor`, before its wraps. It holds
  `cms(kit sign key, "kodsync/2/kit-floor" || lp(app) || lp(poolId) || u32(floor))`, where `floor` is
  the lowest epoch its maker holds. A reader takes the first copy that verifies under the kit's sign
  key, which the chain holds, and ignores the rest. A kit without a floor file is one made at pool
  creation, or before floor files existed.

Any member can make a new kit. `newRecoveryKit` writes a new package in a kit entry and the old
`kitId` stops answering at once.

## Wraps: an epoch key sealed to one recipient

A wrap seals one epoch key to one box key: a device's `boxPub`, or the recovery box key. It has two
layers. The inner layer is P2 to the recipient's ML-KEM-1024 key. The outer layer is P3 under a
symmetric secret the recipient already holds, so a break of ML-KEM alone opens nothing.

```
plain   = u32(epoch) || PK_epoch || naming || auth_epoch                  (196 bytes)
auth_1  = 64 zero bytes, except in the recovery kit's own epoch-1 wrap:
          HMAC-SHA-512(derive(sign seed, "recovery-auth", app, poolId), u32(1) || PK_1)
auth_e  = HMAC-SHA-512(derive(PK_{e-1}, "epoch-auth", app, poolId), u32(e) || PK_e || H)   for e > 1
H       = the chain head the rotate entry follows (its `prev`): the entry's predecessor hash
inner   = P2(plain, recipientPub)                                         (2011 bytes)
chain   = PK_{epoch-1} for a device; W for the kit                        (64 bytes)
context = lp(app) || lp(poolId) || lp(recipient) || u32(epoch)
blob    = P3(derive(chain, "wrap", [context], 32), keyId = SHA-512(context)[0..32], inner)
naming  = the pool's naming key, 64 bytes, derived from the first epoch key; it makes record ids and
          the keyword, and it is the same in every wrap of a pool
```

`recipient` is the device id, or the kit's name: `recovery`, or `recovery-<tag>` for a later kit.
The outer layer adds 188 to 200 bytes to
the inner one.

The chain is what keeps stored keys safe if every public-key algorithm falls. Device wraps exist
only for epochs after the first (rotations). A device that has been given every epoch from the
first one opens them in order. A device that receives its first epoch above that has no
`PK_{e-1}` to check against; it checks that `commitment_e` (below) equals the chain's commitment and stops
there (see [Security](security.md)). The kit's `W` comes from the kit's sign seed, which only the
words open; members learn `W` from the sealed `_ks.recovery` record so a rotation can wrap for the
kit. An outsider holds neither: to open any wrap it must already know a 512-bit epoch secret or the
256-bit words, or find the wrap's 256-bit AES key.

A rotate entry's commitment is `commitment_e = SHA-512(u32(e) || PK_e || auth_e)`. It covers the key as
well as the auth, because a device that lacks `PK_{e-1}` cannot recompute the auth and would
otherwise accept any key the auth is paired with.

A device accepts epoch `e > 1` only when the verified chain holds a rotate entry for `e` by a member
active at that point, `commitment_e` equals that entry's commitment, and `auth_e` verifies with
the `PK_{e-1}` it already holds and the entry's predecessor hash. A removed device holds `PK_{e-1}`
but cannot add a rotate entry, so it cannot mint an epoch the chain does not carry. The server knows
no epoch key, so it cannot add an epoch of its own.

A recovering device has no earlier key, so it checks `auth_1` of the kit's epoch-1 wrap against
the auth key derived from the kit's sign seed. The server knows the kit's public box key and could seal
a key of its own to it, but it cannot make this tag, so it cannot hand a recovering device a pool
it controls. The recovery opens the kit's wraps from its floor (epoch 1 without a floor file) to the
chain's newest epoch, and a missing wrap stops it.

## Membership chain

Every pool has one signed, hash-linked log of membership changes. The chain, not a server's
device list, says who is in the pool and which keys each member holds. Each entry
rides inside a device's feed segment (see [modes.md](modes.md)). Every client checks the whole
chain. A server route checks only what it needs to decide who may write (see Enforcement).

### Entry

An entry is one P1 container. Its eContent is the signed message:

```
signed   = "kodsync/2/chain\n" || lp(app) || lp(poolId) || body
body     = u8(2) || u64(seq) || prev(64) || u8(type) || lp(actor) || lp(payload)
entry    = P1(signed), by the actor's key
prev     = SHA-512 of the entry (the whole P1) with sequence seq - 1; 64 zero bytes when seq = 0
```

On the wire the entry is `b64u(P1)` with no prefix.

- The leading `u8` of the body is the protocol version.
- `seq` is 0 for the genesis entry and counts up by one. The hash of an entry is SHA-512 of its
  bytes as received, never of a re-encoding.
- `actor` is a device id, or the literal `recovery` for entries signed by the recovery kit. The kit's
  own device id is no actor: its device row holds the kit's key, and an entry under that name applies
  nothing.
- An entry is about 5 KB for a body with no keys, about 9 KB for one carrying a device's keys (an
  add or a rekey), and about 14 KB for the genesis, with the kit's keys and package. That is the P1
  overhead plus the body. The server refuses one over 20 KiB.
- The signed message binds the app and pool id, so an entry cannot be moved to another pool.

Types, with the payload each carries (`lp` fields, integers big-endian):

| Type | Number | Payload | Actor |
| --- | --- | --- | --- |
| genesis | 1 | `lp(deviceId) lp(signPub) lp(boxPub) lp(kitSignPub) lp(kitId) lp(kitPackage) lp(kitBoxPub) lp(kitWrapCommit)` | the creator, signing with its own key. |
| add | 2 | `lp(deviceId) lp(signPub) lp(boxPub)` | an active member approving an offer |
| remove | 3 | `lp(deviceId)` | an active member: any device still in the pool, the actor itself included |
| rotate | 4 | `u32(epoch) || SHA-512(u32(epoch) \|\| PK_epoch \|\| naming \|\| auth_epoch)` | an active member |
| kit | 5 | `lp(signPub) lp(kitId) lp(kitPackage) lp(boxPub) lp(wrapCommit)`: the new kit's public keys, id and package, and the commitment to its wrap key | an active member |
| recover-start | 7 | `lp(deviceId) lp(signPub) lp(boxPub)` | `recovery` |
| recover-cancel | 8 | `lp(deviceId)` | any active member |
| recover-complete | 9 | `lp(deviceId)`, then `lp(attester) lp(attestSig)` only when a member countersigns | `recovery` |
| rekey | 10 | `lp(signPub) lp(boxPub) u64(fromSeq) lp(newSignature)` | the device, with its old key on the entry |
| upgrade | 11 | `u32(protocol)`: the protocol the pool moves to | an active member; refused by every build of this release |
| delete | 12 | empty: the entry itself deletes the pool | an active member; nothing extends a deleted chain |

Number 6 was an owner entry. It is retired: no build writes it, and an entry of that number does
not parse. The number is never used again, so a stored entry of it cannot mean another type.

- `kitId` is 32 bytes. `kitPackage` is 366 bytes. `kitWrapCommit` and `wrapCommit` are
  `SHA-512("kodsync/2/kit-wrap" || W)`, 64 bytes. The server never sees
  `W`. A device checks the wrap key in its sealed `_ks.recovery` record against the chain's
  commitment before it wraps anything with that key, and refuses a mismatch.
- The genesis entry is signed by the creator's own key, and the kit keys in it are the kit's
  public keys at creation. The creator is the first member. A pool has no owner.
- A rekey's `newSignature` is `lp(P1)`, not base64. The new signing key signs
  `"kodsync/2/chain-rekey\n" || lp(app) || lp(poolId) || u64(seq) || prev || lp(actor) || lp(signPub || boxPub) || u64(fromSeq)`.
  The new key signs its position, so the signature cannot move to another entry. `fromSeq` is the
  first feed segment the new key signs. Feed segments from the
  superseded key at or after `fromSeq` are refused (`docs/modes.md`). The old key
  signs the whole entry, including that signature. The device's segment that carries the rekey
  must sit at a seq of at least `fromSeq - 1`, so `fromSeq` is at most one past it. The carrier backs
  the rekey while its signature verifies, and the device's archived segments back it too; a rekey no
  segment backs is not applied.
- A rotate's commitment is `SHA-512(u32(epoch) || PK_epoch || naming || auth_epoch)`, binding the epoch key, the
  pool's naming key and the auth. Rotations of 1.5.0 or older commit to `SHA-512(u32(epoch) || PK_epoch || auth_epoch)`,
  which is read only for epochs before the first rotation that binds the naming key. See [Wraps](#wraps-an-epoch-key-sealed-to-one-recipient).
  Its `prev` is the `chainHead` that tag binds to.
- A recover-complete's countersign is a P1 by an active member over
  `"kodsync/2/recover-attest\n" || lp(app) || lp(poolId) || lp(deviceId) || SHA-512(recover-start entry)`,
  so it cannot move to another recovery of the same device.

### Enforcement

A client checks each entry in full: the layout, the sequence and hash, the actor's key and the
actor's right to make the change. A server route checks less:

- It stores a feed segment only when the segment's device signed it with its current key, whoever
  relays it. A removed device's segments are refused (`403 not_permitted`).
- It applies a chain entry from that segment only when the entry parses, its signature verifies
  under its actor's current key (the kit's key for `recovery`), and the actor holds the authority
  its type needs (below). It then does this for each type:
  - `add`: records the device as invited. The device becomes active when it signs in. A device id
    the pool removed is never invited again, even after its device row is gone.
  - `recover-start`: keeps the recovering device's keys until the matching complete. It counts only
    as a kit-signed file under `recover/`, whose store time starts the wait. It applies only while
    no recovery is open and the kit is not spent.
  - `recover-cancel`: closes the open recovery when it names that device, and spends the kit.
  - `recover-complete`: admits the recovering device, if its start was kept and 72 hours have passed
    from the start's store time to this complete's application. A countersign after the device id
    does not shorten the wait. When a device other than the recovering one wrote a feed file after
    the start and by this application, by the server's write times, the wait alone admits nothing:
    the complete must carry a countersign of the start by a member active on the server, not the
    kit, which the server verifies. Completing spends the kit.
  - `remove`: marks the device removed, ends its sessions, and keeps the signed entry as the
    device's removal proof.
  - `rekey`: replaces the device's stored keys and ends the device's sessions, which the old key
    opened. The device signs in again with its new key.
  - `kit`: replaces the pool's kit package and recovery keys, unless a `kit` entry with a higher
    chain seq already applied. A kit id that another pool holds refuses the entry, which applies
    nothing.
    Signed entries stay valid and snapshots carry old ones again, so the seq keeps an old `kit`
    entry from undoing a later one.

The server applies no other chain rule. A genesis entry on `POST /v1/feed-pools` must parse as a
genesis entry (`400 chain_invalid`). A registration carries at most 1024 entries after its genesis,
as a segment does (`400 invalid_request`).

A chain entry's seq is at most 2^63 - 1; a larger one is not an entry. Within one segment, the
entries after an applied `delete` apply nothing. Each chain entry of a segment counts as one write
against its writer's budget, since the server verifies it (`429 rate_limited`).

Server authority. The server tracks no owner. Every active member holds the same authority. For an
entry in a stored segment:

- The actor must be a device the server has not removed. Only `recover-start` and
  `recover-complete` come from the kit, which signs as `recovery`; the kit signs no other type, and
  its device id is no actor of any type.
- `remove` applies when the device it names is still in the pool, so any member removes any
  device, itself included. The kit's device is in the pool's rows but is no member, so no entry
  removes it.
- `kit` applies from any member, and `add` from any member, unless its device id or one of its keys
  has been held by a device of the pool, removed ones included. A `rekey` changes the actor's own
  keys only, and applies only when neither new key has been held by another device of the pool.
- `delete` ends the pool when its actor is an active device and not the kit. See "A deleted pool".
- `rotate` and `upgrade` change nothing on the server.

An entry that fails a check changes nothing and is not an error. The segment is still stored, and
the devices judge the chain. The server's rows only decide who may write; they do not decide
membership.

A deleted pool. A delete entry sets the pool's deletion day, the day the server applies it. From
then on a file write answers `410 pool_deleted`, and nothing new is stored. Reads, listings, sign-in
and file deletes still work, so a device reads the tombstone and removes the rest of the folder. The
sweep purges the pool, with its files, devices and keys, 90 days after that day
(`REMOVED_KEEP_DAYS`). Its id stays retired.

Who may sign each type. Clients refuse any other signer:

- `add`, `rotate`: any active device.
- `remove`: any active member removes an active member, itself included. The last active member
  may remove itself.
- `rekey`: the device itself.
- `kit`: any active member, spent or not. The entry that replaces the kit ends the spent state.
- `upgrade`: parsed, then refused by chain rules while no protocol above this build's exists. A
  device never applies one, so a build that cannot follow a protocol refuses its entry.
- `recover-start`: the recovery kit. No recovery is open, the kit is not spent, and the chain does
  not know the device id or its keys: no member, removed device or earlier recovery used them. A recover-cancel or a recover-complete spends the kit until a kit entry replaces it,
  so words that recovered once do not recover again.
- `recover-cancel`: an active member, naming the device of the open recovery. The recovery closes,
  the device is refused, and the kit is due for replacement.
- `recover-complete`: the recovery kit, naming the device of the open recovery. Without a
  countersign the entry ends after the device id, and it completes only when the route holds its
  completion file at least 72 hours after the start, by the route's clock, and no active member wrote
  past the start before it. A countersign by an active member
  is needed where no store clock can decide: a pool whose only route is peers, and a contested
  recovery (a member wrote past the start) in any pool. A store route's wait still applies on top of
  the countersign (see Recovery kit and Peer sessions). A server route applies only the wait, not the
  folder's contest rule: a member's segment stored after the start does not hold a complete there,
  so a member's veto on a server route is its recover-cancel.

A recovery is one at a time per pool. Its device has no device row, session or wrap until its
recover-complete is applied. The wait runs on the store clock of the route, never on the device's
clock. That clock is the write time the route keeps for the recover-start file: the
`x-kodsync-written-ms` header on a server route, or the provider's time on a shared folder. Clients
enforce a fixed wait of 72 hours, and a server route holds the same wait on its own store clock. A recovering device refuses a recover-complete whose store
time is less than that after the recover-start's.

### Seen entries

Each device writes a seen entry into its feed. It is feed entry kind 4 (see [modes.md](modes.md)).
It names the chain head the device had adopted when it wrote the segment, and the highest seq the
device holds from each device:

```
payload = u64(headSeq) || head(64) || u32(n) || n x (lp(deviceId) || u64(seq))
```

`head` is the hash of the chain entry at `headSeq`, as the `prev` of the next entry names it. The
vector is sorted by device id. A seen entry without the head does not parse.

A device writes a seen entry when its vector changes, or when its adopted head differs from the head
it last published. So a device that writes a chain entry, or switches branch, publishes its new head
in the same sync. The compaction snapshot carries the head too.

### Forks

A fork is two or more valid entries that extend the same head. Every fork after genesis has a
winner, whatever order the entries are read in, so devices that hold the same entries follow the
same chain. Two genesis entries have no winner, and they make no chain.

Acks. A member's ack is the head in its newest seen entry, by feed seq, among the segments that
verify. A device keeps the newest ack it verified for each member, so a withheld or compacted
segment does not erase it. A device also keeps, for each member, the highest seq of its stored chain
that the member's ack names. That number only rises, except when the device adopts a chain that
leaves its stored chain at seq f: then every such number is capped at f - 1.

A fork at seq n has a parent state s, the chain up to n - 1. The contenders are its valid entries at
seq n. The winner is picked in this order:

1. One contender wins.
2. Adds by different members, each for a different new device, commute. Each one that still fits is
   applied, in ascending SHA-512 order, on the state the others leave: its actor must still be active
   and its device still new. An add that does not fit is not admitted. The smallest hash is the head
   that the next entry names.
3. Votes. The voters are the members active in s. The kit does not vote. A voter votes for the
   contender that lies on the path of its ack: from the entry at its ack head, the device walks the
   `prev` links back, through every entry it parsed whatever its validity, down to seq n. A missing
   link, or an ack head below n, is no vote. A contender with votes from more than half of the voters
   wins. A voter that did not vote counts against every contender.
4. Withdrawal. A contender is dropped when its own actor has acknowledged a sibling at seq n: either
   the actor's ack votes for another contender at n, or the stored chain holds another contender at n
   and the actor's confirmed seq is at least n. A member that acknowledged a sibling has given its own
   entry up, or signed it after the fact, as a backdated entry. If every contender is dropped, all of
   them stay.
5. Order. The contender with the smallest key wins. The key is compared in this order:
   - `demoted`: a demoted contender ranks after the others. A contender is demoted when another
     remaining contender, by a different actor, removes this contender's actor, and this contender
     does not remove that actor. A mutual removal, or a cycle of removals, demotes none of the
     contenders, or all of them, so the next keys decide.
   - the kit: a recovery entry of the kit ranks after a member's entry.
   - the admitted seq: the seq that admitted the actor. It is 0 for the creator, the add's seq for an
     added device and the recover-complete's seq for a recovered one. A lower seq is more senior.
   - the device id, ascending.
   - SHA-512 of the entry. Two entries of one actor tie on everything else, so the smaller hash wins.

The loser is ignored. A device that holds a stored head which loses follows the winner: a stored
chain is not an anchor. Every stored entry is read again, so a view differs from the stored chain
only where a fork settled the other way. A device that the adopted chain no longer lists as active
ends as a removed device does.

Writes that lose. A removal, a leave, a kit, a veto (recover-cancel) or a delete that loses its seq is
written again at the new head, while its effect is not in the chain and still applies. The writer
tries at most three times, then fails.

Lost leave or delete. A device that wrote its own removal or a delete forgets the pool, so it cannot
write that entry again. The most senior active member other than the losers applies it in its place. It reads the forks, and
for each losing entry that removes its own actor, or deletes the pool, whose actor is still active
and whose pool is not deleted, it removes that actor or deletes the pool. Once applied, the condition
is false, so the step can run again without harm.

A delete carries its chain. The delete segment holds a copy of every entry of the deleter's adopted
chain, genesis first, then the delete entry. A large chain is split over several segments. Every
route keeps all of them as the tombstone, so a device whose stored chain lacks the deleter's
admission still applies the delete.

### No owner

A pool has no owner. Every active member may remove a device, replace the kit, delete the pool's
files and approve a join. A completed kit recovery admits the recovered device as a member and
changes nothing else. Two members may start a rotation at once; the fork rules in [Forks](#forks)
settle it.

## Member records

Each member is described by a sealed record in the reserved collection `_ks.member`, local id =
the device id. Only a holder of a pool key can write one, so the server cannot add a member that
devices will trust. Body (JSON, UTF-8):

```json
{"name": "Pixel Watch", "platform": "wear", "client": "notes/2.3.1", "library": "1.6.1", "protocols": [2, 2]}
```

- The pool creator writes its own at creation. The approving member writes the new device's after
  it posts the welcome. A device joining by recovery writes its own. The device id is the record's
  id, and the keys are read from the chain, not the record.
- `platform` is the platform the device states, as in its `SyncConfig`. It is required: a record
  without it is refused.
- `protocols` is `[min, max]`: the protocol range the device speaks. Every client publishes it,
  and a status view shows it for each member.
- A device rewrites its own record when its name, `client`, `library` or `protocols` change.
- A device that replaces its keys (`rotateDeviceKeys`) posts a rekey entry in its feed. It writes no
  member record for the switch.
- Removing a device deletes its record (sealed tombstone).
- The recovery kit is vouched for the same way: reserved collection `_ks.recovery`, local id
  `kit`, body `{"kitId": "b64u", "signPub": "b64u", "boxPub": "b64u", "wrapKey": "b64u(W)",
  "madeBy": "<deviceId>", "madeAtMs": 0}`.
  Written at pool creation and by every `newRecoveryKit`. A rotation refuses to wrap for a
  recovery key the server lists unless it matches this record, otherwise the server could put
  its own key in place of the kit's and receive every new epoch. `wrapKey` is checked against the
  chain's `kitWrapCommit` before any wrap uses it.
- Before a rotation, the rotating device checks that every active or invited device the server
  lists has the same `signPub` and `boxPub` as the verified chain records for it. If one does not, it stops and
  reports an unknown device. It never wraps a key for a device the pool did not admit.

## Route records

A pool's route list lives in its feeds as reserved records, one per route, in the collection
`_ks.route`. A record's local id is the hash of the route's canonical JSON, and its body is that
JSON. Removing a route writes a delete for its record. A delete wins a tie with a write of the same
version. The welcome carries the list in its `routes` field. Apps cannot write records in any
`_ks.*` collection.

A route's JSON has a `kind` and its payload:

```json
{"kind": "server", "origin": "https://sync.example.com"}
{"kind": "folder", "descriptor": {"...": "the app's folder descriptor"}}
{"kind": "peers"}
```

## Record envelope

Each record is one sealed object, written into a device's feed.

```
recordId = b64u(HMAC-SHA-512(NK, lp(collection) || lp(localId))[0..16])     (22 characters)

prefix (78 bytes) = u8(version = 2) || u8(flags) || u32(epoch) || u64(writer chain seq)
         || writer chain hash (64)
flags: bit 0 = body is raw DEFLATE (RFC 1951); bit 1 = tombstone; bit 2 = high sensitivity
(sealed with power-of-two padding, kept on re-seal); other bits must be 0
plain  = lp(collection) || lp(localId) || u64(modifiedMs) || lp(writerDeviceId)
         || u16(schema) || u32(len(body)) || body, then zeros up to the bucket (no u32 prefix)
context = lp(app) || lp(poolId) || lp(recordId) || prefix
data   = prefix || P3(derive(RK_epoch, "record", [context], 32), keyId = SHA-512(context)[0..32], plain)
                                                                (overhead 78 + 188 to 200 bytes)
```

The prefix is in clear and part of the context, so editing it fails to open. The CEK and nonce
are inside the sealed part.

The writer head is the membership chain head the writer had verified when it sealed the record: the
sequence and the SHA-512 hash of that entry. A re-seal keeps the head of the original writer. Readers
do not compare it with their own chain; it records what the writer saw, and it is not a check.

- `collection`: 1 to 64 of `a-z`, `0-9`, `.`, `_`, `-`. Names starting with `_ks.` belong to the
  library.
- `localId`: 1 to 128 bytes of UTF-8, the app's own id, with no control character (C0, DEL, C1,
  U+2028, U+2029) and no bidi control (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069).
  A record whose id breaks this rule is refused when it is written and when it is opened.
- `modifiedMs`: when the app made the change. The default conflict rule compares it, then
  `writerDeviceId`.
- `schema`: the app's own payload version, passed through untouched, so an app can migrate its own
  formats.
- Compression: the writer deflates the body and sets bit 0 only when that makes it smaller. A
  reader refuses to inflate past 8 MiB.
- High sensitivity: bit 2 is set when the record was sealed as `high`. A re-seal reads it from the
  old envelope and keeps the power-of-two class, so a rotation does not lower the padding.
- Tombstone: bit 1 set and an empty body. It is still sealed, so the server cannot fake a delete.
- Padding: `plain` is padded with zeros to its bucket (see Padding), with no length prefix. A padded `plain` never
  exceeds 261866 bytes (the record limit less the 78-byte prefix and the 200-byte seal bound), so padding never makes a record too large to write. A row whose `plain` does not fit is not sent at all: the client
  reports it as oversized and syncs the rest. Readers ignore padding.
- A record a reader cannot open or parse is skipped and counted, never stored, and the cursor
  moves past it. One bad record must not stop every device's sync; the server could withhold the
  record anyway.
- A reader recomputes `recordId` from the opened `collection` and `localId` and refuses a
  mismatch, so the server cannot move a record to another id.
- Writers use the pool's current epoch and the pool's protocol. Readers accept every protocol
  their library supports.

## Blobs: files too large for a record

A blob is a file too large for a record (a record's data is at most 256 KiB). The writer splits it
into chunks and stores each one sealed; the record that names the file carries a reference.

### Chunks

- Plaintext per chunk: 4 MiB (4194304 bytes). Every chunk is padded with zeros to that size, the
  last one included, so the server learns the chunk count and nothing else.
- Stored size of a chunk: 4194504 bytes (the padded plaintext plus the 200 bytes a P3 adds at this
  size). The server checks that the body is a P3 whose content is exactly 4 MiB.
- Chunk count: `max(1, ceil(length / 4 MiB))` for `normal`. For `high` the count is then rounded
  up to a power of two; the extra chunks are padding, sealed like the rest. At most 1024 chunks
  (4 GiB).

### Reference

The reference sits inside the record body, so the server never sees it:

```json
{"id": "b64u(16 random bytes)", "key": "b64u(64 random bytes)", "length": 9000000,
 "chunks": 3, "sha512": "b64u(SHA-512 of the plaintext)"}
```

`chunks` counts the stored chunks, padding included. The key is random per blob, not derived from
an epoch key, so a rotation does not re-seal existing blobs (see [Security](security.md)).

### Sealing

```
context = lp(app) || lp(poolId) || blobId || u32(index) || u32(count)
stored  = P3(derive(key, "blob-chunk", [context], 32), keyId = SHA-512(context)[0..32], plain)
                                                               (plain: 4 MiB, padded)
```

`blobId` is the 16 raw bytes. Binding the index and the count into the context means
a chunk cannot be moved to another position, and a truncated or extended blob fails to open.

### Reading

The reader fetches chunks `0` to `ceil(length / 4 MiB) - 1` (one chunk for an empty file) and never
the padding chunks of a `high` blob. Each chunk must open under its own index and the reference's count. The
last chunk is cut to the bytes `length` leaves. The SHA-512 of the whole plaintext must equal
`sha512`. Any failure is an integrity error, and a missing chunk is one too.

### Server route

- A chunk is a file at `blobs/<blobId>/<n>.chunk`. A server route takes it like any pool file: it
  is written to every route that is up and read from the first route that has it.
- A chunk file is 4194504 bytes at most, under the 8 MiB file limit.
- A chunk is write-once. A second write to the same path answers `409 file_exists`. A client
  that retries reads the file back and compares it.
- Chunk files count toward the pool's byte quota (`507 quota_exceeded`).
- A pool whose only route is peers keeps its blobs on the device. Other members cannot read them.

### Upload and download

- A client lists the blob's folder on each route, then writes the chunks that route lacks. An
  interrupted upload resumes with the same blob id and key.
- A reader fetches the chunks as described under Reading.

## Offers: adding a device

The new device shows the offer as a QR. A member scans it and pulls the new device in. There is
no typed code.

### Offer secret

- `secret`: 32 random bytes, carried in the QR only, as `b64u`.
- `offerId = b64u(derive(secret, "offer-id", app, L = 16))` (22 characters).
- `K_hello = derive(secret, "offer-hello", app)`; `K_psk = derive(secret, "offer-psk", app)`
  (64 bytes each).
- QR text: `kodsync:offer?v=3&app=<app>&s=<b64u secret>`. It adds `&server=<percent-encoded origin>`
  when the new device's server is not the app's default.
- A new device that listens for a direct offer session adds `&f=<b64u SHA-384 of the new device's
  raw ML-DSA-87 public key, 48 bytes>` and `&e=<host:port>` for each address it listens on: at most
  8, each at most 256 bytes, percent-encoded. A device with no address it can listen on has neither.
  `f` is present exactly when `e` is present. Every key but `e` appears at most once; a repeated one
  refuses the code. A code of another version is refused. See [modes.md](modes.md).
- A peer offer's rendezvous blob: topic `derive(secret, "peer-offer-topic", app, 32)`, posted with
  `PUT /v1/rendezvous/{topic}` as one presence. The presence is
  `sealSym(K_blob, "peer-offer", context, framePadded(JSON {"endpoints": ["host:port", ...]}))` with
  `K_blob = derive(secret, "peer-offer-blob", app)` and `context = "kodsync/2/peer-offer\n" || lp(topic)`.
  The new device re-posts it every 60 seconds until the offer ends. A member opens the presences
  under its topic with `K_blob` and drops the rest. The server sees a 32-byte topic and about
  400 bytes.

### Routes for an offer

- The new device sends the same sealed hello on each route it has: the server's offer mailbox
  (when the app has a server route), each shared folder it reaches, and its direct listener (unless
  the app sets `directJoin: false`). The digits are the same whatever the route. The first answer
  on any route fixes the route; the new device then withdraws the offer from the others.
- The mailbox keeps an offer's files for 15 minutes after the hello. Each of its files is written once, and reads do not
  consume it. A new one is made every time the screen opens. A member refuses a hello stamped more than 5 minutes
  ahead of its own clock: a device does not write one now.

The server sees `offerId`, never the secret, so it cannot open the hello or the welcome. A 256-bit
secret means a recorded welcome still needs the secret even if every public-key scheme breaks.

### Hello (new device to server)

The new device makes a one-time ML-KEM-1024 key `n_eph` from 64 random bytes and a 64-byte random
owner token, and seals:

```json
{"v": 1, "app": "notes",
 "device": {"id", "signPub", "boxPub", "name", "platform", "client", "library", "protocols": [2, 2]},
 "eph": "b64u(n_eph.pub)",
 "pool": null | {"id": "POOLID", "keyword": "cake ..."},
 "commit": "b64u(SHA-512(\"kodsync/2/offer-commit\" || N))",
 "hasData": true, "createdAtMs": 0}
```

`blob = P3(derive(K_hello, "offer-hello", [context], 32), keyId = SHA-512(context)[0..32], framePadded(json))`,
padded as `normal`, `context = "kodsync/2/offer-hello" || lp(app) || lp(offerId)`.
The blob is the raw body of `PUT /v1/offers/{offerId}/hello`, with the owner token as the bearer
token (`Authorization: Bearer`). The server keeps the SHA-512 of the token. Only the owner token can
delete the offer, so someone who sees the QR can read the hello but cannot cancel the offer. The
hello is at most 16 KiB. The server answers `409` when a hello is already live under that id.

The hello also carries `"commit"`, a 64-byte value: `commit = b64u(SHA-512("kodsync/2/offer-commit" || N))`,
where `N` is a fresh random 32-byte nonce that the new device keeps and does not send yet. It is
revealed after the answer (see Answer, reveal and digits).

### Answer, reveal and digits (before any key)

No key leaves the member until the person has compared the digits on both screens:

1. The hello carries `commit` (above).
2. The member reads the hello, shows the person who is asking (see Safety rules), checks
   compatibility (the pool's protocol must be inside the new device's `protocols`), and on
   approval writes its answer with `PUT /v1/offers/{offerId}/answer`. The body is the raw bytes of
   `P3(derive(K_psk, "offer-answer", [context], 32), keyId = SHA-512(context)[0..32], A)` with
   `context = "kodsync/2/offer-answer" || lp(app) || lp(offerId)`. `A` is the padded JSON frame
   `{"v": 2, "nonce": b64u(M), "pool": poolId, "member": deviceId, "signPub": b64u(S)}`: `M` is 32
   fresh random bytes, and the pool, the member and `S`, the member's ML-DSA-87 device public key,
   are the ones that will post the welcome. `S` is what the welcome's signature must verify under.
   The first write holds the name. A second write to it answers `409` with no body, from any pool.
3. The new device reads `GET /v1/offers/{offerId}/answer`, opens it under `K_psk`, and writes its
   reveal with `PUT /v1/offers/{offerId}/reveal`. The body is the raw bytes of
   `P3(derive(K_psk, "offer-reveal", [context], 32), keyId = SHA-512(context)[0..32], N)` with
   `context = "kodsync/2/offer-reveal" || lp(app) || lp(offerId)`. It is at most 1024 bytes and is
   written once.
4. The member reads `GET /v1/offers/{offerId}/reveal`, opens it under `K_psk`, and checks that
   SHA-512 of `"kodsync/2/offer-commit" || N` equals the hello's `commit`. It refuses on a mismatch.
5. Both sides compute and show:

```
sas   = derive(K_psk, "offer-sas", offerId, SHA-512(hello blob), SHA-512(answer blob), N, L = 8)
value = big-endian integer of sas, mod 1000000, shown as six digits in two groups, e.g. "605 970"
```

The hello commits to `N` before the answer exists, and the answer is fixed before `N` is revealed,
so neither side can fit its value to the other's: a holder of the secret gets one try per offer,
not a search. Someone who relays the code, such as an app's own backend, and answers or reveals
in place of a real device produces other digits on one of the screens. The person sees them
differ before anything is sealed to that party, and the member sends nothing.

The server stores the four files in any order and does not check this order. The clients follow it,
and the argument above depends on it.

The person confirms on both devices. The member's confirmation protects the pool: no key is
sealed to a party the person did not see. The new device's confirmation protects the new device:
someone holding the QR who answers first, with a pool of their own, shows other digits, or none on
the real member, and the new device accepts nothing. Once the digits are confirmed, the new device
accepts a welcome only from the pool, member and signing key its answer named (`welcome.pool.id`,
`invitedBy.id` and `S`). The digits cover the answer, so `S` is the one the person confirmed. The
welcome carries the member's signature (below), so a holder of the QR who writes a welcome of its
own, even one that opens under the QR, cannot pass: it cannot sign with `S`. Once the welcome
opens, `acceptWelcome` also checks that the chain lists `S` as the active key of `invitedBy.id`.

In the package: `approveOffer` posts the answer and returns an `OfferApproval`;
`confirmationDigits(approval)` waits for the reveal and returns the digits; the app shows them
and calls `admitDevice(approval)` only when the person confirmed that both screens match. The
new device's `waitForWelcome(offer, onDigits: ...)` reports its digits as soon as it revealed;
the app shows them and asks the person whether the member shows the same. `acceptWelcome`
takes the digits the person confirmed and refuses a mismatch (`DigitsMismatchException`).
`joinPool(confirmDigits:)` and `addDevice(confirmDigits:)` run each side in one call.

### Welcome (member to new device)

After the person confirmed the digits, the member:

1. seals the welcome in two layers:

```json
{"v": 2, "app": "notes", "server": "https://sync.example.com",
 "pool": {"id": "POOLID", "protocol": 2, "keyword": "amber butterfly", "currentEpoch": 2},
 "epochs": [{"epoch": 2, "key": "b64u", "auth": "b64u", "naming": "b64u"}],
 "chain": {"seq": 7, "hash": "b64u"},
 "device": {"id": "<the new device's id>"},
 "invitedBy": {"id": "...", "name": "Alex's phone"}, "invitedAtMs": 0,
 "routes": [{"kind": "server", "origin": "https://sync.example.com"}]}
```

```
frame   = framePadded(json)
sig     = ML-DSA-87 sign(member's device key, "kodsync/2/offer-welcome-sig\n" || lp(app) || lp(offerId) || frame)
inner   = P2(sig || frame, n_eph.pub)
context = "kodsync/2/offer-welcome\n" || lp(app) || lp(offerId)
blob    = P3(derive(secret, "welcome", [context], 32), keyId = SHA-512(context)[0..32], inner)
```

   The inner layer lets only the new device's one-time key open the welcome. The outer layer
   lets only a holder of the QR's secret open it at all, so a party that lacks the QR cannot even
   re-seal one. The signature is the member's device key over the framed welcome, the signing key
   `S` the answer named. The joiner verifies it under `S` before it reads the welcome's fields. A
   welcome for a pool with a shared folder also carries a `folder` object.

   The layout is version 2 (`v`, in the welcome and in the answer). A joiner refuses any other
   version, so an answer or welcome from a 1.4 member fails with an error naming an older Kodsync,
   and a 1.4 joiner refuses a version 2 welcome. The pool's protocol stays 2: nothing already
   written changes meaning.

2. writes its add entry into its feed, which registers the new device as `invited`, and then
   writes the blob as the raw body of `PUT /v1/offers/{offerId}/welcome`. The blob is at most
   64 KiB. The member refuses to seal to a hello whose device id is already listed with other keys,
   and to a device whose protocol range does not include the pool's protocol. After the welcome is
   written, the member writes the new device's `_ks.member` record.

### Collecting the welcome

The welcome names the add entry (`chain.seq`, `chain.hash`), which is the chain head unless the
add commuted with another add at its seq (see [Forks](#forks)), and carries each epoch key with
its `auth`. A device the chain already admits, with the same keys, that offers again without a
pool (its keys never arrived) gets a welcome naming the chain head, and the member appends nothing.
The inner layer of that re-welcome is sealed to the box key the chain registers for the device, not to
the hello's ephemeral key: the hello carries only public keys, so only the device's own box key opens
it. The joiner tries its one-time key first, then its box key. The joiner reads the chain from genesis to that head, checks the hash, checks that the
inviter was active there under the signing key `S` the answer named, and that the add admitted its
own keys, then checks each epoch against the chain's rotate entries.

The new device reads `GET /v1/offers/{offerId}/welcome` until the file appears, opens the blob,
checks `device.id` is its own and `app` matches, recomputes the keyword from the naming key the
epochs share, and shows the result and the digits to the person. On acceptance, in this order:

1. starts a session in the new pool (`POST /v1/sessions`), which activates the device there;
2. leaves its old pool, if any: its remove entry goes into the old pool's feed. It deletes the old
   pool's files only when it was the last device and the person chose that;
3. stores the new pool's keys, then wipes its local app data and the library's sync state. Keys come
   first, so a crash after the wipe cannot leave the device active in the new pool with no keys;
4. pulls every record, then writes its own `_ks.member` record (refreshing name and versions).

A failure before 3 leaves the old keys and data in place.

### Safety rules both sides show

- The member shows: the new device's name and platform, whether it holds data, and which pool it
  is in now (`no pool`, or that pool's keyword). Joining always erases the new device's data.
- The new device shows: the keyword of the pool it is joining, who invited it, and, when it is in
  another pool now, that pool's keyword. It offers a backup first when it holds data.
- The keyword and the six confirmation digits must match on both screens. Matching keywords are
  the person's check that the right device joined the right pool; matching digits are the check
  that no one else answered the QR.
- The member that finds an offer already answered (an answer already present when it reads the
  offer, or a `409` on its own write) tells the person someone else used the offer, and to cancel
  on the new device.
- A device already in the member's pool is reported as such; nothing is sent.

## Sessions

Every signed request uses a fresh server challenge, so no clock has to agree.

```
POST /v1/challenges -> {"challenge": b64u(32 bytes), "expiresAt"}      (60 s, single use)
message   = utf8("kodsync/2/" + purpose + "\n") || lp(app)
            || utf8(challenge + "\n" + poolId + "\n" + deviceId + "\n" + origin)
purpose   = "session" | "create-pool"
origin    = "https://" + host [+ ":" + port], host lower case, port only when the URL names one
signature = b64u(P1(message)) by the device's key
```

- `origin` binds the signature to the server the device dialed. A server that relays another
  server's challenge gets a signature the real one refuses. A server with `KODSYNC_PUBLIC_ORIGIN`
  takes that origin alone, whatever `Host` the request carries. A server without it runs on a
  loopback address only (a development server) and takes `https://` and the request's `Host`. An
  `http` origin is never taken. A signature over the message without the origin is refused.

- `session` is signed with the device's own key and sent to `POST /v1/sessions`. A device that
  creates a pool on a server signs `create-pool` with its own key, over a challenge sent in the
  same `POST /v1/feed-pools` body. The key is the one the chain holds for the registering device:
  the creator's genesis key, or the key of the device's add entry. The genesis entry alone is
  public and proves nothing about who holds the key.
- An invited device activates on its first sign-in.
- A server has no route that deletes a pool on request. A pool is deleted by a `delete` chain entry
  from an active member, then the removal of its files by any member. The operator's admin route
  deletes a pool's row at once. The server purges a deleted pool 90 days after the day it applied the
  delete entry.
- A session token is 64 random bytes, `b64u`, valid one hour. The server stores its SHA-512 only.
  A device holds at most 8 live sessions; a sign-in past that ends its oldest. A removed device's
  sessions end when its removal is applied.
- A request from a device the server has removed answers `410 device_removed`, with the signed
  removal entry as `removal` (base64url). A client drops the pool only when that entry verifies
  against the chain it holds (`RemovalClaim`).
- Requests send `Authorization: Bearer <token>`.
- The recovery kit signs in as the reserved device `kodsyncRecoveryKitAAAA`, with the kit's sign
  key. It reads the pool. It writes files only under `recover/` and `clock/`, and deletes only
  under `clock/`. It writes no feed and no countersign, and no file under `recover/` once that
  folder holds 8192 files.

## Key rotation

Removing a device, and a rekey, make a rotation due. Any active member that holds the current epoch
key and the live kit, or a spent one, may rotate it; a device that removed another rotates right
after its removal. Two members that rotate at once fork, and the rules in [Forks](#forks) settle it.
A rotation writes a rotate entry and wraps for every active and invited device and for
`recovery`, into the rotating device's feed and under `wraps/`. Steps:

1. pull the feeds, so the device has every `_ks.member` record;
2. check every listed device against its member record (see Member records);
3. make `PK_{n+1}` and wrap it for every active and invited device and for `recovery`;
4. write the rotate entry and the wraps into its feed.

Every sync checks the listed devices against the verified chain, and the kit on the route against
the chain's kit entry, after it reads the library's records once. A mismatch stops the sync before
it pushes anything.

Members read the wraps for the epochs they lack from `wraps/`, verify `auth`, and keep the key.

## Old keys and re-sealing

A rotation does not rewrite stored records. A device re-seals the records it can open under the
current epoch. It then drops the epoch keys below the newest rotation that every active member has
seen, as their seen vectors in the feeds show (see [security.md](security.md#forward-secrecy)). It
never drops a key on another device's word alone, and keeps every key a member may still need.

A held epoch key from epoch 2 on is an orphan when the chain has no rotate that binds it to its epoch,
or binds it to another commitment. A rotate that loses its seq leaves one behind. The device seals
again each head it wrote that opens only under an orphan, under the current epoch, as one new
version that names that head alone as its parent; a record's other heads stay. The senior active member does the same for records
of removed authors, when it holds the orphan. An orphan is dropped once no record the device seals again
still opens only under it. So a record sealed under a losing key stays readable to every member.

## Versioning rules

- The pool has one protocol. Writers write it. A reader checks each record's version byte against it.
- A library supports one protocol, `kProtocolVersion` (2 in 1.6.1), which `kodsync.dart` exports.
  Its minimum is the same 2, so no older protocol is read yet.
- A device can join a pool only when the pool's protocol is inside its supported range. The member
  checks before it seals; the new device checks again before it wipes anything.
- Old records stay readable: a library that supports protocol `n` also reads every protocol
  from its minimum. A library drops an old protocol only in a major release, after the server has
  announced it.
- The server announces upgrades and retirements in `notices` (`GET /v1/meta`):
  `upgrade_available` when a newer protocol is recommended, `protocol_deprecated` with a `sunset`
  date. From the sunset day a file write to a pool on that protocol answers `426 protocol_retired`;
  reads go on, so devices can still upgrade the pool.
- Each device reports `client`, `library`, `protocolMin` and `protocolMax` on every session.
  The server keeps them and the versions the device joined with (`joinedProtocol`,
  `joinedLibrary`). Member records keep the same, sealed.
- Backups carry the protocol, library and client that made them, readable without the key.

## Backup container

For an app's own export before it leaves a pool, or at any time.

```
"KSBK" || u8(2) || u32(len(header)) || header || P3
header = UTF-8 JSON, readable without a key:
  {"format": 2, "protocol": 2, "library": "1.6.1", "app": "notes", "client": "notes/2.3.1",
   "schema": 7, "createdAtMs": 0, "pool": null | {"id", "keyword"}, "device": "<deviceId>"}
plain   = framePadded(u8(flags: bit 0 = deflated) || body)
context = every byte before the sealed part
P3      = P3(derive(key, "backup", [context], 32), keyId = SHA-512(context)[0..32], plain)
```

`key` is either 24 fresh BIP39 words made for the backup or a 64-byte key the app already holds.
For words, `key` is the 32 bytes of entropy `E`: the words are random and carry 256 bits, so no
stretching applies. A header or a prefix edited after sealing fails to open. A body inflates to at
most 256 MiB and a header is at most 64 KiB: seal refuses above them, so every backup that seals
opens.

## Transport

Every connection is TLS 1.3 through OpenSSL 3.5.0 or later, called through `dart:ffi`: HTTPS to
the server, the relay's WebSocket, WebDAV and peer sessions. The profile is fixed:

- TLS 1.3 only.
- Group: `MLKEM1024` only.
- Signature algorithm: `mldsa87` only.
- Cipher suite: `TLS_AES_256_GCM_SHA384` only.
- Session tickets, 0-RTT early data, renegotiation and compression are off.

The library refuses to start a session when libssl or libcrypto is older than 3.5.0, or when a
fresh libssl context does not accept `MLKEM1024` and `mldsa87`. It loads
them from `SyncConfig.openSslLibssl` and `openSslLibcrypto` when set. Without them, the directory
named by `KODSYNC_OPENSSL_DIR` is searched, and a relative value there is refused. Without
`SyncConfig` paths, the OpenSSL the build hook bundles is used when the app bundles one (4.1.1, one
combined file), and it wins over the variable. Otherwise the directory named by the variable is searched
for the platform's file name, and the process itself is used on iOS. With neither a bundled library nor
the variable, the library refuses to load (`OpenSslFailure`) and names what to set. No system searches
the loader path for a bare name, since a copy planted on one of those paths would load in its place.
A process loads one pair of libraries: a second, different pair is refused.

- Server connections verify the server's X.509 chain against `SyncConfig.trustAnchorsPem`, and
  WebDAV connections against the `trustAnchorsPem` their `WebDavStore` is built with. Both fall back
  to OpenSSL's default paths when none are given, and both check the host name. Plain `http` is refused,
  loopback included. The server itself speaks plain HTTP; `server/proxy` is the bundled TLS
  front end with this same profile (nginx with `ssl_protocols TLSv1.3`, `ssl_ecdh_curve MLKEM1024`,
  `SignatureAlgorithms mldsa87`, `Ciphersuites TLS_AES_256_GCM_SHA384`, tickets and early data off).
- Peer connections are mutual TLS with self-signed certificates, see Peer sessions.
- The relay is a WebSocket (RFC 6455) over this TLS to `/v1/relay/{token}`. The peer's own TLS
  session runs inside it, so the relay carries ciphertext (see Relay).
- Hole punching runs a TCP simultaneous open, then the peer TLS handshake on the punched socket.
- Handshake budgets: an outbound peer handshake ends within a total deadline. An inbound one must
  send its first flight within 1 second and finish, with the member or kit check, within 10
  seconds, before it takes a place in the queue of sessions served one at a time. An offer
  listener handshakes up to 8 connections at once under the same first-flight deadline.
- HTTP and WebSocket: a chunked body is held to the body cap as it arrives; 1xx interim answers are
  skipped; header limits count bytes. A WebSocket frame with RSV bits set, a continuation with no
  message open, or a new data frame inside a fragmented message ends the connection.

# HTTP API v1

The OpenAPI document (`server/openapi.yaml`, served at `/openapi.yaml`, Swagger UI at `/docs`, both only with `KODSYNC_API_DOCS=true`)
is the field-level reference. This section is the behaviour.

## Conventions

- JSON bodies, `camelCase` fields, UTF-8. Binary as `b64u`. File and offer routes take and return
  raw bytes.
- Errors: `{"error": {"code": "snake_case", "message": "English sentence", ...details}}`. The
  exception is an offer write that finds its name taken: `409` with no body.
- `GET /v1/meta` and `GET /healthz` need no token. Every other route needs a session, a signed
  request or an offer token, as its table row says.
- Requests run under a 30 second deadline. A request past it answers `408 request_timeout`.
- Bodies are read in full before the handler runs. Bodies over 1 MiB answer `413 body_too_large`.
  Pool files take up to 8 MiB (`413 file_too_large` above). Offer files take their own limits: 16 KiB
  for a hello or an answer, 1 KiB for a reveal and 64 KiB for a welcome.
- Rate limits answer `429 rate_limited` with `Retry-After` in seconds. Limits key IPv6 clients by
  their /64 and run before the request body is parsed. Failed admin logins are limited per address, per /48 for IPv6.
  Writes per device have a budget of their own. Offer file writes are 40 an hour per address (one
  pairing writes four), offer reads and deletes 120 a minute, and relay connects 60 a minute per
  site (IPv6 /48). A deployment of several processes on one Postgres
  database counts every limit across all of them; a single SQLite process counts in memory.
- Source shares. Live challenges and offers are counted per source (IPv4 address or IPv6 /48), so
  one source cannot take every slot. Each cap answers `503 server_busy`.
- Concurrency and body bytes in flight are capped as well. Past a cap the answer is `503 server_busy`
  with `Retry-After`.

## Entitlement gate on pool creation

Optional, per server. `KODSYNC_ENTITLEMENT_KEYS=app=key,app=key` lists one public key per
app, as base64url of the raw ML-DSA-87 public key, 2592 bytes with no prefix byte, from the
32-byte FIPS 204 seed `xi`. Unset: pool creation is refused with `403 pool_creation_closed`
unless `KODSYNC_OPEN_POOL_CREATION=true`, which opens it to anyone. Set: `POST /v1/feed-pools`
needs `entitlement` signed by the key of the pool's `app`; an app not listed cannot create pools.

The token is `b64u(P1)`, one segment:

- eContent is `"kodsync/2/entitlement\n" || payload`.
- `payload` is UTF-8 JSON `{"app", "aud", "poolId", "exp"}`, no other keys. `exp` is unix seconds.
  `aud` is the server's canonical origin, `scheme://host[:port]`, as `KODSYNC_PUBLIC_ORIGIN` sets it.
- The P1 is the profile above, signed by the app backend's key. Any ML-DSA-87 and CMS
  implementation makes one.
- The server checks the signature, then `app` and `poolId` equal the request's, then `aud` equals
  its own origin, then `exp > now`. A token minted for another server is refused.
  A token whose `exp` is more than 3600 seconds ahead is refused the same way.

The app's own backend mints it after checking the user's purchase. The client asks for it with the
pool id it is about to create. Binding to the pool id lets the token create at most one pool, with no
server ledger: a replay before `exp` answers `409 pool_exists`, and the sync server never sees who bought what. Checked before the challenge is spent.

## Error codes

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | A field is missing, malformed or out of range, or a file path is not under a known root. `field` names it. A recovery file whose bytes do not hash to its name is refused too. |
| 400 | `chain_invalid` | A chain entry does not parse, is of another type than its route takes, or its payload does not describe the request. |
| 401 | `token_invalid` | Unknown or expired session token. Sign a new challenge. Also a delete or hello with an offer token that is not the owner's, or one that is not 64 bytes of base64url. |
| 401 | `challenge_invalid` | Unknown, used or expired challenge. |
| 401 | `signature_invalid` | The signature does not verify. Also an unknown pool or device at sign-in, so sign-in does not reveal which ids exist. |
| 403 | `pool_mismatch` | The token belongs to another pool. |
| 403 | `entitlement_required` | This server gates pool creation and the entitlement token is missing or does not verify. One code for every failure. |
| 403 | `not_permitted` | The device may not make this change: a segment of a device the pool does not hold, a kit write outside `recover/` and `clock/`, a countersign written by the kit, a kit delete outside `clock/`, or a segment from a removed device. |
| 403 | `device_not_member` | `POST /v1/feed-pools` only: once its `entries` apply, the registering device is not a member with the keys it sent. |
| 403 | `pool_creation_closed` | No entitlement keys are set and `KODSYNC_OPEN_POOL_CREATION` is off. No token can help. |
| 404 | `pool_not_found` | No such pool. |
| 404 | `not_listening` | Relay only: a dial finds no listener on the token. |
| 404 | `kit_not_found` | No current kit package under that id. A retired kit id answers it too. |
| 404 | `not_found` | No route matches the path. A pool file that is not written yet also answers this, and so does an offer file while its offer is live. |
| 408 | `request_timeout` | The request did not finish in 30 seconds. Send it again. |
| 409 | `pool_exists` | The pool id is taken, now or by a deleted pool (ids are never reused). Make a new one. |
| 409 | `kit_exists` | A genesis or kit entry names a kit id that another pool holds. |
| 409 | `file_exists` | The path already holds a file. Read it and compare. |
| 409 | (no body) | An offer file of that name already exists. |
| 410 | `device_removed` | The device was removed from the pool. Has `removal`, the signed chain entry that removed it (base64url). A client forgets the pool only when that entry checks against its verified chain. Otherwise it keeps the pool and reports a server fault. |
| 410 | `pool_deleted` | A delete entry ended the pool. A file write answers this; reads, listings, sign-in and file deletes still work. |
| 410 | `offer_gone` | The offer is unknown, expired or ended. A write of a later offer file answers it when no hello is live. |
| 413 | `body_too_large` | A JSON body is over 1 MiB. |
| 413 | `file_too_large` | A pool file is over 8 MiB, or an offer file is over its size. |
| 413 | `listing_too_large` | A folder lists more than 16384 names, one level down. A listing names at most that many. |
| 426 | `protocol_unsupported` | The device's protocol range does not include the protocol the request needs. Update the app. |
| 426 | `protocol_retired` | The pool's protocol passed its sunset: the file write is refused. Upgrade the pool. |
| 429 | `rate_limited` | Retry after `Retry-After` seconds. |
| 500 | `internal` | The server failed. It logs the cause and says nothing about it here. Retry later. |
| 503 | `server_busy` | A cap is reached (live challenges, offers, pools, relay pairings, or request body bytes), or the server is at its concurrency limit. Retry after `Retry-After` seconds. |
| 503 | `unhealthy` | `GET /healthz` only: the database does not answer. |
| 507 | `quota_exceeded` | The pool's byte limit (`KODSYNC_POOL_BYTES`) would be passed by a file write. A write that applies no chain entry stops at three quarters of it. Has `limit`. An offer file past the offers' byte limit (`KODSYNC_MAX_OFFER_BYTES`, or the address's share of it) answers the same code, with the same `limit` field. |
| 507 | `recovery_folder_full` | The kit writes a file under `recover/` while it holds 8192 files, half of what a listing returns, so members can still list the folder and see a start to veto. A member writes one while it holds 16384. |
| 507 | `device_quota_exceeded` | A file write would take the writing device past half the pool's byte limit on `feeds/`, `wraps/`, `offers/`, `clock/`, `recover/` or `blobs/`. A member's removal of another device still in the pool is not refused. Has `limit`. |

## Shared shapes

`DeviceIn` (sent when a device is registered):
`{"id", "signPub", "boxPub", "platform", "client", "library", "protocolMin", "protocolMax"}`.
`signPub` and `boxPub` have the sizes above (2592 and 1568); the server refuses a `signPub`
or `boxPub` of another length or one that is not a valid key.
`platform`: 1 to 32 of `a-z0-9-`. `client`: 1 to 64 printable ASCII. `library`: 1 to 32 of
`0-9A-Za-z.+-`. `1 <= protocolMin <= protocolMax <= 65535`.

`Session`: `{"token", "expiresAt"}`.

## Rendezvous

Rendezvous holds presences only. It holds no pool data, files or keys. A device posts a sealed
presence under a topic that the client derives from the pool key, and the other devices read the
presences under the same topic. The server sees opaque bytes and cannot tell which pool or device
a post belongs to.


- `topic` is 32 bytes of base64url (43 characters, canonical). Other lengths answer `400`.
- `PUT /v1/rendezvous/{topic}` takes `{"presence"}`: 1 to 1024 sealed bytes, base64url.
  It answers `201 {"expiresAt", "observed", "observedPort"}`. The presence lives 120 seconds.
- A member presence is `u32(epoch) || P3` keyed by the epoch secret: the P3 is
  `P3(derive(PK_e, "peer-presence", [context], 32), keyId = SHA-512(context)[0..32], framePadded(JSON {"endpoints", "seq", "relay"?}))`
  with `context = "kodsync/2/presence\n" || lp(app) || lp(poolId) || lp(topic) || u32(epoch) || lp(deviceId)`.
  `relay` is the base64url relay token of the listener the device runs (see Relay below), 32 bytes,
  and is absent when the device runs none. A reader accepts only
  a presence whose epoch is its own current one, tries the active members' ids in the context, and drops
  what no member opens. Presences are not device-signed.
- A recovery presence lets a device that holds only the words find the members. Its topic is
  `derive(kitId, "recovery-topic", app, poolId, L = 32)`, so only a holder of the words or a member
  names it. Its body is `P3(derive(kitId, "peer-recovery-presence", [context], 32), keyId = SHA-512(context)[0..32], framePadded(JSON {"device", "endpoints", "kit"?}))`
  with `context = lp(app) || lp(poolId) || "kodsync/2/peer-recovery\n" || lp(topic)`. `kit` is
  `b64u` of the chain's current kit package, and every member carries it. The device id is in the
  body, because the kit holder has no chain yet. `kitId` is never used as a key directly: the KEK
  comes from HKDF.
- `GET /v1/rendezvous/{topic}` answers `200 {"presences": [{"presence", "expiresAt"}]}`, the live
  presences under the topic, oldest expiry first. A topic that holds nothing answers an empty list.
- Caps: 64 live presences per topic, 64 per site (IPv4 address, or IPv6 /48), 100000 on the server. Past
  one, the post answers `503 server_busy`. `PUT` allows 30 a minute per address and `GET` 60.
- `observed` is the address the request came from, as the server reads it: the last
  `X-Forwarded-For` entry behind a proxy with `KODSYNC_TRUST_PROXY` on a loopback or private
  connection, else the socket address. It
  is `null` only when no socket address is known.
  `observedPort` is the socket's source port, and `null` whenever `observed` came from a trusted
  proxy header, which carries no port.
- Expired presences are deleted by maintenance. A read never returns one.

### Relay

The client opens TLS 1.3 to the server (see Transport), then sends `GET /v1/relay/{token}?role=listen|dial` as a
WebSocket upgrade. `token` is 32 bytes of base64url,
and only pool members learn it: it sits inside the sealed presence. The route answers `404` unless
the server runs with `KODSYNC_PEERS=true`, and `/v1/meta` then carries `"relay": true`.

- A `listen` registers the token and waits up to 60 seconds for a `dial` on it. A second `listen` on
  a waiting token answers `409`. A listener that closes before a dialer comes is dropped, and a
  listener that sees its wait end opens another.
- A `dial` with no listener waiting answers `404`. Otherwise the server pairs the two sockets and
  copies binary frames both ways as they arrive, 260 KiB at most each. A text frame or a close ends the pairing.
- A pairing ends after 10 minutes, or once 64 MiB have passed in both directions together.
- Past 4 open relay sockets per site (IPv6: /48) the answer is `503 server_busy`. Past
  `KODSYNC_MAX_RELAY_PAIRINGS` pairings, a pairing is refused and both sockets close.
- A device listens on its relay token while it serves peers, and posts the token in each presence.
  A dialer tries a presence's direct endpoints first, each with a short connect timeout, then its
  relay token.

### Hole punch

After the handshake over a relayed pairing, both sides run one punch exchange. The messages travel inside the relayed TLS session.

1. Each side binds a source port in 49152 to 65535 and posts a presence from it over the TLS
   profile (a `PUT /v1/rendezvous/{topic}` with that source port). The answer's `observed` and `observedPort` are that
   port's endpoint. A port the system refuses to bind is replaced once. A side with no
   `observedPort` (a trusted proxy in front) sends nothing.
2. Each side sends its endpoint as a message: `host port`, an empty message for none, or `skip`
   from a side whose last punch failed less than an hour ago. It then
   reads the other's. Both must send before either reads, and both do. Either side's `skip` ends
   the exchange for both.
3. When both endpoints are known, each side connects (a TCP simultaneous open) from its bound port to the other's endpoint
   until one connect succeeds or 10 seconds pass. An endpoint whose host is not a routable unicast
   IP address (unspecified, loopback, link-local, multicast, or a name) is not connected to. When
   either endpoint fails this check, no punch runs and the relay session carries on. Each attempt waits up to 1 second, then 250 ms
   pass before the next.
4. The lower device id is the TLS client on the new socket. The session must name
   the same device as the relay session. The relay closes only after that handshake. Otherwise the
   relay session carries on.

The peer TLS session runs over the pairing, so the server sees only ciphertext and holds no key for it.

## Peer sessions

Peer pools connect over TCP or over the relay, one session per pair of devices. Every integer is
big-endian. `lp(x)` is `u16be(len) || x`. A frame is `u32be(len) || x`, with `len` at most 262144.
A length over the cap closes the session before its body is read. Each side reads a message with a
timeout of 20 seconds plus the time its bytes so far take at 16 KiB/s, and a body may take its own
time at that rate too. The timeout covers the whole message, not each chunk, so a peer that trickles
chunks is cut off. A connection lasts at most 10 minutes in all.

Each session is TLS 1.3 with the profile under Transport, and it is mutual: both sides present a
self-signed X.509 v3 certificate with an ML-DSA-87 key, built from the device's sign key seed. A
certificate lives ten years. TLS authenticates by pinning the certificate's public key, not by
a chain, and the CertificateVerify signature proves its holder.

- Member sessions. The dialer takes the member key it expects from its chain and refuses any
  other key. The listener admits the key of any active member of its chain, learns the peer's device
  id from that key, and refuses its own key and any key that is not an active member.
- Recovery sessions. A joiner with only the kit presents its kit key as its client certificate.
  Members admit only the pool's kit key, and only until the kit is spent. The joiner has no chain yet,
  so it accepts the member's key and checks it against the active members of the chain the snapshot
  carries, before it sends anything. A recovery session carries the feeds and the recover files, and
  nothing else.
- Wraps sessions. Once its complete is admitted, the recovered device dials a member as itself, with
  its device key. Members admit it as they admit any active member. It sends the one-byte request
  `0x00` in place of an endpoint, and the member answers with its `wraps/` files.
- Blob sessions. A member that lacks blob chunks dials another member as itself, as for a sync, and
  sends a blob fetch in place of its endpoint: `0x01 || u32be(n) || n * u32be(index) || blob id`, with
  `n` from 1 to 16 and each index below 1024. The member answers each chunk it holds with
  `0x01 || u32be(index) || sealed chunk`, then `0x02 || u32be(count)`, and closes the session. The
  fetching member opens each chunk with the key its reference carries before it keeps it. A fetch out
  of bounds, or an id that is not a blob id, closes the session.
- Offer sessions. The new device presents a fresh self-signed ML-DSA-87 certificate, and the SHA-384
  of its raw key is the QR's `f`. The member pins that key and presents no client certificate.
  CNSA 2.0's TLS profile forbids authentication by a pre-shared key alone, so the offer secret
  proves itself inside the session instead.

Offer proof. The member's first application bytes are 64 bytes: HMAC-SHA-512 keyed with the offer
secret, over 64 bytes of TLS exporter output for the label `kodsync offer proof` (no context). The
new device recomputes it and closes the session on a mismatch. Only a party that holds the offer
secret can produce it.

Frames: a message is one or more frames, `u32be(len) || flag || chunk`, where `len` counts `flag`
and `chunk`. `flag` is `0x00` for a chunk that is followed by more and `0x01` for the last chunk.
A chunk carries at most 196608 bytes. An empty message is one frame with `flag` `0x01`. The receiver
joins the chunks in order and refuses a message over 8 MiB (`kMaxFileBytes`) as its chunks
arrive. TLS gives integrity, ordering and replay protection, so a frame carries no counter.

First messages: each side sends its listen endpoint, as `host:port` text, or an empty message when it
serves none, and then the sync. The receiver keeps a non-empty endpoint as one of the sender's
endpoints once the session completes.

The pairing's frames are in [modes.md](modes.md).

Recovery answer. The member sends its snapshot frames, the feed files under `feeds/` and `recover/`,
each `0x02 || lp(path) || bytes`, then `0x03`. The joiner stages the snapshot in memory, at most 64 MiB
(`kPeerRecoveryBytesMax`) less what its `recover/` folder already holds, and writes nothing until the
staged chain extends the kit and the member's key is one of the active members of that chain. To
complete, it pushes its recover files (`0x02` frames under `recover/`, then `0x03`), which the member
acknowledges with `0x03`. The member applies them to its chain before it acknowledges.

Wraps answer. After a member session opens with the one-byte request `0x00`, the member sends the
`wraps/` files the same way, then `0x03`. A member whose chain does not yet admit the joiner refuses
the session at the handshake, so it sends none; the joiner tries another member or retries later.

## Peer segment exchange

Once a session is open, both sides exchange feed segments. Each message is a payload of the session.

1. Each side sends its seen vector: `{"v": 1, "seen": {deviceId: highestSeq}}`, with `-1` for a
   device it holds nothing of. At most 256 devices, and a vector over that closes the session.
2. Each side answers with the segments the other lacks. For each device, in seq order, it sends
   `0x01 || segment` for every seq above the other's seen value. A feed stops at the first segment
   it cannot send: over the frame cap, or over the sender's `filesPerSync` or `bytesPerSync`. A
   feed is never sent with a gap. The answer ends with `0x02 || u32be(count)`.
3. Epoch wraps. Each side sends `0x03 || u32be(epoch) || blob` for each epoch above the other's
   epoch, where `blob` is the wrap the sender holds in its folder copy, under the path
   `wrapPath(epoch, rotateAuthHash, recipient)`. The answer ends with `0x04 || u32be(count)`. An
   answer carries at most 256 wraps (`kPeerWrapsMax`), the next ones above the receiver's epoch, so a
   peer further behind catches up over the following syncs; a receiver closes a session that sends
   more. The
   receiver stores the blobs under those paths and opens them with the same verifier as the folder,
   after the segments have settled the chain. A device that missed a rotation so learns the new key.
   The seen vector carries `epoch`, so the sender knows which wraps to send.

The receiver reads the segments it holds and the ones it received through the folder read's own
checks: parsing (the magic, the version, and a device id of 22 canonical base64url characters), feed
verification, the chain rules, the refusals, and the archive. A segment that fails is refused and
reported, and it is never applied. One that does not parse is skipped, so it never stops the other
segments of an exchange.

## Routes

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | none | `200 ok`. `503 unhealthy` when the database does not answer. |
| `GET /v1/meta` | none | `{"server": "kodsync", "api": 1, "protocol": {"min", "max", "recommended"}, "notices"}`. `"relay": true` when peers are on. The version is not published here. |
| `POST /v1/challenges` | none | `201 {"challenge", "expiresAt"}`. Rate limited per address. |
| `POST /v1/feed-pools` | signed genesis entry, entitlement when gated | Creates a pool on this server. Body `{"poolId", "app", "protocol", "device": DeviceIn, "chain", "entries", "challenge", "signature", "entitlement"}`, where `entitlement` is needed only on a gated server. `challenge` and `signature` are a fresh challenge and the registering device's `create-pool` signature over it, checked against the key the chain holds for that device (`401 signature_invalid` otherwise; the challenge is spent only by a registration that succeeds). `chain` is the genesis entry, signed by its creator's own key; it names the recovery kit and carries its package. `entries` is optional: the chain entries after genesis, base64url, in seq order. The server applies them as it applies a segment's entries. Then the registering device must be a member with the keys it sent, else `403 device_not_member`. The genesis creator is a member from genesis. `201 {"session"}`. `409 pool_exists`. A device that adds this server as a route to a pool it already has sends the same call with that pool's genesis entry and the entries since. |
| `POST /v1/sessions` | signed `session` | Body `{"poolId", "deviceId", "challenge", "signature", "client", "library", "protocolMin", "protocolMax"}`. Activates an invited device and updates its versions. `200 {"session", "status", "poolProtocol"}`. An unknown pool or device answers `401 signature_invalid`, as a bad signature does. |
| `GET /v1/pools/{poolId}/files?dir=<path>` | token | `{"names": [...]}`: the names one level below `dir`, files and folders alike, each once and sorted. Charged to the device's read budget, and its names' bytes to the device's byte budget, before the names are read. |
| `GET /v1/pools/{poolId}/files/{path}` | token | The file's bytes as `application/octet-stream`, with `x-kodsync-written-ms`: the time the route stored the file. `404` when absent. Charged to the device's read budget. |
| `PUT /v1/pools/{poolId}/files/{path}` | token | Writes a file once. `201`. `409 file_exists` when the path holds a file. `413 file_too_large` above 8 MiB, or above 20 KB under `recover/`. `507 quota_exceeded` or `507 device_quota_exceeded`. `507 recovery_folder_full` for a kit write while `recover/` holds 8192 files, or a member's while it holds 16384. `410 pool_deleted` once a delete entry ended the pool. Feed segments are checked (see Feed files). |
| `DELETE /v1/pools/{poolId}/files/{path}` | token | Removes a file, or a folder with everything in it. `204`. Any member removes any file or folder, another device's feed included. The kit device removes only under `clock/`. |
| `GET /v1/kits/{kitId}` | none | `200 {"package"}`, the sealed kit package of the pool whose current kit has this id. `kitId` is 32 bytes of canonical base64url. `404 kit_not_found` for an unknown or retired id. Rate limited per address. |
| `PUT /v1/offers/{offerId}/hello` | owner token (`Authorization: Bearer`) | The raw sealed hello, at most 16 KiB. `201`. `409` with no body when a hello is already live under the id. `401 token_invalid` without a valid token. The offer lives 15 minutes. The first hello sets the owner token, so whoever holds the offer id, the QR holder included, can post it first. The joiner's digits, not this token, bind the pairing. |
| `PUT /v1/offers/{offerId}/answer` | none | The raw sealed answer, at most 16 KiB. Written once: `201`, then `409` with no body. `410 offer_gone` when no hello is live. |
| `PUT /v1/offers/{offerId}/reveal` | none | The raw sealed nonce, at most 1 KiB. Same rules as the answer. |
| `PUT /v1/offers/{offerId}/welcome` | none | The raw sealed welcome, at most 64 KiB. Same rules as the answer. |
| `GET /v1/offers/{offerId}/{name}` | none | `name` is `hello`, `answer`, `reveal` or `welcome`. Returns the file's bytes. `404 not_found` while the file is not written; `410 offer_gone` when the offer has ended. |
| `DELETE /v1/offers/{offerId}` | owner token | Removes the offer and its files. `204`, also for an offer already gone. A token that is not the hello's owner token answers `401 token_invalid`. Rate limited per address. |
| `PUT /v1/rendezvous/{topic}` | none, peers on | Posts a sealed presence. `201 {"expiresAt", "observed", "observedPort"}`. The presence lives 120 seconds. See Rendezvous. |
| `GET /v1/rendezvous/{topic}` | none, peers on | `200 {"presences"}`, the live presences under the topic. |
| `GET /v1/relay/{token}?role=listen\|dial` | WebSocket, peers on | Relay pairing. See Relay. |

These routes answer `404 not_found` unless peers are on: the rendezvous and relay routes.

### Feed files

- Paths start with one of six roots: `feeds`, `wraps`, `recover`, `offers`, `clock` or `blobs`.
  A path is at most 512 bytes and six levels deep. Each name is `a-z`, `A-Z`, `0-9`, `-`, `_` or
  `.`, does not end in `.` (so not `.` or `..` either), and its part before the first `.` is not a
  Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, in any case),
  so `NUL.txt` is refused too.
- A write to a path that holds a file answers `409 file_exists` before any other check, so a device
  that rekeyed can republish its old segments and see them held.
- A feed segment, `feeds/<deviceId>/<seq>.seg`, is accepted only when it names this pool, its app,
  the device in the path and the seq in its name, and its signature verifies under that device's
  current key. Any member may relay a segment. The server checks the signature, not the relayer.
- A blob chunk, `blobs/<blobId>/<index>.chunk`, must be one P3 envelope of exactly 4 MiB content;
  anything else is `400 invalid_request`.
- Any member deletes any file or folder, a feed or the whole `feeds` folder included, since
  deleting a pool removes every feed. The kit's device deletes only under `clock/`.
- Each file costs at least 1 KiB of the pool's byte quota, so empty files cannot fill the store.
- The chain entries inside an accepted segment are applied as in Enforcement. Device ids in their
  payloads must be 22 characters of canonical `b64u`, and must differ from every id the pool has
  held in more than case, or the entry changes nothing.
- A recovery writes two kit-signed entries as files: `recover/<hash>.start` and
  `recover/<hash>.complete`, where `<hash>` is the SHA-512 of the entry, base64url. The server applies
  both when they are written, and refuses a file whose bytes do not hash to its name. A member's
  countersign of a start is `recover/<startHash>.attest.<deviceId>.<sigHash>`, written by that member,
  where `<sigHash>` is the SHA-512 of the signature. Any other name under `recover/` is refused, and
  so is a path below `recover/` deeper than one name.
- Files under `wraps/`, `blobs/`, `clock/` and `offers/` take any member's write, subject only to the
  path rules, the write-once rule and the quota. Their names carry no writer. A name another member
  wrote first answers `409` until a member deletes that file, and any member may delete it.

`offerId` and `deviceId` are exactly 22 characters of canonical `b64u` (16 bytes). `poolId` is
exactly 16 Crockford symbols in canonical uppercase. Anything else is `400 invalid_request`.

## Admin API

Off unless `KODSYNC_ADMIN_TOKEN_FILE` names a file holding a token of at least 32 characters; then
`Authorization: Bearer <token>`. Off means `404`. `KODSYNC_ADMIN_ADDR` serves the admin routes on
their own listener, which the public listener then never serves.

| Route | Purpose |
| --- | --- |
| `GET /admin` | Dashboard page. Asks for the token, keeps it in the tab only. |
| `GET /admin/v1/stats` | Counts of pools and devices, by protocol, app and library, and the protocol range. |
| `GET /admin/v1/pools?app=&protocol=&inactiveDays=&limit=100&offset=0` | Pools, oldest activity first. |
| `GET /admin/v1/pools/{poolId}` | One pool with its devices: ids, status, platform, client, library, protocol range, join versions, days. No keys. |
| `DELETE /admin/v1/pools/{poolId}` | Deletes an abandoned pool. `204`. |

## What the server stores

| Data | Why | Kept until |
| --- | --- | --- |
| Pool id, app, protocol, created day, last write day, byte count, deletion day | Ordering, limits, versions, the admin view | The admin delete, or 90 days after the server applies a delete entry |
| Devices: id, public keys, status, client and library strings, protocol range, join versions, last-seen day, removal day | Sessions, rotation, version gates | Removal, then 90 days as `removed` so the device learns it was removed, and longer while its files stay |
| Removal entries: the signed remove entry for each removed device | Proof for `device_removed` | Pool deletion |
| Recovery kit: its public keys, its kit id and its sealed package | Letting a device with the words fetch its kit keys. The server cannot open it. | Replaced by a new kit, or pool deletion |
| Recovering devices: the keys from each recover-start | Admitting the device at recover-complete | The complete, or pool deletion |
| Pool files: feed segments, wraps, recovery files, clock probes and blob chunks, as members wrote them | Sync | Deletion by a member or the writer, or pool deletion |
| Offer files: hello, answer, reveal, welcome, SHA-512 of the owner token, source bucket, expiry | Pairing | Expiry, then the next sweep |
| Challenges and session token hashes | Sign-in | Expiry |
| Rendezvous presences: topic, sealed bytes, the source bucket of the address, expiry | Peer discovery | 120 seconds, then the next sweep |
| Rate-limit counters: a key and a count, in memory on SQLite. On Postgres, a `rate_windows` row per key, the key an HMAC of the address | Floods | Restart (SQLite), or the next sweep (Postgres) |

Never stored: people's names, keywords, words, private or epoch keys, record contents, and IP
addresses (a source bucket only).
