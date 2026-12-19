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
| Library | `kodsync` semver, `client` and `library` strings | 1.1.1 | every release. A library supports a closed range of protocols. |

## Terms

- **Pool**: the set of devices that share one copy of an app's data. Identified by a pool id. A
  device belongs to at most one pool per app. A person can have several pools.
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
| Hashes | SHA-512. SHA-384 only for the QR key fingerprint, which TLS pins. SHA-256 only inside the BIP39 checksum, which is not a security function. |
| Words | BIP39 English list, 24 words for 32 bytes of entropy |
| Transport | TLS 1.3, see [Transport](#transport) |
| Containers | CMS, see [CMS profiles](#cms-profiles) |

Design rules:

- Stored data depends on symmetric cryptography only. Records are sealed under 512-bit epoch
  secrets, and every wrap of an epoch key also mixes in a symmetric secret the recipient already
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
session and delete-pool proofs, epoch acks, entitlement tokens and feed segments.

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
coarse length class; the exact length stays hidden within it. Records, hellos, welcomes and
backups use the same framing.

Labels and contexts are frozen for protocol 2. Changing one makes existing data unreadable. The
HKDF labels are `naming`, `keyword`, `record`, `blob-chunk`, `epoch-auth`, `wrap`,
`recovery-auth`, `kit-kek`, `kit-id`, `kit-wrap`, `recovery-topic`, `offer-id`, `offer-hello`,
`offer-psk`, `offer-answer`, `offer-reveal`, `offer-sas`, `welcome`, `peer-offer-topic`, `peer-offer-blob`,
`peer-offer`, `peer-presence`, `peer-recovery-presence`, `rendezvous` and `backup`. The signed-message and
context prefixes are `kodsync/2/` followed by `chain\n`, `chain-rekey\n`, `epoch-ack\n`,
`recover-attest\n`, `entitlement\n`, `session\n`, `delete-pool\n`, `peer-offer\n`,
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
- Hosted pools: the server indexes the package of the chain's current kit under `kitId`. A
  recovering device calls the public `GET /v1/kits/{kitId}` and gets `{"package": b64u}`. A retired or unknown id
  answers `404 kit_not_found`. An id another pool holds is refused when the entry is stored
  (`409 kit_exists`).
- Folder pools: the package is read from the chain's kit entry.
- Peer pools: members post a recovery presence under the recovery topic, and each carries the
  package (see Rendezvous).
- Recovery: words, then `E`, then `kitId` and `kitKek`, then the package, then the kit keys, then
  the kit-signed recovery calls described under Membership chain. A wrong word or a package of
  another kit fails to open (`WrongRecoveryWordsException`).
- The server holds the kit's two public keys and the package. The kit is "recipient `recovery`" in
  every wrap.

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

`recipient` is the device id, or the literal `recovery`. The outer layer adds 188 to 200 bytes to
the inner one. The server checks only structure: an outer P3 under a 32-byte key identifier whose
content is a P2 of exactly 2011 bytes.

The chain is what keeps stored keys safe if every public-key algorithm falls. Device wraps exist
only for epochs after the first (rotations). A device that has been given every epoch from the
record floor up opens them in order. A device that receives its first epoch above the floor has no
`PK_{e-1}` to check against; it checks that `commitment_e` (below) equals the chain's commitment and stops
there (see Forward secrecy in [Security](security.md)). The kit's `W` comes from the kit's sign seed, which only the
words open; members learn `W` from the sealed `_ks.recovery` record so a rotation can wrap for the
kit. An outsider holds neither: to open any wrap it must already know a 512-bit epoch secret or the
256-bit words.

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
it controls.

## Membership chain

Every pool has one signed, hash-linked log of membership changes. The chain, not the server's
device list, says who is in the pool, who owns it and which keys each member holds. Entries
are built by the actor's key, carried in the request that makes the change, and checked by the
server and by every client.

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
- `actor` is a device id, or the literal `recovery` for entries signed by the recovery kit.
- An entry is about 5 KB (the P1 overhead plus the body), and the server refuses one over 20 KiB.
- The signed message binds the app and pool id, so an entry cannot be moved to another pool.

Types, with the payload each carries (`lp` fields, integers big-endian):

| Type | Number | Payload | Actor |
| --- | --- | --- | --- |
| genesis | 1 | `lp(deviceId) lp(signPub) lp(boxPub) lp(kitSignPub) lp(kitId) lp(kitPackage) lp(kitBoxPub) lp(kitWrapCommit)` | the creator, signing with its own key. |
| add | 2 | `lp(deviceId) lp(signPub) lp(boxPub)` | an active member approving an offer |
| remove | 3 | `lp(deviceId)` | the owner, or the device itself when it leaves |
| rotate | 4 | `u32(epoch) || SHA-512(u32(epoch) \|\| PK_epoch \|\| auth_epoch)` | the owner, or the device that made the pool due |
| kit | 5 | `lp(signPub) lp(kitId) lp(kitPackage) lp(boxPub) lp(wrapCommit)`: the new kit's public keys, id and package, and the commitment to its wrap key | the owner |
| owner | 6 | `lp(deviceId)`: the new owner | the owner |
| recover-start | 7 | `lp(deviceId) lp(signPub) lp(boxPub)` | `recovery` |
| recover-cancel | 8 | `lp(deviceId)` | any active member |
| recover-complete | 9 | `lp(deviceId) lp(attester) lp(attestSig)`. Hosted pools write both countersign fields empty | `recovery` |
| rekey | 10 | `lp(signPub) lp(boxPub) u64(fromSeq) lp(newSignature)` | the device, with its old key on the entry |
| upgrade | 11 | `u32(protocol)`: the protocol the pool moves to | the owner; refused by every build of this release |
| delete | 12 | empty: the entry itself deletes the pool | the owner; nothing extends a deleted chain |

- `kitId` is 32 bytes. `kitPackage` is 366 bytes. `kitWrapCommit` and `wrapCommit` are
  `SHA-512("kodsync/2/kit-wrap" || W)`, 64 bytes. The server stores the commitment and never sees
  `W`. A device checks the wrap key in its sealed `_ks.recovery` record against the chain's
  commitment before it wraps anything with that key, and refuses a mismatch.
- The genesis entry is signed by the creator's own key, and the kit keys in it are the kit's
  public keys at creation. The creator is the first owner.
- A rekey's `newSignature` is `lp(P1)`, not base64. The new signing key signs
  `"kodsync/2/chain-rekey\n" || lp(app) || lp(poolId) || u64(seq) || prev || lp(actor) || lp(signPub || boxPub) || u64(fromSeq)`.
  The new key signs its position, so the signature cannot move to another entry. `fromSeq` is the
  first feed segment the new key signs (folder pools; hosted pools write 0). Feed segments from the
  superseded key at or after `fromSeq` are refused (`docs/modes.md`). The old key
  signs the whole entry, including that signature.
- A rotate's commitment is `SHA-512(u32(epoch) || PK_epoch || auth_epoch)`, binding the epoch key and its auth. See [Wraps](#wraps-an-epoch-key-sealed-to-one-recipient).
  Its `prev` is the `chainHead` that tag binds to.
- A recover-complete's countersign is a P1 by an active member over
  `"kodsync/2/recover-attest\n" || lp(app) || lp(poolId) || lp(deviceId) || SHA-512(recover-start entry)`,
  so it cannot move to another recovery of the same device.

### Enforcement

The server checks each entry before it stores it, in the same transaction as the change the entry
makes. A refused entry stores nothing. The server checks that:

- the entry parses to the layout above and is the type its route takes (`400 chain_invalid`);
- `seq` is the head's `seq` plus one, and `prev` is the head's hash (`409 chain_conflict`, with the
  head);
- the actor is the calling device, or `recovery` on the kit route, and a removed device is refused
  (`410 device_removed`);
- the actor's key verifies the signature (`401 signature_invalid`);
- the actor may make this change (`403 not_permitted`).
- an add or a recover start names a device id the chain has not admitted (`400 chain_invalid`): an
  id that a genesis, an add or a completed recovery named stays refused after its removal, and an
  add also refuses a case variant of a known id. A cancelled recovery does not admit its id.
- a genesis or kit entry carries a 32-byte `kitId` and a 366-byte `kitPackage`, and the kit id is
  not another pool's (`409 kit_exists`).

Who may sign each type:

- `add`, `rotate`: any active device.
- `remove`: the owner removes any device; any device removes itself. The owner may leave only when
  no other active or invited device remains (`409 owner_transfer_first`).
- `kit`: the owner, spent or not. The entry that replaces the kit ends the spent state.
- `owner`: the owner, to another active device (`409 owner_target_invalid` otherwise).
- `rekey`: the device itself.
- `upgrade`: parsed, then refused by chain rules while no protocol above this build's exists. A
  device never applies one, so a build that cannot follow a protocol refuses its entry.
- `recover-start`: the recovery kit. No recovery is open, the kit is not spent, and the device is
  not active. A recover-cancel or a recover-complete spends the kit until a kit entry replaces it,
  so words that recovered once do not recover again.
- `recover-cancel`: an active member, naming the device of the open recovery. The recovery closes,
  the device is refused, and the kit is due for replacement.
- `recover-complete`: the recovery kit, naming the device of the open recovery. Both countersign
  fields are empty (`400 chain_invalid` otherwise); a hosted wait is the server's alone. The server
  also refuses the entry until the wait has passed by its own clock (`409 recovery_waiting`, with
  `completesAt`).

A recovery is one at a time per pool. Its device has no device row, session or wrap until its
recover-complete is accepted. The wait runs from the server's receipt time for the recover-start,
kept with the entry, so it is the server's clock that counts. Clients enforce a minimum of their own, 72 hours by default: a member's library and the recovering device refuse a recover-complete whose receipt time is less than that after the recover-start's, so a server with a shorter wait cannot finish a recovery early in a pool whose clients keep the default. The server takes `KODSYNC_RECOVERY_WAIT_HOURS`
(72 by default; 0 completes at once and is for test servers only).

The server's projections (devices, the kit's keys and package, the current epoch, the owner) change in the same
transaction as their entry.

### Reading the chain

`GET /v1/pools/{poolId}/chain/head` is public and returns `{"seq", "hash"}` of the newest entry.
`GET /v1/pools/{poolId}/chain?after=<seq>&limit=<n>` is for members. It returns one page,
`{"entries": [{"seq", "entry", "receivedAt"}], "head", "more"}`: the entries above `after` (exclusive; absent means
from genesis), at most `limit` of them (1 to 50, default 20), and whether entries follow. A client
that needs the whole chain reads pages, each from the last `seq` returned, until `more` is false.

### Owner

The creator is the first owner. Only the owner removes another device, replaces the kit or deletes
the pool. The owner hands the role on with an owner entry naming a new owner, an active device other
than itself. A completed kit recovery makes the recovered device the owner: the kit proves it, and the lost
device may have been the owner.

## Member records

Each member is described by a sealed record in the reserved collection `_ks.member`, local id =
the device id. Only a holder of a pool key can write one, so the server cannot add a member that
devices will trust. Body (JSON, UTF-8):

```json
{"name": "Pixel Watch", "client": "notes/2.3.1", "library": "1.1.1", "protocols": [2, 2]}
```

- The pool creator writes its own at creation. The approving member writes the new device's after
  it posts the welcome. A device joining by recovery writes its own. The device id is the record's
  id, and the keys are read from the chain, not the record.
- `protocols` is `[min, max]`: the protocol range the device speaks. Every client publishes it,
  and a status view shows it for each member.
- A device rewrites its own record when its name, `client`, `library` or `protocols` change.
- A device that replaces its keys (`rotateDeviceKeys`) posts a rekey chain entry and then switches
  its keys on the server. It writes no member record for the switch.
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

## Record envelope

The server stores each record as opaque bytes under an opaque id.

```
recordId = b64u(HMAC-SHA-512(NK, lp(collection) || lp(localId))[0..16])     (22 characters)

prefix (78 bytes) = u8(version = 2) || u8(flags) || u32(epoch) || u64(writer chain seq)
         || writer chain hash (64)
flags: bit 0 = body is raw DEFLATE (RFC 1951); bit 1 = tombstone; bit 2 = high sensitivity
(sealed with power-of-two padding, kept on re-seal); other bits must be 0
plain  = lp(collection) || lp(localId) || u64(modifiedMs) || lp(writerDeviceId)
         || u16(schema) || u32(len(body)) || body, then framePadded
context = lp(app) || lp(poolId) || lp(recordId) || prefix
data   = prefix || P3(derive(RK_epoch, "record", [context], 32), keyId = SHA-512(context)[0..32], plain)
                                                                (overhead 78 + 188 to 200 bytes)
```

The prefix is in clear and part of the context, so editing it fails to open. The CEK and nonce
are inside the sealed part.

The writer head is the membership chain head the writer had verified when it sealed the record: the
sequence and the SHA-512 hash of that entry. A re-seal keeps the head of the original writer. A
reader checks the head against its own chain (see `docs/security.md`, Fork detection).

- `collection`: 1 to 64 of `a-z`, `0-9`, `.`, `_`, `-`. Names starting with `_ks.` belong to the
  library.
- `localId`: 1 to 128 bytes of UTF-8, the app's own id.
- `modifiedMs`: when the app made the change. The default conflict rule compares it, then
  `writerDeviceId`.
- `schema`: the app's own payload version, passed through untouched, so an app can migrate its own
  formats.
- Compression: the writer deflates the body and sets bit 0 only when that makes it smaller. A
  reader refuses to inflate past 8 MiB.
- High sensitivity: bit 2 is set when the record was sealed as `high`. A re-seal reads it from the
  old envelope and keeps the power-of-two class, so a rotation does not lower the padding.
- Tombstone: bit 1 set and an empty body. It is still sealed, so the server cannot fake a delete.
- Padding: `plain` is framed and padded to its bucket (see Padding). A padded `plain` never
  exceeds 261866 bytes (the record limit less the 78-byte prefix and the 200-byte seal bound), so padding never makes a
  record the server refuses. A row whose `plain` does not fit is not sent at all: the client
  reports it as oversized and syncs the rest. Readers ignore padding.
- The server refuses a write whose version byte is not the pool's protocol, whose flags set
  undefined bits (bits 0 to 2 are defined), or whose tombstone bit disagrees with `deleted` (`400 invalid_request`, field
  `records[i].data`).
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

### Server

- Chunks are opaque bytes under the pool and the blob id. They count toward the pool's byte quota
  with the records, and they go with the pool.
- A chunk write replaces the chunk at that number. Only growth counts against the quota, so a
  retried upload is harmless.
- Every chunk route needs a session of the pool, the device's protocol range, and a well-formed
  blob id. A chunk write also needs the `Kodsync-Protocol` header equal to the pool's protocol.
- The chunk number is a canonical decimal from 0 to 1023.
- Deleting a blob is idempotent and frees its bytes.

### Upload and download

- A client uploads a blob by listing the chunks the server holds and sending only the missing
  ones, so an interrupted upload resumes with the same blob id and key. A round that fails on a
  dropped connection or a server error is tried again, up to three rounds.
- A streamed upload is read once and is not resumed.

## Offers: adding a device

The new device shows the offer as a QR. A member scans it and pulls the new device in. There is
no typed code.

### Offer secret

- `secret`: 32 random bytes, carried in the QR only, as `b64u`.
- `offerId = b64u(derive(secret, "offer-id", app, L = 16))` (22 characters).
- `K_hello = derive(secret, "offer-hello", app)`; `K_psk = derive(secret, "offer-psk", app)`
  (64 bytes each).
- QR text: `kodsync:offer?v=3&app=<app>&s=<b64u secret>` and, when the new device uses a server
  other than the app's default, `&server=<percent-encoded origin>`.
- A new device that listens for a direct offer session adds `&f=<b64u SHA-384 of the new device's
  raw ML-DSA-87 public key, 48 bytes>` and `&e=<host:port>` for each address it listens on: at most
  8, each at most 256 bytes, percent-encoded. A device with no address it can listen on has neither. `f` is present exactly when `e` is present. Every key but `e` appears at most once; a repeated one refuses the code. A code of another version is refused. See [modes.md](modes.md#peer-pools-and-pairing).
- A peer offer's rendezvous blob: topic `derive(secret, "peer-offer-topic", app, 32)`, posted with
  `PUT /v1/rendezvous/{topic}` as one presence. The presence is
  `sealSym(K_blob, "peer-offer", context, framePadded(JSON {"endpoints": ["host:port", ...]}))` with
  `K_blob = derive(secret, "peer-offer-blob", app)` and `context = "kodsync/2/peer-offer\n" || lp(topic)`.
  The new device re-posts it every 60 seconds until the offer ends. A member opens the presences under
  its topic with `K_blob` and drops the rest. The server sees a 32-byte topic and about 400 bytes.
- One offer goes out on every route the new device has: posted on the server (below), served on
  its direct listener, and written into the shared folders it reaches. The same sealed hello goes
  on each, so the digits are the same whatever the route. The first answer on any route fixes the
  route; the new device then withdraws the offer from the others. A hosted pool's member answers on
  the server only, so the server's rules below hold for every hosted join.
- The server keeps the offer 10 minutes; the direct and folder routes, 15. It is used once. A new
  one is made every time the screen opens.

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
Sent with `PUT /v1/offers/{offerId}`, with the owner token as the bearer token. The server keeps
its SHA-512. Only the owner token cancels the offer or collects its welcome, so someone who sees
the QR can read the hello but cannot cancel the offer or take the welcome away. A device whose
hello keys are not the sizes above is refused before anything is sealed to it. The hello is at most 16 KiB.

The hello also carries `"commit"`, a 64-byte value: `commit = b64u(SHA-512("kodsync/2/offer-commit" || N))`,
where `N` is a fresh random 32-byte nonce that the new device keeps and does not send yet. It is
revealed after the welcome (see Confirmation digits).

### Answer, reveal and digits (before any key)

No key leaves the member until the person has compared the digits on both screens:

1. The hello carries `commit` (above).
2. The member reads the hello, shows the person who is asking (see Safety rules), checks
   compatibility (the pool's protocol must be inside the new device's `protocols`), and on
   approval posts its answer with `PUT /v1/pools/{poolId}/offers/{offerId}/answer`: body
   `{"answer": b64u(P3(derive(K_psk, "offer-answer", [context], 32), keyId = SHA-512(context)[0..32], A))}`
   with `context = "kodsync/2/offer-answer" || lp(app) || lp(offerId)`, at most 1024 bytes. `A` is
   the padded JSON frame `{"nonce": b64u(M), "pool": poolId, "member": deviceId}`: `M` 32 fresh
   random bytes, and the pool and member that will post the welcome. One answer per offer; a
   different one, from any pool, is `409 offer_taken`, and the same bytes again from the same pool
   are accepted, so a lost response can be retried. A pool of another app is `409 app_mismatch`.
3. The new device polls `GET /v1/offers/{offerId}`, which returns `answer` once set, opens it under
   `K_psk`, and posts its reveal with `PUT /v1/offers/{offerId}/reveal` and the owner token. Body
   `{"reveal": b64u(P3(derive(K_psk, "offer-reveal", [context], 32), keyId = SHA-512(context)[0..32], N))}` with
   `context = "kodsync/2/offer-reveal" || lp(app) || lp(offerId)`, at most 1024 bytes. It is
   allowed once, only after an answer and before any welcome, and only with the owner token;
   otherwise `404 offer_gone`. The same bytes again are accepted, so a lost response can be
   retried.
4. The member polls `GET /v1/offers/{offerId}` until `reveal` is set, opens it under `K_psk`, and
   checks that SHA-512 of `"kodsync/2/offer-commit" || N` equals the hello's `commit` (it refuses on
   a mismatch).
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

The person confirms on both devices. The member's confirmation protects the pool: no key is
sealed to a party the person did not see. The new device's confirmation protects the new
device: someone holding the QR who answers first, with a pool of their own, shows other digits,
or none on the real member, and the new device accepts nothing. Once the digits are confirmed,
the new device accepts a welcome only from the pool and member its answer named
(`welcome.pool.id` and `invitedBy.id`), so a holder of the QR cannot post a welcome in place of
the member that answered.

In the package: `approveOffer` posts the answer and returns an `OfferApproval`;
`confirmationDigits(approval)` waits for the reveal and returns the digits; the app shows them
and calls `admitDevice(approval)` only when the person confirmed that both screens match. The
new device's `waitForWelcome(offer, onDigits: ...)` reports its digits as soon as it revealed;
the app shows them and asks the person whether the member shows the same. `acceptWelcome`
takes the digits the person confirmed and refuses a mismatch (`DigitsMismatchException`).
`joinPool(confirmDigits:)` and `addDevice(confirmDigits:)` run each side in one call. The new
device names no mode; the welcome says the pool's: no `folder` for a hosted pool, `folder` with
the shared folder's descriptor for a folder pool, and an empty `folder` with `"peer": true` for a
peer pool. A welcome is refused when its kind does not fit the route it came on: the server
carries only hosted pools, a shared folder only a folder pool.

### Welcome (member to new device)

After the person confirmed the digits, the member:

1. seals the welcome in two layers:

```json
{"v": 1, "app": "notes", "server": "https://sync.example.com",
 "pool": {"id": "POOLID", "protocol": 2, "keyword": "amber butterfly", "currentEpoch": 2},
 "epochs": [{"epoch": 2, "key": "b64u", "auth": "b64u", "naming": "b64u"}],
 "chain": {"seq": 7, "hash": "b64u"},
 "device": {"id": "<the new device's id>"},
 "invitedBy": {"id": "...", "name": "Alex's phone"}, "invitedAtMs": 0}
```

```
inner   = P2(framePadded(json), n_eph.pub)
context = "kodsync/2/offer-welcome\n" || lp(app) || lp(offerId)
blob    = P3(derive(secret, "welcome", [context], 32), keyId = SHA-512(context)[0..32], inner)
```

   The inner layer lets only the new device's one-time key open the welcome. The outer layer
   lets only a holder of the QR's secret open it at all, so a party that lacks the QR cannot even
   re-seal one. A folder pool's welcome also carries a `folder` object.

2. posts it with `PUT /v1/pools/{poolId}/offers/{offerId}`, with its add entry, which also registers the new device
   as `invited`. The server takes it only from the pool that answered, after the reveal
   (`409 offer_unconfirmed` before that). The welcome is at most 64 KiB. The body names the newest epoch sealed in; a `409 epoch_conflict` means another
   member rotated meanwhile, so the member fetches the new wrap and seals again. Without this the
   new device would hold no wrap for the current epoch and no way to get one. Before sealing, the
   member refuses a hello whose device id is already listed with other keys.
   After the post succeeds, the member writes the new device's `_ks.member` record. The server
   checks the pool's protocol against the device's range when the welcome is posted
   (`409 protocol_mismatch`).

### Collecting the welcome

The welcome names the add entry (`chain.seq`, `chain.hash`), which is the chain head unless the
add commuted with another add at its seq (modes.md, fork rule 5), and carries each epoch key with
its `auth`. The joiner reads the chain from genesis to that head, checks the hash, checks that the
inviter was active there and that the add admitted its own keys, then checks each epoch against
the chain's rotate entries. The offer row stays after the welcome is collected (state `collected`)
until it expires. `GET /v1/offers/{offerId}` returns `state` (`waiting`, `welcomed`, `collected`),
`answer` and `reveal` (each null until posted).

The new device polls `GET /v1/offers/{offerId}/welcome` with its owner token, opens the blob, checks `device.id` is its
own and `app` matches, recomputes the keyword from the naming key the epochs share, and shows the result and the digits to the person.
On acceptance, in this order:

1. starts a session in the new pool (`POST /v1/sessions`), which activates the device there;
2. leaves its old pool, if any (a remove entry on `DELETE /v1/pools/{old}/devices/{self}`), deleting the old pool
   from the server only when it was the last device and the person chose that;
3. stores the new pool's keys, then wipes its local app data and the library's sync state. Keys come first, so a
   crash after the wipe cannot leave the device active in the new pool with no keys;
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
- The member that finds an offer already answered (`409 offer_taken`, or an `answer` already set
  when it reads the offer) tells the person someone else used the offer, and to cancel on the new
  device.
- A device already in the member's pool is reported as such; nothing is sent.

## Sessions

Every signed request uses a fresh server challenge, so no clock has to agree.

```
POST /v1/challenges -> {"challenge": b64u(32 bytes), "expiresAt"}      (60 s, single use)
message   = utf8("kodsync/2/" + purpose + "\n") || lp(app) || utf8(challenge + "\n" + poolId + "\n" + deviceId)
purpose   = "session" | "delete-pool"
signature = b64u(P1(message)) by the device's key
```

- `session` is signed with the device's own key.
- Deleting a pool needs a fresh signature on top of the session token, by the caller's own key:
  `delete-pool` names the caller. Every other change to membership, keys or the kit is a chain
  entry signed by its actor, so a leaked token alone cannot make one.
- A device replaces its own keys (a suspected leak) with a rekey entry on
  `POST /v1/pools/{poolId}/devices/{deviceId}/keys` (see Membership chain). The server swaps the
  keys and sets `rotationDue` while other devices remain, since the old keys may have leaked. A
device may rekey 8 times a day (`429 rate_limited` past it). The rekey entry is not counted toward
`KODSYNC_POOL_BYTES`; past 16 unacknowledged epochs a rekey answers `409 rotation_pending`.
  The device keeps the new seeds as pending until the switch is confirmed; if
  it dies in between, the next sign-in that the old key fails is retried with the new one.
- A session token is 64 random bytes, `b64u`, valid one hour. The server stores its SHA-512 only.
  A device holds at most 8 live sessions; a sign-in past that ends its oldest. A rekey ends the
  device's other sessions and their live streams; the session that rekeyed stays, and the other
  sessions sign in again with the new keys.
  Requests send `Authorization: Bearer <token>`.

## Live changes

```
GET /v1/pools/{poolId}/events        Authorization: Bearer <token>, Accept: text/event-stream
-> 200 text/event-stream
```

A server-sent event stream that tells a device something in its pool changed. Each event's
`data` is JSON with a counter and nothing else: no records, keys, names or sealed bytes.

- `{"seq": n}` after a record write commits in the pool. `n` is the pool's latest seq.
- `{"chain": n}` after a membership entry commits (a join, a removal, a rotation, a recovery
  kit change). `n` is the entry's chain seq.
- `{"resync": true}` when the server dropped notices for a slow stream. Sync as for any event.
- A comment line (`: `) every 25 seconds, so idle connections stay open.

The notices are sent after the write commits, so a device that reads on a notice sees the write.
A notice reveals only that a write or a membership entry committed, which a pull or the chain
route reveals to the same session anyway, so the stream needs no signature and no keys. The
stream ends when the device is removed, the pool is deleted or the session expires (one hour).
A device that reconnects after a gap must sync, because the server keeps no history of notices.

Refusals: `401 token_invalid` (no session), `403 pool_mismatch` (a session of another pool),
`410 device_removed`, `426 protocol_unsupported`, and `503 server_busy` past
`KODSYNC_MAX_STREAMS_PER_DEVICE` open streams for one device, `KODSYNC_MAX_STREAMS_PER_POOL` for
one pool, `KODSYNC_MAX_STREAMS_PER_ADDRESS` for one source, or `KODSYNC_MAX_STREAMS` in all.
A refused stream costs the device nothing but the retry, so a client that cannot hold a stream
should poll the pull route instead. The stream caps count the streams of one server process. A
deployment of several processes on one Postgres database admits the caps' worth per process.

## Key rotation

Removing a device (or an invite expiring), and a rekey, sets `rotationDue` on the pool. A rotation
answers `409 rotation_not_due` unless the pool is due.
Only the owner may rotate, and the device that set `rotationDue` too: the pool info names it in
`rotationDueBy` (null when only the owner may rotate). Any other member gets `403 not_permitted`.
A device that removed itself sets no `rotationDueBy`: rotation then waits for the owner.

A rekey past 16 epochs beyond the record floor answers `409 rotation_pending` until every active
device acknowledges the current epoch, which raises the floor and deletes the older wraps. A removal
raises the floor the same way when the devices that remain have all acknowledged the current epoch.
No rotation is refused by the backlog or by `KODSYNC_POOL_BYTES`, so the rotation that revokes a
removed device always lands.

Hosted pools: an active chain device the server does not list as active, whose add entry the server received
more than 15 minutes ago, is lapsed. The owner removes it with a signed remove entry, and the server accepts that
remove after its sweep has deleted the invite. Until then readers skip it in the epoch-ack check.

Folder and peer pools: a device whose add entry was received more than 15 minutes ago and that
has written no segment is lapsed. Readers leave it out of the epoch-ack and silent-member checks.
The owner writes a signed remove entry for it on its next sync, and that removal rotates the epoch
as any removal does. The remover runs these
steps in the same call when it holds the current key and the kit; otherwise the next member that
syncs runs them:

1. pulls records, so it has every `_ks.member` record;
2. checks every listed device against its member record (see Member records);
3. makes `PK_{n+1}`, wraps it for every active and invited device and for `recovery`;
4. posts `POST /v1/pools/{poolId}/epochs` with a rotate entry and the recovery `boxPub` its wrap is sealed to. A
   `409 epoch_conflict` means another member rotated first: it fetches its wrap instead. A
   `409 recovery_changed` means a new kit was made since step 2: it tries again next sync.

Every sync, not only a rotating one, checks the listed devices against the verified chain and the
server's kit against the chain's kit entry (after reading the library's records once). A
mismatch stops the sync before it pushes anything.

Members fetch wraps for epochs they lack with `GET /v1/pools/{poolId}/wraps?after=<epoch>`,
verify `auth`, and keep the key.

## Forward secrecy: re-seal, acknowledge, drop

A rotation does not touch stored records. After it, each device runs a re-seal pass:

1. It reads the pool's records in pages, from its own position in the pass (`after`, up to four pages
   a sync). A record sealed under an older epoch that the device can open is re-sealed under the
   current epoch: the same collection, local id, body, `modifiedMs`, schema and writer, and so the
   same `BlobRef`s. It is written with `baseRev` equal to the revision read, so a concurrent edit
   makes a conflict and the record is left for the next pass. A record with a local edit waiting is
   left for that edit's push, which seals it under the current epoch.
2. When the pass reaches the end with nothing left, the device posts its acknowledgement,
   `POST /v1/pools/{poolId}/epochs/{epoch}/ack` with `{"signature"}`. The signature is `b64u(P1)` by the
   device's chain key over `utf8("kodsync/2/epoch-ack\n") || lp(app) || lp(poolId) || lp(deviceId) || u32(epoch)`.
   The server verifies it and keeps it. A pass that met a conflict or a waiting edit starts over on
   the next sync, and it posts no ack.
3. It drops the keys below an epoch `e` only when all of these hold: `recordFloor` in pool info is at
   least `e`; its own ack for an epoch at least `e` was posted after its own completed pass; and
   `GET /v1/pools/{poolId}/epoch-acks` holds, for every device the verified chain lists as active, an
   ack for an epoch at least `e` whose signature verifies against that device's chain key. A floor
   these do not prove is ignored, and the client reports it as a server warning (`recordFloor`). The
   keys stay until a later sync proves the floor.

When every active device has acknowledged the current epoch, the server raises the record floor to
that epoch, starts the grace period (`KODSYNC_EPOCH_GRACE_HOURS`, 168 by default), and deletes every
wrap for an older epoch, the recovery kit's included. From the end of the grace period it refuses a
record write whose envelope epoch is below the floor (`409 epoch_retired`, with `recordFloor`).

A recovery kit is made for every epoch from the record floor up (`PUT /v1/pools/{poolId}/recovery`
takes one wrap per epoch in that range). A device keeps the keys it needs for that until the floor
passes them, so a kit can be made at any time.

The pool info reports `recordFloor` and `recordHead`, the newest record seq the server holds. Neither
is signed; `recordFloor` is trusted only as step 3 describes. A device refuses a server answer below the highest epoch it has verified. A record head
that disagrees with the records it has seen is reported, not refused (see Withholding in
[Security](security.md)).

## Versioning rules

- The pool has one protocol. Writers write it. The server refuses a record write whose
  `Kodsync-Protocol` header differs (`409 protocol_mismatch`).
- A library supports one protocol, `kProtocolVersion` (2 in 1.1.0), which `kodsync.dart` exports.
  Its minimum is the same 2, so no older protocol is read yet.
- A device can join a pool only when the pool's protocol is inside its supported range. The member
  checks before it seals; the server checks again when the welcome is posted; the new device
  checks a third time before it wipes anything.
- Old records stay readable: a library that supports protocol `n` also reads every protocol
  from its minimum. A library drops an old protocol only in a major release, after the server has
  announced it.
- The server announces upgrades and retirements in `notices` (`GET /v1/meta` and pool info):
  `upgrade_available` when a newer protocol is recommended, `protocol_deprecated` with a `sunset`
  date. After the sunset the server refuses writes to such a pool with `426 protocol_retired`;
  reads stay open so data can still be exported or migrated.
- Each device reports `client`, `library`, `protocolMin` and `protocolMax` on every session.
  The server keeps them and the versions the device joined with (`joinedProtocol`,
  `joinedLibrary`). Member records keep the same, sealed.
- Backups carry the protocol, library and client that made them, readable without the key.

## Backup container

For an app's own export before it leaves a pool, or at any time.

```
"KSBK" || u8(2) || u32(len(header)) || header || P3
header = UTF-8 JSON, readable without a key:
  {"format": 2, "protocol": 2, "library": "1.1.0", "app": "notes", "client": "notes/2.3.1",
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
named by `KODSYNC_OPENSSL_DIR` is searched, and a relative value there is refused. Without that
variable, the OpenSSL the build hook bundles is used when the app bundles one (4.1.1, one combined
file), and otherwise the platform's default names are used (`libssl.4.dylib` on macOS, `libssl.so.4` on Linux,
`libssl-4-x64.dll` on Windows, `libssl.so` on Android, the process itself on iOS). A process loads
one pair of libraries: a second, different pair is refused.

- Server and WebDAV connections verify the server's X.509 chain against `SyncConfig.trustAnchorsPem`,
  or OpenSSL's default paths when none are given, and check the host name. Plain `http` is allowed
  only to loopback hosts. The server itself speaks plain HTTP; `server/proxy` is the bundled TLS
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

- JSON bodies, `camelCase` fields, UTF-8. Binary as `b64u`.
- Errors: `{"error": {"code": "snake_case", "message": "English sentence", ...details}}`.
- `Kodsync-Protocol: <n>` request header: required on record writes, ignored elsewhere.
- Every response carries `Kodsync-Api: 1`.
- Rate limits answer `429 rate_limited` with `Retry-After` in seconds. Limits key IPv6 clients by
  their /64 and run before the request body is parsed. Failed admin logins are limited to 10 a
  minute per address. A device may make 2,048 writes a minute across all its pools, not counting rotations, acks, removals and rekeys. A deployment of
  several processes on one Postgres database counts every limit across all of them; a single SQLite
  process counts in memory.
- Source shares. Live challenges and offers are counted per source (IPv4 address or IPv6 /48, so
  one site's /64s share one): one source holds at most 200 challenges and 200 offers, so the global
  caps (100,000 and 20,000) stay open to other sources. Live stream slots are capped at 64 per source and 32 per
  pool, inside the 1,024 in all. Each cap answers `503 server_busy`.
- Bodies: a body is read in full before the request takes one of the 512 concurrency slots, and
  it must arrive within 10 seconds (`408`, then the connection closes). Bodies in flight hold a
  shared budget of 256 MiB, charged as bytes arrive, so a body that declares a length and stalls
  holds only the bytes it sent; a request past the budget answers `503 server_busy` with
  `Retry-After: 1`.
  One site (IPv6: one /48) may hold 8 MiB of it, so one source cannot take the
  whole budget; past its share its new request answers `503 server_busy` the same way. A body
  declared past every route's limit takes the same 10 seconds and the same share.
- Bodies over 1 MiB answer `413 body_too_large`. Chunk writes are the exception: they take exactly
  one sealed chunk (see [Blobs](#blobs-files-too-large-for-a-record)).

## Entitlement gate on pool creation

Optional, per server. `KODSYNC_ENTITLEMENT_KEYS=app=key,app=key` lists one public key per
app, as base64url of the raw ML-DSA-87 public key, 2592 bytes with no prefix byte, from the
32-byte FIPS 204 seed `xi`. Unset: pool creation is refused with `403 pool_creation_closed`
unless `KODSYNC_OPEN_POOL_CREATION=true`, which opens it to anyone. Set: `POST /v1/pools`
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
pool id it is about to create. Binding to the pool id makes the token single use with no server
ledger, and the sync server never sees who bought what. Checked before the challenge is spent.

## Error codes

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | A field is missing, malformed or out of range. `field` names it. |
| 400 | `chain_invalid` | A chain entry does not parse, is of another type than its route takes, or its payload does not describe the request. |
| 401 | `token_invalid` | Unknown or expired session token. Sign a new challenge. |
| 401 | `challenge_invalid` | Unknown, used or expired challenge. |
| 401 | `signature_invalid` | The signature does not verify. |
| 403 | `pool_mismatch` | The token belongs to another pool. |
| 403 | `entitlement_required` | This server gates pool creation and the entitlement token is missing or does not verify. One code for every failure. |
| 403 | `not_permitted` | The actor may not make this change, for example a member handing over ownership. |
| 403 | `pool_creation_closed` | No entitlement keys are set and `KODSYNC_OPEN_POOL_CREATION` is off. No token can help. |
| 404 | `pool_not_found` | |
| 404 | `device_not_found` | Not a device of this pool. |
| 404 | `offer_gone` | Unknown, expired or already collected offer. |
| 404 | `chunk_not_found` | No chunk at that number in that blob. |
| 404 | `kit_not_found` | No current kit package under that id. A retired kit id answers it too. |
| 404 | `not_found` | No route matches the path. |
| 409 | `pool_exists` | Pool id taken, now or by a deleted pool (ids are never reused). Make a new one. |
| 409 | `kit_exists` | A genesis or kit entry names a kit id that another pool holds. |
| 409 | `recovery_changed` | Rotation wraps for a recovery key that is no longer the pool's. Read the pool and rotate again. |
| 409 | `device_exists` | This device id is already active in the pool. |
| 409 | `offer_exists` | Offer id already in use. |
| 409 | `offer_taken` | Another member already answered this offer. |
| 409 | `offer_unconfirmed` | A welcome before the member answered and the new device revealed its nonce. Answer, wait for the reveal, confirm the digits, then welcome. |
| 409 | `app_mismatch` | The offer is for another app than the pool. |
| 409 | `protocol_mismatch` | Write or invite at a protocol the pool is not on. Has `poolProtocol`, and for invites `deviceMin`, `deviceMax`. |
| 409 | `epoch_conflict` | Rotation not based on the current epoch, or a welcome not carrying it. Has `currentEpoch`. An ack for another epoch gets it too. A record sealed under an epoch above the current one gets it too. |
| 409 | `epoch_retired` | A record sealed under an epoch below the record floor, after the grace period. Has `recordFloor`. Sync, re-seal, write again. |
| 409 | `recipients_mismatch` | Wraps do not cover exactly the expected recipients or epochs. Has `expected`. |
| 409 | `chain_conflict` | The entry does not extend the chain's head. Has `head: {seq, hash}`. Read the chain and sign again. |
| 409 | `owner_transfer_first` | The owner tried to leave while other active or invited devices remain. Transfer ownership first. |
| 409 | `owner_target_invalid` | The new owner is not an active device other than the caller. |
| 409 | `pool_full` | Device limit reached. |
| 410 | `device_removed` | This device was removed from the pool. Has `removal`, the signed chain entry that removed it (base64url). A device forgets the pool's keys only when that entry checks against its verified chain. Otherwise it keeps them and reports a server fault. |
| 410 | `invite_expired` | The invite was not taken up in time. Start again. |
| 413 | `body_too_large`, `record_too_large`, `batch_too_large`, `chunk_too_large` | |
| 426 | `protocol_unsupported` | This device's protocol range does not include what is needed. Has `poolProtocol`, `serverMin`, `serverMax`. Update the app. |
| 426 | `protocol_retired` | The pool's protocol passed its sunset. Read only; back up. |
| 429 | `rate_limited` | |
| 500 | `internal` | The server failed. It logs the cause and says nothing about it here. Retry later. |
| 503 | `server_busy` | A cap is reached (live challenges, offers or pools, each per source or in all; live streams; request body bytes), or the server is at its concurrency limit, or a database pool checkout or SQLite write lock waits too long. Retry after `Retry-After` seconds. |
| 507 | `quota_exceeded` | Pool bytes or record count limit. Has `limit`. |

## Shared shapes

`DeviceIn` (sent when a device is registered):
`{"id", "signPub", "boxPub", "platform", "client", "library", "protocolMin", "protocolMax"}`.
`signPub` and `boxPub` have the sizes above (2592 and 1568); the server refuses a `signPub`
or `boxPub` of another length or one that is not a valid key.
`platform`: 1 to 32 of `a-z0-9-`. `client`: 1 to 64 printable ASCII. `library`: 1 to 32 of
`0-9A-Za-z.+-`. `1 <= protocolMin <= protocolMax <= 65535`.

`Session`: `{"token", "expiresAt"}`.

`PoolInfo`:

```json
{"poolId": "...", "app": "notes", "protocol": 2, "currentEpoch": 1, "rotationDue": false, "rotationDueBy": null,
 "createdOn": "2026-12-01", "lastWriteOn": "2026-12-01", "recordCount": 0, "bytes": 0,
 "recovery": {"signPub": "...", "boxPub": "..."}, "recoveryAttempt": null, "ownerId": "...",
 "devices": [{"id", "status": "active" | "invited", "signPub", "boxPub", "platform", "client",
              "library", "protocolMin", "protocolMax", "joinedOn", "joinedProtocol",
              "joinedLibrary", "lastSeenOn"}],
 "limits": {"poolBytes", "poolRecords", "poolDevices", "recordBytes", "batchRecords"},
 "notices": [{"code", "protocol", "message", "sunset"}]}
```

`Record`: `{"id", "rev", "seq", "deleted", "data"}`.

## Rendezvous

Peer pools use the server for discovery only, and no peer pool is registered on the server: no
pool, chain, record, kit, offer or blob for it is sent. A device posts a sealed presence under a topic
that the client derives from the pool key, and the other devices read the presences under the
same topic. The server sees opaque bytes and cannot tell which pool or device a post belongs to.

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
  `X-Forwarded-For` entry behind a proxy with `KODSYNC_TRUST_PROXY`, else the socket address. It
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
A length over the cap closes the session before its body is read. Each side reads with a timeout
(20 seconds), and a connection lasts at most 10 minutes in all.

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

First messages: each side sends its listen endpoint, as `host port`, or an empty message when it
serves none, and then the sync. The receiver keeps a non-empty endpoint as one of the sender's
endpoints once the session completes.

The pairing's frames are in [modes.md](modes.md#peer-pools-and-pairing).

Recovery answer. The member sends its snapshot frames, the feed files under `feeds/` and `recover/`,
each `0x02 || lp(path) || bytes`, then `0x03`. The joiner writes the snapshot, checks that the chain it
holds extends the kit, and checks the member's key against the active members of that chain. To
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
   `wrapPath(epoch, rotateAuthHash, recipient)`. The answer ends with `0x04 || u32be(count)`. The
   receiver stores the blobs under those paths and opens them with the same verifier as the folder,
   after the segments have settled the chain. A device that missed a rotation so learns the new key.
   The seen vector carries `epoch`, so the sender knows which wraps to send.

The receiver reads the segments it holds and the ones it received through the folder read's own
checks: feed verification, the chain rules, the refusals, and the archive. A segment that fails is
refused and reported, and it is never applied.

## Routes

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | none | `200 ok`. `503 unhealthy` when the database does not answer. |
| `GET /v1/meta` | none | `{"server": "kodsync", "api": 1, "protocol": {"min", "max", "recommended"}, "notices"}`. The version is not published here. Limits are in pool info, and the recovery wait is in the recover response (`completesAt`). |
| `POST /v1/challenges` | none | `201 {"challenge", "expiresAt"}`. 60 a minute per address. |
| `PUT /v1/rendezvous/{topic}` | none | `201 {"expiresAt", "observed", "observedPort"}`. Posts a sealed presence for 120 seconds. See Rendezvous. |
| `GET /v1/rendezvous/{topic}` | none | `200 {"presences"}`, the live presences under the topic. 60 a minute per address. |
| `GET /v1/kits/{kitId}` | none | `200 {"package"}`, the sealed kit package of the pool whose current kit has this id. `kitId` is 32 bytes of canonical base64url. `404 kit_not_found` for an unknown or retired id. 120 a minute per address. |
| `POST /v1/pools` | signed chain entry | Create a pool with its first device. Body `{"poolId", "app", "protocol", "recovery": {"signPub", "boxPub", "wrapCommit", "wraps": [{"epoch": 1, "blob"}]}, "device": DeviceIn, "chain"}`, plus `entitlement` where gated. `chain` is the genesis entry, signed by the device's own key; it carries the kit id and package. `201 {"session", "pool": PoolInfo}`. 10 an hour and 20 a day per site (IPv6: per /48). `entitlement` is checked only on a gated server, see above. |
| `POST /v1/sessions` | signed `session` | Body `{"poolId", "deviceId", "challenge", "signature", "client", "library", "protocolMin", "protocolMax"}`. Activates an invited device. Updates the device's versions and `lastSeenOn`. `200 {"session", "status", "poolProtocol"}`. An unknown pool and an unknown device answer the same `401 signature_invalid` as a bad signature, so sign-in does not reveal which ids exist. 30 a minute per address. |
| `GET /v1/pools/{poolId}` | token | `PoolInfo`, with `ownerId`. Removed devices are not listed. |
| `DELETE /v1/pools/{poolId}` | token + signed `delete-pool` | Body `{"challenge", "signature"}`. Deletes the pool and everything in it, the kit package included. `204`. |
| `POST /v1/pools/{poolId}/devices/{deviceId}/keys` | token | Body `{"chain"}`: a rekey entry for the caller's own device, carrying the new keys and their signature. Sets `rotationDue` while other devices remain. 8 a day per device. `204`. |
| `DELETE /v1/pools/{poolId}/devices/{deviceId}` | token | Body `{"chain"}`: a remove entry signed by the caller. The owner removes any device; a device may remove itself, but the owner only when no other active or invited device remains (`409 owner_transfer_first`). Its sessions and wraps end. Sets `rotationDue` while devices remain. `204`; a repeat writes nothing. |
| `POST /v1/pools/{poolId}/epochs` | token | Body `{"epoch", "wraps": [{"recipient", "blob"}], "recoveryBoxPub", "chain"}`. `chain` is the rotate entry. Only the owner, or the device that made the pool due, may post it (`403 not_permitted`). `epoch` = current + 1; recipients exactly every active and invited device plus `recovery`, except while the kit is spent, when a `recovery` wrap is refused; `recoveryBoxPub` the kit key the `recovery` wrap is sealed to (`409 recovery_changed` when it is no longer the pool's). Clears `rotationDue`. `201 {"currentEpoch"}`. |
| `GET /v1/pools/{poolId}/wraps?after=<epoch>` | token | The caller's wraps above `after`, ascending: `{"wraps": [{"epoch", "blob"}]}`. While the newest chain entry is the caller's own recover-complete, the kit's `recovery` wraps are included. |
| `GET /v1/pools/{poolId}/chain/head` | none | `{"seq", "hash"}`, the newest entry. 120 a minute per address, a budget of its own: recovery neither spends it nor is limited by it. |
| `GET /v1/pools/{poolId}/chain?after=<seq>&limit=<n>` | token | One page of entries, `{"entries": [{"seq", "entry", "receivedAt"}], "head", "more"}`. `receivedAt` is the server's receipt time, Unix seconds. `after` is exclusive, absent meaning from genesis. `limit` 1 to 50, default 20. Members only. |
| `POST /v1/pools/{poolId}/epochs/{epoch}/ack` | token | The device has re-sealed its records under `epoch` and holds no key it does not need. Body `{"signature"}`: the device's epoch-ack signature (see Forward secrecy). Only the current epoch (`409 epoch_conflict` otherwise); a bad signature is `401 signature_invalid`. Once every active device has acked, the server raises the record floor and deletes older wraps (see Forward secrecy). `204`. |
| `GET /v1/pools/{poolId}/epoch-acks` | token | The signed acknowledgements of the active devices that have one: `{"acks": [{"deviceId", "epoch", "signature"}]}`. Clients read it only when the record floor is above a key they hold. |
| `PUT /v1/pools/{poolId}/recovery` | token | New recovery kit: the owner only (`403 not_permitted` otherwise). Body `{"signPub", "boxPub", "wrapCommit", "wraps": [{"epoch", "blob"}], "chain"}`: one wrap per epoch from the record floor to the current epoch, and `chain` is a kit entry that carries the new kit id and package. The old kit id stops answering `GET /v1/kits/{kitId}`. `204`. |
| `POST /v1/pools/{poolId}/recover` | kit-signed chain entry | Body `{"device": DeviceIn, "chain"}`, where `chain` is a recover-start entry signed by the recovery kit. Opens the recovery and registers nothing else: `201 {"recovery": {"deviceId", "client", "platform", "startedAt", "completesAt"}}`, the times in Unix seconds by server clock. No session and no wraps. `409 recovery_open` while another recovery is open, `409 kit_spent` after a veto or a completed recovery, until a kit entry replaces the kit. 10 an hour per address; per pool, 10 an hour counted only once the signature verifies, so a stranger with the pool id cannot lock the kit out. |
| `POST /v1/pools/{poolId}/recover/complete` | kit-signed chain entry | Body `{"chain"}`, a recover-complete entry signed by the recovery kit. After the wait, by server clock, `201 {"session", "pool": PoolInfo, "wraps": [{"epoch", "blob"}]}`; the device becomes active and owner. Before it, `409 recovery_waiting` with `completesAt`. `409 no_recovery` when the device has no open recovery. A replay of the entry mints no session. |
| `POST /v1/pools/{poolId}/recover/{deviceId}/cancel` | token | Body `{"chain"}`, a recover-cancel entry signed by the calling member. Vetoes the open recovery of `deviceId`. `204`. `409 no_recovery` when no recovery of that device is open. |
| `POST /v1/pools/{poolId}/owner` | token | Body `{"chain"}`: an owner entry naming the new owner. Only the owner may (`403 not_permitted`); the new owner must be another active device (`409 owner_target_invalid`). `204`. |
| `PUT /v1/offers/{offerId}` | owner token | Body `{"app", "hello"}` (hello at most 16 KiB). The bearer token is the new device's owner token. `201 {"expiresAt"}` (10 minutes). 5 an hour per /64 (IPv6 share: per /48 live cap). |
| `GET /v1/offers/{offerId}` | none | `200 {"app", "hello", "expiresAt", "state": "waiting" | "welcomed" | "collected", "answer", "reveal"}`; `answer` and `reveal` are null until the member answers and the new device reveals. 120 a minute per address. |
| `PUT /v1/offers/{offerId}/reveal` | owner token | Body `{"reveal"}` (sealed nonce, at most 1024 bytes). `204`. Once, after a member's answer and before any welcome; otherwise `404 offer_gone`. |
| `DELETE /v1/offers/{offerId}` | owner token | Cancels. `204`, also when unknown or for another owner token, which removes nothing. |
| `PUT /v1/pools/{poolId}/offers/{offerId}` | token | Body `{"device": DeviceIn, "welcome", "epoch", "chain"}`, where `chain` is the add entry signed by the caller (welcome at most 64 KiB; `epoch` the newest sealed in, must equal the pool's, else `409 epoch_conflict`). Registers the device as `invited` for 15 minutes. `201`. |
| `PUT /v1/pools/{poolId}/offers/{offerId}/answer` | token | Body `{"answer"}`: the member's nonce sealed under the offer's `K_psk`, at most 1024 bytes. `204`. Once per offer: a second answer, from any pool, is `409 offer_taken`. Only the answering pool may then welcome. |
| `GET /v1/offers/{offerId}/welcome` | owner token | `202 {"state": "waiting", "expiresAt"}`, then once `200 {"poolId", "welcome", "inviteExpiresAt"}`; the offer then moves to `collected` and stays until it expires, so the reveal can be stored. Another owner token gets `404 offer_gone`. 120 a minute per address. |
| `POST /v1/pools/{poolId}/records` | token + protocol header | Push 1 to 200 records atomically. Body `{"records": [{"id", "baseRev", "deleted", "data"}]}`. `200 {"accepted": [{"id", "rev", "seq"}], "conflicts": [{"id", "current": Record or null}]}`. Stored copies returned in `conflicts` stop at about 8 MiB; a record past that is in neither list and is pushed again next sync. |
| `GET /v1/pools/{poolId}/records?after=<seq>&limit=<n>` | token | `{"records": [Record], "cursor", "more"}`, by `seq`. `limit` 1 to 1000, default 500. A page stops at about 8 MiB of record data (at least one record), with `more` true. Records `after` as this device's read position. |
| `PUT /v1/pools/{poolId}/blobs/{blobId}/chunks/{n}` | token + protocol header | Store one sealed chunk: a P3 whose content is exactly 4 MiB, 4194504 bytes (`413 chunk_too_large` above the body cap, `400` otherwise). Replaces the chunk at `n`. `204`. |
| `GET /v1/pools/{poolId}/blobs/{blobId}/chunks/{n}` | token | The sealed chunk, `application/octet-stream`. `404 chunk_not_found` when absent. |
| `GET /v1/pools/{poolId}/blobs/{blobId}` | token | `{"chunks": [n, ...]}`, the chunk numbers held, ascending. Lets a resuming upload skip what is stored. |
| `DELETE /v1/pools/{poolId}/blobs/{blobId}` | token | Deletes every chunk of the blob and frees its bytes. `204`, also when the blob is gone. |

`offerId` and `deviceId` are exactly 22 characters of canonical `b64u` (16 bytes). `poolId` is
exactly 16 Crockford symbols in canonical uppercase. Anything else is `400 invalid_request`.

### Record write rules

Per record, inside one transaction for the batch:

- missing and `baseRev` 0: written, `rev` 1;
- present and `baseRev` equal to its `rev`: written, `rev` + 1;
- anything else: a conflict, not written. `current` is the stored record, or null when missing.

`seq` comes from one counter per pool and rises with every accepted write. `data` decodes to 330
to 262144 bytes (a 78-byte prefix and a sealed envelope of at least 252 bytes) (`413 record_too_large`). Duplicate ids in one batch are `400`. Quota checks
(`507`) refuse the whole batch.

A tombstone (`deleted: true`) keeps its sealed data. The server drops a tombstone once every
active device has read past its `seq`.

## Admin API

Off unless `KODSYNC_ADMIN_TOKEN_FILE` names a file holding a token of at least 32
characters; then `Authorization: Bearer <token>`. Off means `404`.

| Route | Purpose |
| --- | --- |
| `GET /admin` | Dashboard page. Asks for the token, keeps it in the tab only. |
| `GET /admin/v1/stats` | `{"pools", "devices", "records", "bytes", "byProtocol": [{"protocol", "pools"}], "byApp": [{"app", "pools"}], "byLibrary": [{"library", "devices"}], "inactive": {"d30", "d180", "d365"}, "rotationDue", "offersOpen", "server", "protocol": {"min", "max", "recommended"}}` |
| `GET /admin/v1/pools?app=&protocol=&inactiveDays=&limit=100&offset=0` | `{"pools": [{"poolId", "app", "protocol", "createdOn", "lastActivityOn", "lastWriteOn", "devices", "records", "bytes", "rotationDue", "minProtocolMax", "libraries"}], "total"}`, oldest activity first. |
| `GET /admin/v1/pools/{poolId}` | One pool with its devices: ids, status, platform, client, library, protocol range, join versions, days. No keys. |
| `DELETE /admin/v1/pools/{poolId}` | Deletes an abandoned pool. `204`. |

`lastActivityOn` is the later of the last session and the last write, as a day.

## What the server stores

| Data | Why | Kept until |
| --- | --- | --- |
| Pool id, app, protocol, epoch number, rotation flag, record and byte counts, created day, last activity and write days | Ordering, limits, versions, the admin view | Pool deletion |
| Recovery public keys | Letting a recovery kit in | Replaced, or pool deletion |
| Kit package (366 sealed bytes) and its kit id | Letting a device with the words fetch its kit keys. The server cannot open it. | Replaced by a new kit, or pool deletion |
| Devices: id, public keys, status, platform, client and library strings, protocol range, join versions, joined and last-seen days, read position | Sessions, rotation, version gates | Removal, then 90 days as `removed` so the device learns it was removed |
| Wraps: about 2.2 KB of sealed bytes per epoch per recipient | Key delivery | Recipient removal or pool deletion |
| Membership chain: each entry as sent, its sequence and hash; the owner's device id | Who is in the pool, who owns it, and the owner's checks | Pool deletion |
| Records: opaque id, rev, seq, deleted flag, sealed bytes | Sync | Overwritten, dropped tombstone, or pool deletion |
| Blob chunks: blob id, chunk number, 4194504 sealed bytes each | Files too large for a record | Blob deleted, or pool deletion |
| Offers: offer id, app, sealed hello, welcome and reveal, SHA-512 of the owner token, expiry | Pairing | One day after expiry |
| Challenges and session token hashes | Sign-in | Expiry |
| Rendezvous presences: topic, sealed bytes, the source bucket of the address, expiry | Peer discovery | 120 seconds, then the next sweep |
| Rate-limit counters: a key and a count, in memory on SQLite. On Postgres, a `rate_windows` row per key, the key an HMAC of the address, deleted an hour after its window opened | Floods | Restart (SQLite), or the next sweep (Postgres) |

Never stored: people's names, device names, record contents, collection names, keywords,
words, private or epoch keys, IP addresses.
