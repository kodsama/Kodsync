<p align="center"><img src="docs/brand/lockup.svg" alt="Kodsync" height="96"></p>

<p align="center">
  <a href="https://github.com/kodsama/Kodsync/releases"><img alt="Release" src="https://img.shields.io/github/v/tag/kodsama/Kodsync?label=release&sort=semver"></a>
  <a href="https://github.com/kodsama/Kodsync/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/kodsama/Kodsync/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <a href="docs/security.md#cryptographic-inventory"><img alt="Cryptography: CNSA 2.0" src="https://img.shields.io/badge/crypto-CNSA%202.0%20%C2%B7%20ML--KEM%20%C2%B7%20ML--DSA-6f42c1"></a>
  <a href="kodsync/"><img alt="Dart 3.13+" src="https://img.shields.io/badge/Dart-3.13%2B-0175C2?logo=dart"></a>
  <a href="server/"><img alt="Rust" src="https://img.shields.io/badge/Rust-1.100-orange?logo=rust"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/kodsama/Kodsync"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/kodsama/Kodsync/badge"></a>
</p>

# Kodsync

Zero-knowledge, post-quantum sync between a person's devices, for any app that wants to sync its
settings or data without a server that can read them.

A device joins a **pool** by showing a QR code that a device already in the pool scans. Both
screens then show six digits. Only after the person confirms on both that the digits match do the
pool's keys travel, sealed, to the new device. Every pool has a two-word **keyword**, the same on
every member, so a person can see which pool a device is in before it joins.

A pool syncs over one or more **routes**: a Kodsync server, a shared folder, or the devices
themselves. Every device keeps a full replica of the pool and syncs it with each route it can
reach. A pool can mix routes. The joining device needs no route choice.

## What it supports

| | |
| --- | --- |
| Client | Dart package `kodsync` for Flutter and Dart command-line apps (Dart 3.13 or later) |
| Platforms | Android (arm64-v8a, armeabi-v7a, x86_64), iOS (device and simulator), macOS (arm64, x64), Linux (x64, arm64), Windows (x64). No web build |
| Server | `kodsync-server`, Rust (axum) over SQLite or Postgres, with a Docker image and an nginx TLS proxy |
| Data | Records (rows per collection, with conflict resolution), blobs up to 4 GiB in 4 MiB chunks, and encrypted backups |

A pool uses any mix of three routes:

| Route | Where the sealed data goes | What a server sees |
| --- | --- | --- |
| Server | A Kodsync server, as a blind file store | Sealed files, public keys and the file paths in [security.md](docs/security.md#who-can-do-what) |
| Folder | A folder the person owns: WebDAV or a local or synced directory | No server at all; the storage provider sees signed, sealed files |
| Peers | Only the devices, synced directly between them | Nothing of the pool. A server, when reachable, only helps devices find and reach each other (rendezvous and relay) |

Peer devices sync over TLS 1.3 by direct dial, by a hole punch through NAT, or through a relay
that sees only TLS. Members remember each other's last addresses, so two members that know each
other sync with no server. A new device finds its own network addresses and puts them in its QR
code, so adding a device on one network needs no server either, and a server that is down does
not stop it. An app that passes a `LocalDiscovery` over its platform's DNS-SD also lets devices
on one network find each other there. Otherwise a member finds another through the rendezvous or
an address it remembers. [modes.md](docs/modes.md) has the details.

## How it works

Every device seals what the app gives it before it leaves the device. The device writes the
sealed data to its replica, then to every route that is up:

```mermaid
flowchart LR
  subgraph device[Each device]
    app[App database] -->|SyncAdapter| ks[Kodsync]
    ks -->|"seal: AES-256-GCM under the pool's epoch key"| replica[(Replica in the device folder)]
  end
  replica <-->|server route| server[(Kodsync server<br/>sealed files, public keys)]
  replica <-->|folder route| folder[(WebDAV or synced folder<br/>signed feed segments)]
  replica <-->|peers route| peers[Other devices<br/>TLS 1.3, direct, punched or relayed]
```

A route that is down is skipped for the sync. The sync still commits on the device. The next
sync that reaches the route brings it up to date.

Adding a device needs no account and no route choice. The new device shows a QR code and offers
itself on every route it has. The member's pool answers on the route it uses. The pool's keys move
only after the person has compared six digits on both screens:

```mermaid
sequenceDiagram
  participant N as New device
  participant R as Route (server mailbox, folder or direct)
  participant M as Member
  N->>N: Show QR: 256-bit secret, own addresses, server
  M->>N: Scan QR
  N->>R: Hello, sealed under the QR secret
  R->>M: Hello
  M->>R: Answer
  R->>N: Answer
  N->>R: Reveal the committed nonce
  R->>M: Reveal
  Note over N,M: Both screens show 6 digits from the secret, answer and nonce
  M->>M: Person confirms, member signs the add into the chain
  M->>R: Welcome: epoch keys and the pool's routes, sealed to the new device
  R->>N: Welcome
  N->>N: Person confirms, device checks the chain, keeps the pool
```

Membership is a chain of signed entries that every device checks. Data is sealed under epoch
keys, and each removal starts a new epoch:

```mermaid
flowchart TB
  chain["Membership chain<br/>genesis, add, remove, rotate, recovery<br/>each entry signed with ML-DSA-87"] --> epochs
  epochs["Epoch keys, 512-bit<br/>wrapped to each member with ML-KEM-1024<br/>plus a secret it already holds"] --> data
  data["Records, blobs, backups<br/>AES-256-GCM"]
  kit["Recovery kit words"] -.->|"opens the kit wrap after 72 hours on a route's clock; a member can veto"| epochs
```

## Pools and devices

A pool has no owner. The device that created it has no special role, and every active member
may do everything a member can:

| Action | Call | What happens |
| --- | --- | --- |
| Add a device | `addDevice` on a member, `joinPool` on the new device | The member signs an add entry once the person confirms the six digits on both screens |
| Remove a device | `removeDevice(id)` | The member signs the removal and the pool's epoch key rotates, so the removed device reads nothing written after it |
| Leave | `leavePool` | The device signs its own removal and the pool goes on with the others. The last device deletes the pool instead when `deletePoolIfLast` is set |
| Delete the pool | `deletePool` | A delete entry ends the pool on every device that reads it, and the pool's files go from each route. Each route then refuses new writes to the pool |
| Make or replace the recovery kit | `newRecoveryKit`, then `confirmRecoveryKit` | New words; the old words stop working once the new kit is confirmed |
| Veto a recovery | `vetoRecoveryAndReplaceKit(id)` | Cancels a recovery in progress and replaces the spent kit |

Two members can change the membership at the same moment. Every device settles the race the same
way, from the signed entries and each member's signed acknowledgements: a change most members
already built on stays, a device that acknowledged the other change gives its own up, then a
removal of the other signer wins, a member wins over the recovery kit, and otherwise the member that
joined the pool first wins. The losing device follows the winner and writes its change again on
top, so no change is lost and no device is left behind. A leave or delete whose device is already
gone is applied by the longest-standing member.

Recovery is for a person who lost their devices. The recovery kit is a set of printed words. A
device that has them starts a recovery, which completes after 72 hours on a route's clock, or
in a pool with peers alone, once a member countersigns it. Any member that sees the recovery
can veto it.

With peers alone there is no route to hold a change while a device is away. A leave needs one
member online to take it, and a delete needs every member online, or the call throws and keeps the
pool for a retry.

## Syncing

- **`sync(adapter)`** pushes local changes, pulls the others' and hands them to the app's
  `SyncAdapter`, on every route that is up. Run it after a local change, when the app comes to the
  foreground and every few minutes. `changes()` tells the app when a sync is worth running.
- **Offline is normal.** A route that is down is skipped and reported in the `SyncReport`. The sync
  still commits on the device, and the next sync that reaches the route brings it up to date.
- **Conflicts** are merged per record: concurrent edits go through the app's `resolve`, with
  `lastWriterWins` as the usual choice, the same way on every device.
- **Cost follows what changed.** A sync reads only the segments the device does not hold yet and
  re-sends only what a route is missing. Once a day per pool it reads everything again to catch
  bytes a route changed.
- **Timeouts.** Every server call stops after `SyncConfig.requestTimeout`, 15 seconds by default,
  and counts as the route being down. `serverMeta(server)` checks that a server answers, over the
  same TLS trust the pool uses.
- **Status.** `status()` lists the members, the key epoch, whether writes are held and anything
  the device refused. While a sync runs it answers at once, from the last settled read. Each
  `SyncReport` names the outcome on every route. `PeerServer.sessions` reports each sync another
  device started with this one.
- **Backups.** `SyncBackup.seal` writes an encrypted backup of the app's data under a key the
  person keeps, for example before a device joins another pool.

## Limits

| | Default |
| --- | --- |
| Record | 256 KiB sealed. Larger data goes in a blob |
| Blob | 4 GiB, in 4 MiB chunks |
| Devices in a pool on a server | 32 (`KODSYNC_MAX_DEVICES_PER_POOL`) |
| Bytes in a pool on a server | 256 MiB (`KODSYNC_POOL_BYTES`) |
| Join offer | Open for 15 minutes |
| Recovery wait | 72 hours |

The server limits are the operator's to change; [server/README.md](server/README.md) lists all of
them. Folders and peers set no limit beyond the record and blob sizes.

## How to start

1. **Run a server** for any pool that uses the server route. A folder-only or peers-only pool
   needs none. For development:

   ```sh
   tool/dev-server.sh     # https://localhost:8443, open pool creation, scratch database
   ```

   For a real deployment, `tool/serve.sh` starts the server behind the nginx TLS proxy, or load the
   image each release attaches. [server/README.md](server/README.md) covers settings, TLS,
   backups and upgrades.

2. **Add the package** to the app's `pubspec.yaml`, pinned to a release tag:

   ```yaml
   dependencies:
     kodsync:
       git:
         url: https://github.com/kodsama/Kodsync.git
         path: kodsync
         ref: v1.6.1
   ```

   OpenSSL comes with it: a build hook bundles a prebuilt OpenSSL 4.1.1 for the target, checked
   against its pinned SHA-256. The app installs nothing on Android, iOS, macOS, Linux x64 and arm64,
   or Windows x64. Any other target, or `openssl: false`, needs `openSslLibssl` and
   `openSslLibcrypto` in `SyncConfig` (see [integration.md](docs/integration.md#openssl-and-trust-anchors)).

3. **Wire it and sync.** The app supplies a `SyncAdapter` over its own database and a
   `SecretStore` over the platform's secure storage. It also gives the `Kodsync` constructor a
   `deviceFolder` for the device's replica, which every pool needs. An app that
   offers shared folder pools adds `openFolder` and `joinFolders`. Then it calls `open()`,
   `createPool()` on the first device, `joinPool` / `addDevice` to add the others, and `sync()`.
   [docs/quickstart.md](docs/quickstart.md) walks through it on one page;
   [docs/integration.md](docs/integration.md) is the full guide, with the screens and the error
   messages to show.

## Algorithms

Everything that seals, signs or derives a key is from NSA's CNSA 2.0 suite; the two hashes outside it only follow formats other tools read. There is no classical
or legacy fallback and no negotiation, so nothing can be downgraded.

| Purpose | Algorithm |
| --- | --- |
| Signatures (device keys, membership chain, sign-in, entitlement tokens, TLS certificates, releases) | ML-DSA-87 (FIPS 204) |
| Key encapsulation (sealing keys to a device, welcomes, recovery, TLS key exchange) | ML-KEM-1024 (FIPS 203) |
| Encryption of records, blobs, backups and files | AES-256-GCM, with AES-256 key wrap (RFC 3394) |
| Hashing and key derivation | SHA-512, HMAC-SHA-512, HKDF-SHA-512; SHA-384 for key fingerprints and the TLS transcript |
| Fixed by outside formats, never for a secret | SHA-256 for the BIP-39 checksum of the recovery words, SHA-1 for the WebSocket accept key (RFC 6455) |
| Containers | CMS (RFC 5652): SignedData, AuthEnvelopedData with KEM and KEK recipients |
| Transport | TLS 1.3 with `MLKEM1024` and ML-DSA-87 certificates only |

All client cryptography runs in OpenSSL through `dart:ffi`; the Dart code holds no primitive of
its own. The full inventory is in [security.md](docs/security.md#cryptographic-inventory).

## How it is secured

- **The server never holds a key.** Each pool has epoch keys that exist only on its devices. The
  server stores sealed files and public keys, and cannot read data, names or the keyword.
- **A route can withhold data, never forge it.** Every file is signed or sealed. A route that
  hides or drops a file cannot change what the devices read. Devices detect a route that hides
  their own writes.
- **Stored data rests on symmetric keys.** Records are sealed with AES-256 under keys derived from
  512-bit epoch secrets, and
  every wrap of an epoch key also needs a secret the recipient already holds, so recorded data
  stays sealed even if a quantum computer breaks every public-key scheme.
- **Membership is a signed chain.** Every add, removal, rotation, kit change and recovery is
  an ML-DSA-87-signed entry that each device verifies. A pool has no owner: every active member
  may remove a device, make a kit or delete the pool. No route can add a device, forge a removal
  or roll the chain back unseen.
- **Adding a device is checked by the person.** The QR carries a 256-bit secret the server never
  sees. Both screens show six digits derived from it, the member's answer and a nonce the new
  device committed to. The member sends the pool's keys only after the person confirms they match,
  and the new device accepts them only after the person confirms on it too, and only from the
  member that answered. Someone who relays or races the code produces other digits and receives
  nothing, and cannot slip a pool of their own onto the new device.
- **HTTPS only, bound to the server.** The package refuses plain `http`, loopback included. A
  sign-in signature names the server's origin, so a server that relays another's challenge gets
  nothing it can use.
- **Removal rotates keys.** Removing a device rotates the pool's epoch key, so it cannot read
  anything written afterwards. A removed device that asks a server gets the signed removal entry.
- **Recovery** uses a printed kit of words. A recovery waits 72 hours on a route's clock. A member
  can veto it. With no member left, the route's clock decides a contested start.
- **Every member is trusted equally.** Any member can remove the others, so a stolen device that is
  still unlocked can take over the pool. Remove a lost device from another member as soon as
  possible; the removal rotates the keys. A removed device cannot rewrite history it had already
  acknowledged, and an entry most members acknowledged stays. In a pool of two, a race neither
  device saw still goes by the order rules.
- **Limits and hardening on the server:** per-address and per-site rate limits, body and request
  budgets, header and request timeouts, an optional entitlement gate on pool creation, and graceful
  shutdown.

The threat model, what each actor can and cannot do, and the known limits are in
[docs/security.md](docs/security.md). Report vulnerabilities privately as
[SECURITY.md](SECURITY.md) describes.

## Documentation

| | |
| --- | --- |
| [docs/quickstart.md](docs/quickstart.md) | One server, one package, two devices |
| [docs/integration.md](docs/integration.md) | Wiring an app: adapter, storage, screens, errors, backups, upgrading |
| [docs/modes.md](docs/modes.md) | Routes: replica, server, folder and peers, pairing and recovery over each |
| [docs/security.md](docs/security.md) | Threat model, controls, cryptographic inventory |
| [docs/protocol.md](docs/protocol.md) | Every byte and route, versioning rules |
| [server/README.md](server/README.md) | Running the server |
| [server/openapi.yaml](server/openapi.yaml) | The HTTP API, also served as Swagger UI at `/docs` |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |
| [docs/roadmap.md](docs/roadmap.md) | What comes next, and what is not planned |
| [GOVERNANCE.md](GOVERNANCE.md) | Roles, decisions, releases and continuity |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | How people treat each other here |
| [docs/brand.md](docs/brand.md) | The logo |

## Versions

- Package `kodsync` and server `kodsync-server` share one version, the release tag's. Protocol
  2, API `/v1/`. Every device of a pool runs the same minor version: a newer release can change the chain rules, and the
  [changelog](CHANGELOG.md) says when. Each pool records
  the protocol it is on; each device reports the range it supports. See
  [Versioning rules](docs/protocol.md#versioning-rules).
- Each release is a `v*` tag on `main`, published by a run of the release workflow started on `main`.
  Its GitHub release carries the server image, an SBOM and SHA-512
  checksums signed with ML-DSA-87, and, after 1.5.0, a build provenance bundle. Its notes are the version's
  [changelog](CHANGELOG.md) section. [SECURITY.md](SECURITY.md) shows how to verify the files.

## Checks

```sh
tool/check.sh          # every test and lint gate; --quick skips Postgres and the end-to-end run
tool/coverage.sh       # line coverage against the floors in tool/coverage-floor.txt
```

CI runs the same gates as parallel jobs, plus the coverage floors, dependency advisories, a load
of the bundled OpenSSL on Linux, macOS and Windows, and the deployment-file checks.

## Support

Report a bug or ask a question in [GitHub issues](https://github.com/kodsama/Kodsync/issues).
Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says, never in an issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under the
[contributor agreement](CLA.md).

## License

Kodsync is licensed under the GNU Affero General Public License v3.0; see [LICENSE](LICENSE).
An app that ships the package, or anyone who runs a modified server for others, must publish
the source of that work under the same license.

For use under other terms, for example in a closed-source app, the copyright holder offers
commercial licenses. Contributions are accepted only under the [contributor agreement](CLA.md),
which allows them to be released under both licenses.

The Kodsync name and logo are not covered by the license. A fork must use its own name and logo.
