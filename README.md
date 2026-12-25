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
         ref: v1.4.0
   ```

   OpenSSL comes with it: a build hook bundles a prebuilt OpenSSL 4.1.1 for the target, checked
   against its pinned SHA-256. The app installs nothing.

3. **Wire it and sync.** The app supplies a `SyncAdapter` over its own database and a
   `SecretStore` over the platform's secure storage. It also gives the `Kodsync` constructor a
   `deviceFolder` for the device's replica, which every pool needs. An app that
   offers shared folder pools adds `openFolder` and `joinFolders`. Then it calls `open()`,
   `createPool()` on the first device, `joinPool` / `addDevice` to add the others, and `sync()`.
   [docs/quickstart.md](docs/quickstart.md) walks through it on one page;
   [docs/integration.md](docs/integration.md) is the full guide, with the screens and the error
   messages to show.

## Algorithms

Everything that seals, signs or derives a key is from NSA's CNSA 2.0 suite. There is no classical
or legacy fallback and no negotiation, so nothing can be downgraded.

| Purpose | Algorithm |
| --- | --- |
| Signatures (device keys, membership chain, sign-in, entitlement tokens, TLS certificates, releases) | ML-DSA-87 (FIPS 204) |
| Key encapsulation (sealing keys to a device, welcomes, recovery, TLS key exchange) | ML-KEM-1024 (FIPS 203) |
| Encryption of records, blobs, backups and files | AES-256-GCM, with AES-256 key wrap (RFC 3394) |
| Hashing and key derivation | SHA-512, HMAC-SHA-512, HKDF-SHA-512 |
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
- **Stored data rests on symmetric keys.** Records are sealed under 512-bit epoch secrets, and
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
| [docs/integration.md](docs/integration.md) | Wiring an app: adapter, storage, screens, errors, backups, migration from 1.1 |
| [docs/modes.md](docs/modes.md) | Routes: replica, server, folder and peers, pairing and recovery over each |
| [docs/security.md](docs/security.md) | Threat model, controls, cryptographic inventory |
| [docs/protocol.md](docs/protocol.md) | Every byte and route, versioning rules |
| [server/README.md](server/README.md) | Running the server |
| [server/openapi.yaml](server/openapi.yaml) | The HTTP API, also served as Swagger UI at `/docs` |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |
| [docs/brand.md](docs/brand.md) | The logo |

## Versions

- Package `kodsync` 1.2 and server `kodsync-server` 1.2, protocol 2, API `/v1/`. Each pool records
  the protocol it is on; each device reports the range it supports. See
  [Versioning rules](docs/protocol.md#versioning-rules).
- Each release is a `v*` tag. Its GitHub release carries the server image, an SBOM and SHA-512
  checksums signed with ML-DSA-87; [SECURITY.md](SECURITY.md) shows how to verify them.

## Checks

```sh
tool/check.sh          # every test and lint gate; --quick skips Postgres and the end-to-end run
tool/coverage.sh       # line coverage against the floors in tool/coverage-floor.txt
```

CI runs the same gates as parallel jobs, plus the coverage floors, dependency advisories, a load
of the bundled OpenSSL on Linux, macOS and Windows, and the deployment-file checks.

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
