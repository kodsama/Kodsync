# Integrating Kodsync in a Flutter app

<img src="brand/mark.svg" alt="" height="64" align="right">

This is for any app that integrates Kodsync. The package is Dart over OpenSSL, which it bundles: every cryptographic operation runs in its libcrypto, through `dart:ffi`, and everything platform specific is a small class the app writes.

## Wiring

```dart
import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/webdav.dart';

final sync = Kodsync(
  config: SyncConfig(
    appId: 'notes',                       // fixed per app, never changes
    server: Uri.parse('https://sync.example.com'), // origin only, no path
    client: 'notes/${packageInfo.version}',
    platform: 'android',                    // a-z0-9-, 1 to 32
    deviceName: deviceName,                 // 1 to 64 characters, what the person sees on the other device
  ),
  secrets: FlutterSecretStore(),
  deviceFolder: FolderMode(
    store: DirectoryStore('$appSupport/kodsync-device'),
    archive: DirectoryFeedArchive('$appSupport/kodsync-device'),
  ),
  openFolder: (descriptor) => FolderMode(
    store: WebDavStore(
      /* address and login from descriptor; loopback is refused unless allowLoopback: true */,
      trustAnchorsPem: /* the same PEM roots as SyncConfig.trustAnchorsPem */,
    ),
    archive: DirectoryFeedArchive('$appSupport/kodsync-folder'),
  ),
  joinFolders: [/* descriptors of folders this device reaches before it joins */],
  directJoin: true,
  localDiscovery: AppLocalDiscovery(),       // optional: DNS-SD on the local network
);
await sync.open();
```

`SyncConfig` throws `ArgumentError` naming the field when `appId`, `server`, `client`, `platform` or `deviceName` is one the server would refuse, or when `requestTimeout` is not above zero: `client` is 1 to 64 printable ASCII characters. `server` is required and must be `https` with no path. An app that never uses a server route still passes a valid URL, for example `https://localhost`. A folder pool contacts it only through a server route. A peers pool asks it for the rendezvous and the relay, and syncs without it when it does not answer.

Call `open()` once at start up, before any sync screen, and `close()` when the app is done with the instance: it stops the peer server and its relay listen, the offers this device listens on with their reposts, the peer sessions it holds, and each `changes()` stream, which ends at its next poll. A `serve` or `openOffer` that starts after it throws `KodsyncException`. It closes the HTTP client only when the instance made it, and that client ends the HTTPS requests in flight, which fail; a request made after it throws `http.ClientException`. On the first run it makes the device identity and stores it under `kodsync.<app>.device`. Keep one `Kodsync` for the life of the app. Every other call before `open()` throws `StateError`, so a missed `open()` is not mistaken for "not in a pool".

### Storage

Every pool keeps a replica on each device. The constructor gives the device the storage for that.

- `deviceFolder` (required): a folder only this device uses, kept across restarts. The device keeps its replica of every pool here, under `pools/<pool id>/`. Without it, `open()` throws `FolderRequiredException` for a stored pool, and every create or join throws the same.
- `openFolder` (needed for shared folders): opens a shared folder from its descriptor, the app's own map that says how to reach it (a WebDAV address and login, a path). `createPool(routes: [PoolRoute.folder(descriptor)])` takes the descriptor. The library keeps it with the pool's keys and calls `openFolder` on every start. The descriptor reaches each new device sealed in its welcome, so nobody types it twice. Without `openFolder`, a pool that lists a folder route throws `FolderRequiredException`.
- `joinFolders` (optional): descriptors of shared folders this device reaches before it is in any pool, such as the app's iCloud container. A new device writes its offer into each, so a member of a pool kept there finds it with no network path between the two devices.
- `directJoin` (default `true`): when true, a new device listens for its offer on its network addresses, and the QR code names those addresses. Set it to `false` when the app uses only server routes. Then the app opens no port, raises no local network prompt, and its QR code names no address.
- `localDiscovery` (optional): a `LocalDiscovery` the app writes over its platform's DNS-SD (Bonjour on Apple, NsdManager on Android, Avahi or `dns-sd` on desktop), under one service type of its own such as `_kodsync-notes._tcp`. It has three calls: `advertise(name, port)`, `withdraw(name)` and `browse(wait)`, which returns the `host:port` list of each instance seen, by instance name. A new device advertises its offer listener, and a device serving a peers pool advertises its server, so devices on one network pair and sync with no server. The names are tags that only the offer's QR code or the pool's keys link to anything: put nothing else in the instance name or the TXT record. Declare the service type and the local network permission where the platform asks (`NSBonjourServices` and `NSLocalNetworkUsageDescription` on iOS and macOS, `CHANGE_WIFI_MULTICAST_STATE` on Android). Without it, devices meet through the QR code's addresses, the server's rendezvous and the addresses they remember. An error thrown by one of its calls is caught and not reported: the library goes on with those other ways, so log inside the implementation to see it.

### OpenSSL and trust anchors

Every connection (HTTPS, the relay WebSocket, peer sessions) is TLS 1.3 through OpenSSL, loaded with `dart:ffi`. The same `libcrypto` does all the package's cryptography: ML-KEM, ML-DSA, AES-256-GCM, AES key wrap, HKDF, HMAC, SHA-2. So an app needs OpenSSL even when it syncs only a local folder and never opens a connection. It needs `libssl` and `libcrypto` 3.5.0 or later, the first release with ML-KEM and ML-DSA. The package refuses an older one with a `TlsFailure`.

The package bundles OpenSSL 4.1.1 itself. Its build hook (`kodsync/hook/build.dart`) adds a prebuilt library for the target to every Dart and Flutter build: Android (arm64-v8a, armeabi-v7a, x86_64), iOS device and simulator, macOS (arm64, x64), Linux (x64, arm64) and Windows x64. The hook takes the files from this repository's GitHub release named in `kodsync/hook/openssl_assets.dart` and refuses one whose SHA-256 differs from the pin there. Built by `tool/openssl/build.sh` and the `OpenSSL binaries` workflow, libssl and libcrypto are one library, `libkodsync_openssl`, so no bundled file depends on another. The app adds nothing; CI loads the downloaded file on Linux, macOS and Windows on every push.

A local build replaces the download through a user-define in the app's `pubspec.yaml`, naming the directory `build.sh` wrote into, with one subdirectory per target (`macos-arm64`, `android-arm`, and so on):

```yaml
hooks:
  user_defines:
    kodsync:
      openssl: path/to/dist/
```

`openssl: false` bundles nothing, for an app that ships its own OpenSSL, a FIPS 140-3 validated build for example, and passes its paths in `SyncConfig`.

What an app must do, by target:

- Android, iOS, macOS, Linux x64 or arm64, and Windows x64 with the default hook: nothing. The bundled library loads.
- `openssl: false`, or a target outside the list above (32-bit Linux, Android x86, and so on): pass `openSslLibssl` and `openSslLibcrypto` in `SyncConfig`, or set `KODSYNC_OPENSSL_DIR` to an absolute folder that holds the platform's file names. Without either, the first call that needs OpenSSL throws `OpenSslFailure`.
- A system libssl 4 that the app used to find on the loader path (Linux desktop, macOS with a system copy) is no longer searched for. Pass its paths as above.
- With the default hook, `KODSYNC_OPENSSL_DIR` no longer replaces the bundled library. To test another build, use the `openssl:` user-define, or the `SyncConfig` paths.

Three optional `SyncConfig` fields say where the library and the trust roots come from. All default to null.

- `openSslLibssl`: path to `libssl` 3.5 or later.
- `openSslLibcrypto`: path to `libcrypto` 3.5 or later.
- `trustAnchorsPem`: `List<String>` of PEM certificates that anchor the server's chain instead of OpenSSL's default verify paths, for a private CA. The hostname is still checked. The bundled proxy serves an ML-DSA-87 certificate that no public CA issues, so a server set up as in `server/README.md` needs its CA here.

The order is: the `SyncConfig` paths when set, then the OpenSSL the app bundles, then the directory in the `KODSYNC_OPENSSL_DIR` environment variable. A bundled library wins over the variable, so a variable set on a device cannot replace the hash-pinned one. Without a bundled library, whoever sets the app's environment chooses the OpenSSL it loads: an app that ships without the bundle should pass the `SyncConfig` paths. The directory holds the platform's file name:

| Platform | File name in the directory |
| --- | --- |
| macOS | `libssl.4.dylib`, `libcrypto.4.dylib` |
| Linux | `libssl.so.4`, `libcrypto.so.4` |
| Windows | `libssl-4-x64.dll`, `libcrypto-4-x64.dll` |
| Android | `libssl.so`, `libcrypto.so` |
| iOS | the process itself, no path |

No platform searches the loader path for a bare name. With no bundled library and no `KODSYNC_OPENSSL_DIR`, set the variable to an absolute folder or the `SyncConfig` paths; without either, loading throws `OpenSslFailure` and says what to set.

On this machine, with Homebrew: `export KODSYNC_OPENSSL_DIR=$(brew --prefix openssl@4)/lib`. `tool/check.sh` and `tool/coverage.sh` set it to that Homebrew path when it is unset.

A copy that lives elsewhere, or under another name, goes in `openSslLibssl` and `openSslLibcrypto`. Both paths are used together; set both or neither. A process loads one explicit pair: a second `Kodsync` given different explicit paths throws `StateError`. A pair loaded from the default names is replaced by the first explicit pair. Plain `http` is refused, loopback included: a server URL, a server route and a WebDAV base are https only.

### Timeouts

Every call to a Kodsync server stops waiting after `SyncConfig.requestTimeout`, 15 seconds unless the app sets another, whichever HTTP client carries it: the package's own or one passed as `httpClient`. A server that takes the connection and says nothing costs a call at most that long. The call then fails as a `RouteUnavailableException`, as it does for a server that is down, and in a `sync` the route's `RouteOutcome.error` holds it. Reading or writing a pool file carries up to 8 MiB, so it waits up to 5 minutes instead. The package's own client also drops a connection that sends nothing for 20 seconds, whatever `requestTimeout` says. The setting does not apply to shared folders or to peers. Peer timeouts are fixed, not settings; [modes.md](modes.md#peers-route) lists them.

Pool calls run one after another, so a server that does not answer delays each call queued behind it by up to `requestTimeout`. There is no way to cancel a call, and a call that needs no server, such as a `createPool` with only a peers route, still waits its turn in that queue.

### Checking that a server answers

`serverMeta(Uri server)` asks a server for `GET /v1/meta` over the package's own TLS, with the trust anchors and the HTTP client the `Kodsync` instance was given, and returns a `ServerMeta`: `server`, `api`, `protocolMin`, `protocolMax`, `protocolRecommended` and `relay`. Use it to show "Reaching the server" and to fail early before a pool call. A plain HTTP request to `/healthz` cannot do that when the server's certificate comes from a private CA: the platform client cannot verify the chain, so a server that is up reads as down.

It needs no pool and no `open()`, and it does not wait in the queue of pool calls, so a stuck `createPool` does not delay it. It fails as a `RouteUnavailableException` when the server cannot be reached or does not answer within `requestTimeout`, and as a `SyncApiException` for an answer that is not 2xx or is not a Kodsync server's. `server` is an `https` URL with no path, as `SyncConfig.server` is.

### SecretStore over flutter_secure_storage

Values are bytes; secure storage holds strings, so store base64.

```dart
class FlutterSecretStore implements SecretStore {
  final _s = const FlutterSecureStorage();

  @override
  Future<Uint8List?> read(String key) async {
    final v = await _s.read(key: key);
    return v == null ? null : base64Decode(v);
  }

  @override
  Future<void> write(String key, Uint8List value) =>
      _s.write(key: key, value: base64Encode(value));

  @override
  Future<void> delete(String key) => _s.delete(key: key);
}
```

The library uses `kodsync.<app>.device`, `kodsync.<app>.pool` (a pointer naming slot `a` or `b`), the two slot bodies `kodsync.<app>.pool.a` and `kodsync.<app>.pool.b`, `kodsync.<app>.folder-bases`, `kodsync.<app>.folder-publish`, `kodsync.<app>.admission` and `kodsync.<app>.peer-port`. A slot body holds the pool keys, the route list, the protocol and the verified chain. Do not copy these keys into backups or cloud device transfers. On iOS set the keychain accessibility to `first_unlock_this_device` so keys do not migrate to a new phone.

## The SyncAdapter

The adapter is the only place that knows the app's tables.

- Every synced table gets `modifiedMs` (int, set on every local write), `dirty` (bool) and, for deletes, a tombstone row or a pending-delete table. Soft delete with a `deletedAtMs` column is simplest.
- `collection` is a stable name per table: `contacts`, `interactions`, `places`. 1 to 64 of `a-z0-9._-`. Never use a name starting with `_ks.`.
- `id` is the row's own stable id (a UUID). 1 to 128 bytes, with no control or bidi character.
- `body` is the row serialised by the app, usually JSON bytes. The library compresses it when that helps. A sealed record is at most 256 KiB.
- `schema` is the app's payload version. Bump it when the JSON shape changes and migrate on `applyRemote`. A device that meets a schema newer than it understands should keep the bytes and show an "update the app" notice instead of dropping the record.
- `pendingChanges(limit:)` returns dirty rows, oldest first, at most `limit`. The library asks for 200 at a time. A row too large to seal stays dirty and comes first on every call, so the library asks for more rows to reach the valid ones behind it.
- `markPushed(changes)` clears `dirty`, but only where `modifiedMs` still equals the pushed one. A row edited during the push stays dirty.
- `applyRemote(changes)` upserts or deletes the rows and clears their dirty flag. It must not mark them dirty: that would echo the change back. Apply a batch in one transaction.
  **Breaking for adapters:** `applyRemote` must leave a row untouched when the row has a local change not yet pushed. The one exception is a change whose `settles` equals the row's current `modifiedMs`: that is the very edit `resolve` has just settled, and the write goes through. Compare the row's `modifiedMs` with `settles` in the same transaction as the write. An edit made after the check, and before the write, carries another `modifiedMs` and survives. The library sees that row still dirty and keeps the record's base, so the next sync resolves the edit against the remote value.
- `resolve(local, remote)`: for most data `lastWriterWins(local, remote)`. The library names the writer in `local.writerDeviceId` on every call: this device for a pending local edit, the writer of that version when it folds two versions from the folder. A tie therefore breaks the same way on every device. `localDeviceId` only matters for a `lastWriterWins` call made outside `resolve`, where `local.writerDeviceId` may be null. For counters or sets, return `Merged(body)`; the library stores it through `applyRemote` and pushes it.
- `hasPendingChange(collection, id)` is true when that row is dirty. A pulled change to a dirty row is held back, and the next push settles it through `resolve`, so an edit made while a sync runs is never overwritten. The library asks before `applyRemote` and again after it; a row still dirty after the write keeps its base, and the next sync settles it. Answer from an index on the dirty flag; it is called for each pulled record, twice.
- `hasData()` is true when the person has anything worth keeping. It feeds the "this device has data" line on the other device.
- `wipe()` deletes every synced row (not settings, not the database file). The library calls it when the device joins another pool and on `leavePool`.

Records in `_ks.*` collections are reserved. The library refuses an app record in one of them with `ArgumentError`, on every pool. Reserved collections never reach the adapter.

### Sensitivity

`Sensitivity.high` pads the sealed record to the next power of two (at least 4096 bytes), so the server cannot tell a short note from a long one by size. `normal` pads to a Padmé bucket, at most about 12% larger; either way the server learns only the bucket, never the exact length. Use it where size leaks meaning.

| Kind of data | Sensitivity |
| --- | --- |
| Personal details of other people (contacts) | high |
| Places, routes, health | high |
| Ordinary records, settings | normal |

`high` costs up to double the storage for a record. Do not use it for bulk data such as logs.

### Files too large for a record

A record holds at most 256 KiB. A file that does not fit goes in as a blob: `putBlob` stores its bytes as sealed chunks and returns a `BlobRef`. Put the reference in the record's own body, as JSON, and the server never sees the key or the length.

```dart
final ref = await sync.putBlob(bytes, sensitivity: Sensitivity.high);
// The reference goes in the record's body. Sealing covers it like any other field.
final body = utf8.encode(jsonEncode({'title': title, 'file': ref.toJson()}));
// Later, from the record read back in applyRemote:
final file = BlobRef.fromJson(json['file'] as Map<String, Object?>);
final bytes = await sync.getBlob(file);
```

- `putBlob` takes bytes and retries a dropped upload, sending only the chunks the server lacks. `putBlobStream(source, length: n)` reads a stream once and does not resume.
- `getBlob` checks every chunk and the whole file's hash; `getBlobStream` yields the parts as they arrive, and only the final check proves the file, so keep the parts until the stream completes.
- `deleteBlob(ref)` frees the bytes. Delete a blob only when no record still names it.
- Use `Sensitivity.high` for a file whose size would give it away. A high blob holds up to twice the bytes, as padding chunks.
- A blob counts toward the pool quota, and a chunk costs 4 MiB whatever the file's real size. A failed upload deletes its own chunks. To cover a crash mid-upload, keep the id `onStart` hands you until the record naming the blob is saved; on the next start, free leftovers with `deleteBlobId(id)`.
- Chunks go to every store route that is up (server and shared folders) and are read from the first route that has them. A pool with peers alone keeps its blobs on the devices: `getBlob` fetches a chunk this device lacks from a member that is online, checks it, and keeps it for later reads. When no member that holds it answers, it throws `BlobUnavailableException`. `deleteBlob` frees this device's copy only, so call it on each device, for example after a sync applied the delete of the record that named the blob.

The `FakeServer` in `package:kodsync/testing.dart` stores chunks, checks their size, and answers `507 quota_exceeded` past 256 MiB a pool.

## Routes

A pool's routes say where its files live off the devices:

- `PoolRoute.server([origin])`: a Kodsync server. Null `origin` means the app's `SyncConfig.server`.
- `PoolRoute.folder(descriptor)`: a shared folder, opened by the constructor's `openFolder`.
- `PoolRoute.peers()`: the members themselves, over TLS, directly or through a relay.

A pool can mix routes. Every device keeps its replica in its `deviceFolder` and syncs it with each route it reaches. If one route is down, the sync skips it and goes on through the others. The skipped route catches up on a later sync.

```dart
final kit = await sync.createPool(routes: [
  PoolRoute.server(),
  PoolRoute.folder(icloudDescriptor),
]);
```

`createPool` takes `routes:` (default `[PoolRoute.server()]`, the app's server). `routes` must not be empty. `entitlement:` needs a server route. Call `open()` first.

- `addRoute(route)`: every member learns the route at its next sync. The new route gets the pool's files from this device's replica now. A route the app cannot open, such as a folder without an `openFolder`, throws before anything is written. A route that cannot be reached throws after it is listed, and catches up on a later sync. A server route is registered on the server with the pool's genesis entry. A pool lists at most `kMaxPoolRoutes` (8) routes: `addRoute` past it throws `StateError`, `createPool` with more throws `ArgumentError`, and a device that reads more route records than that keeps the routes it holds and takes the rest in record id order up to the cap.
- `removeRoute(route)`: drops the route from the pool. Its files stay where they are. A pool keeps at least one route.
- `moveRoute(from, to)`: puts `to` in the place of `from` in one change, for a server that moved to a new address. `to` is set up as `addRoute` sets up a route, and a server that cannot be reached throws before anything changes. `from` need not answer. Members learn the move through the pool's other routes; a member that reached the pool only through `from` makes the same move itself, so call it on each device when the app learns the new address.
- `PoolMembership.routes` and `welcome.routes` list the routes. Show them as the place where the pool keeps its data: "Server", "Shared folder", "Members directly".
- `SyncReport.routes` is a list of `RouteOutcome(route, error)`, one per store route in the sync, and one for each folder route the app could not open (its `error` is what `openFolder` raised). `error` is null when the route was reached. Show it on a debug screen, and tell the person when a route stays down for a long time.

An app writes its own `FolderStore` for a shared folder. When the store as a whole cannot be reached, throw `RouteUnavailableException`. The sync then skips that route and goes on. A refusal of one file or of a feed's listing is a plain `KodsyncException`, and it refuses only that feed. A listing over the cap throws `FolderLimitException`, and one that cannot be read as names throws `MalformedListingException`. Either one at the top-level `feeds` or `recover` listing is the route's: the route is down for that sync, with the error in `routes`, and the sync goes on through the other routes and the device's replica. During a sync, a server's refusal, an `IncompatibleProtocolException` or a removal claim from one route is that route's too: the sync goes on and `routes` holds it. A sync throws such an error only when every route failed and the first one failed with it. A removal another route claims and the chain proves still ends the pool with `DeviceRemovedException`.

## Screens and the facts each must show

Every number below comes from the library; the app does not compute it.

Screens 3 to 5 use the low-level offer calls. They are the advanced path: `joinPool` and `addDevice` (see [quickstart.md](quickstart.md#4-add-a-second-device)) wrap them for apps that need no more than the QR, the digits and a result. Use the calls below when a screen must show the keyword, pass `deleteOldPoolIfLast`, or show the preview before approving.

### 1. First launch: "Sync this device?"

Shown once, after `open()` while `sync.pool == null` and the person has not declined. Offer three choices:

- Start syncing: `createPool()` for the default server, or `createPool(routes: ...)` for the routes the person picks. Offer only the routes the app gave storage for: a folder route needs `openFolder`.
- Join an existing set of devices: the new-device flow.
- Not now: remember the choice, keep the entry in Settings.

### 2. Recovery kit (after `createPool` and `newRecoveryKit`)

Shown once, with these facts:

- the 24 words, numbered, from `kit.words`
- the pool id `kit.poolId` (`XXXX-XXXX-XXXX-XXXX`)
- the keyword `kit.keyword`: "Every device you add will show these two words"
- "We cannot recover these for you. Write them down."

Make the person confirm before leaving, for example by asking for word 4 and word 19. Do not store the words, screenshot them into the app, or log them.

Replacing a kit takes two calls. `newRecoveryKit()` makes the new words and returns them to show once; the current kit keeps working. Once the person has written the words down, call `confirmRecoveryKit()`: the new kit takes effect, and the old words stop working. The library keeps the pending words in secure storage, so after a restart `pendingRecoveryKit()` returns them to show again (null when none is pending); then call `confirmRecoveryKit()`. `status().recoveryKitPending` is true while a new kit waits for confirmation. Calling `confirmRecoveryKit()` without a pending kit throws `StateError`. Any active member makes a kit; `newRecoveryKit()` throws `KodsyncException` with code `not_permitted` for a device that is no longer a member. After a veto or a completed recovery any member makes the replacement. A recovered device is an active member, so it can confirm its own pending kit.

### 3. New device: showing the offer

`openOffer(adapter: ...)` opens the offer. The new device does not know which routes its pool uses, so it never asks: the offer goes out on every route the device has, and the member's pool takes the one it uses.

- Posted on the offer mailbox of `SyncConfig.server`, or of `server:` for another server. A member whose pool has that server route reads it there.
- Served on a listener at this device's network addresses, which the library finds itself and the QR names. A member whose pool has a peers route dials it directly. This runs unless `directJoin` is `false`.
- Written into each of `joinFolders`. A member whose pool has that folder route reads it from the folder.

A route that fails is left out: with the server down, the direct and folder routes still carry the offer. `openOffer` throws the server's error only when no route works. `offer.server` is null when the offer could not be posted there.

An app that promises device-to-device sync with no server passes `viaServer: false` to `openOffer` or `joinPool`. The offer then contacts no server: no mailbox post, no address post, and the QR names none. Only a member that reaches the device directly, or shares one of `joinFolders`, can answer. With neither open, `openOffer` throws `DeviceUnreachableException`. Show:

- the QR from `offer.qrText`, drawn with a QR package such as qr_flutter
- the time left, from `offer.expiresAt`
- "Open the app on a device already syncing and scan this."

There is no code to type: the QR carries a 256-bit secret. Do not offer a text fallback, and do not log or copy `offer.qrText`.

Make a new offer every time the screen opens and call `cancelOffer` when it closes. Run `waitForWelcome(offer, cancelled: () => closed, onDigits: showDigits)` while it is open. The first answer on any route fixes the route, and the others close at once: only the member that answered can complete the join. Once a member answered, it calls `onDigits` with the six confirmation digits: show them at once, with "Does your other device show the same digits?" and Yes and No. The member's screen shows its own digits; the person compares the two. On No, call `cancelOffer`: a device that answered the QR in the member's place shows other digits, or the member shows none. If `waitForWelcome` returns null, the offer expired or was cancelled: offer a new one. A step that fails on the network can be called again with the same `offer`: the library resends the same bytes, which the server accepts again.

### 4. Member device: scanning

Scan with a scanner package such as mobile_scanner and pass `barcode.rawValue` to `readOffer(qrText)`, which takes only the QR text. The member's pool picks the route: a server route reads the offer from the mailbox, a shared folder route reads it from the folder when the new device wrote it there, and a peers route dials the new device at the addresses the QR names. When no address answers, `readOffer` throws `DeviceUnreachableException`: the two devices are not on one network. To explain a code before any request, read it first with `OfferCode.parse(text, expectedApp: appId)`: it gives the offer's `app`, its `server` (null for the app's default) and `direct` (whether it names addresses of the new device), and nothing secret. A code this app cannot use throws `InvalidCodeException` whose `code` says why: `not_a_code`, `other_app`, `unsupported_version`, `server_not_allowed` or `invalid_code`. Show the preview before anything is sent:

- the new device's `name` and `platform`
- whether it `hasData`: "It has data. Joining erases it."
- which pool it is in now: `currentPoolKeyword`, or "no pool" when null
- when `compatibility` is not `ok`, the reason (see [Errors to messages](#errors-to-messages)) and no Approve button

"Joining always erases the new device's data" is shown every time. On Approve call `approveOffer(preview)`, which returns a `Future<OfferApproval>`. It posts only this member's answer: no key leaves the device yet. Then call `confirmationDigits(approval)`, which returns a `Future<String>` of six confirmation digits (for example `605 970`). It waits until the new device has revealed its nonce, so start it right after `approveOffer` and show a waiting state until it completes. Show the digits large with "Do both devices show these digits?" and two buttons. Only on Yes call `admitDevice(approval)`, which seals the pool's keys to the new device and posts the welcome. `approveOffer`, `confirmationDigits` and `admitDevice` can each be called again with the same arguments after a network failure; a retry completes the same step and seals nothing twice. A peer offer whose welcome never arrived (the session dropped while `admitDevice` sent it) cannot be retried that way: `admitDevice` throws, and a retry throws `KodsyncException` saying the device is no longer connected. Tell the person to make a new offer on the new device; the member welcomes it again without a second admission. On No, send nothing and tell the person to cancel on the new device: someone else may have relayed the code. Then run `waitForJoin(preview, cancelled: ...)`, which returns true once the new device is admitted and its first segment is stored on a route. A peers-only pool returns once the device is admitted. Then show the pool keyword `sync.pool!.keyword` with "Check that the new device shows the same two words."

### 5. New device: confirmation

When `waitForWelcome` returns a welcome, show before accepting:

- the digits `welcome.digits`, the same ones `onDigits` already showed: "These must match the digits on your other device." Ask the person to confirm. Someone who answered the QR first produces other digits.
- the keyword `welcome.keyword`: "These must match the two words on your other device."
- who invited it: `invitedByName`, and when (`invitedAtMs`)
- where the pool keeps its data: `welcome.routes`, shown as in [Routes](#routes)
- if `replacesPoolKeyword != null`: "You are leaving the pool with the words <that keyword>. Its data on this device will be erased." And, when the person asks, a checkbox "Delete that pool from the server if I am the last device" bound to `deleteOldPoolIfLast`.
- if the adapter `hasData()`: offer a backup first (below)
- Accept and Cancel. Cancel changes nothing. Enable Accept only after the person confirmed on this device that the digits match.

The welcome is accepted only if it comes from the pool, member and signing key that answered, and the chain lists that key for the member. One from anyone else throws `IntegrityException`.

`acceptWelcome(welcome, digits: ..., adapter: ..., deleteOldPoolIfLast: ...)` takes the digits the person confirmed and throws `DigitsMismatchException` on any difference, so it never accepts silently. A failure before the join changes this device leaves the old pool and data in place, and the same call can be made again. Once the old pool is left (or there was none), the welcome is spent: a second `acceptWelcome` with it throws `StateError`. A failed leave of the old pool leaves the welcome usable, so the same call can be made again. Then check `pool`. When it names the welcome's pool the join landed, so call `sync(adapter)` to finish the first sync that failed. Otherwise make a new offer. `acceptWelcome` syncs the pool once before it returns, so the app has its data when the join returns. Show progress and the retry.

Offer API in short: `JoinOffer` (from `openOffer`) has `qrText`, `offerId`, `expiresAt` and `server`; its other fields are library internals. An app that talks to the HTTP API itself follows [protocol.md](protocol.md). The QR text is version 3: besides the secret it carries the new device's addresses and the SHA-384 of its TLS key, which the member pins. A device that runs an older version answers a version 3 code with `unsupported_version`.

### 6. Backup offer

Before a device joins another pool, or at any time from Settings:

```dart
final key = await BackupKey.generate();
final bytes = await SyncBackup.seal(
  body: myExportBytes,
  key: key,
  header: BackupHeader(
    protocol: sync.pool?.protocol ?? kProtocolVersion,
    library: kLibraryVersion,
    app: 'notes',
    client: 'notes/$version',
    schema: kSchema,
    createdAtMs: DateTime.now().millisecondsSinceEpoch,
    device: sync.device.id,
    poolId: sync.pool?.poolId,
    poolKeyword: sync.pool?.keyword,
  ),
);
```

The backup's 24 words are its key, so nothing is stretched. Show `key.words` once, like a recovery kit, and let the person share the file. Anyone can read the header with `SyncBackup.readHeader` (app, schema, date, pool keyword) without the words. Restore with `BackupKey.fromWords` and `SyncBackup.open`. An app that already holds a key can use `BackupKey.fromBytes`, which takes 64 bytes. `BackupKey.dispose()` wipes the key bytes once the app is done; the words string is the app's to drop. The header's pool id and keyword name the pool the backup was taken from. `SyncBackup.open` does not compare them with the device's pool: a backup restores onto any device, and a device may hold no pool. An app that restores into a pool compares `readHeader(bytes).poolId` with its own pool first.

### 7. The keyword, both places

The keyword is the person's check that the right device joined the right pool. It appears on: the member's screen after approval, the new device's confirmation, and permanently in Settings next to the device list (`sync.pool!.keyword`).

### 8. Devices (Settings)

`status()` returns the pool with its members. Per member show `name` (null means unverified), `platform` (empty while the device has written no member record), `client`, `library`, a badge for `isThisDevice`. Removed members have `status` `removed`: list them as removed, not active. `verified == false` means the verified chain does not list this device as active with these keys: show it as "unknown device", and offer Remove, never trust it. Removing calls `removeDevice(id)`; tell the person that the key changes at the next sync.

Also show `recordCount` and `bytes`, and `serverWarnings` when it is not empty.

### 9. Leaving and deleting

- `leavePool(adapter: ..., deletePoolIfLast: ..., wipeLocalData: ...)`: ask whether to keep the local data. With `wipeLocalData`, a failed wipe keeps the pool on this device with its wipe pending: the next `sync` finishes the wipe and forgets the pool. Keeping it means the data stays as an unsynced copy. Any device may leave while others remain; the pool goes on without it, and a remaining member rotates the epoch at its next sync. `leavePool` fails and keeps the pool when the removal reaches no route. A route that is down when it leaves gets the removal from any member that reaches it and another route. With peers alone, the removal reaches the pool when one member takes this device's feed through it, in a session this device runs with it. Until one does, the call throws and keeps the pool. A member that took the feed has dropped this device, so a retry reaches the rest and skips it. A join that replaces a peers-only pool leaves that pool the same way. A server that already refuses the device after its removal counts as done.
- `forgetPool(adapter: ..., wipeLocalData: ...)`: drops the pool on this device only, with no network or folder access. Offer it when `leavePool` fails because the server or folder is gone for good. The other devices still list this one until a member removes it. Local data stays unless `wipeLocalData` is set; with it, a failed wipe keeps the pool with its wipe pending, as `leavePool` does.
- `deletePool()`: deletes the pool's files on each server and shared folder route for every device. State it plainly and ask twice. Local data on this device stays. It fails, writing nothing and keeping the pool, while any route cannot be reached: a route that missed the delete would keep the pool for the members that read it alone. Offer `removeRoute` for a route that is gone for good. With peers alone, the tombstone is written first, then every other active member must take it. A member that takes it forgets the pool. While one is missed, the call throws and keeps the pool, and a retry reaches the members still missing it.
- `deletePoolIfLast` on `leavePool`, and `deleteOldPoolIfLast` on `acceptWelcome`, delete the pool as `deletePool` does when this device is its last active member.

### 10. Recovery

A field for the pool id and 24 words. The words give the kit's id; the library reads the pool through a route and opens the sealed kit package, so recovery needs the network.

Recovery is two steps, with a wait between them. Unlike a join, the recovering device has only the words, so the person says where the pool lives with `route:`: `PoolRoute.server()` (the default), `PoolRoute.folder(descriptor)`, or `PoolRoute.peers()`. The route must be one the pool uses. A folder descriptor must open through `openFolder`.

1. `recover(poolId: ..., words: ..., route: ...)` opens the attempt and returns a `RecoveryAttempt` (`deviceId`, `client`, `platform`, `startedAt`, `completesAt`). On a member, `client` and `platform` are null: the recovery entry names only the device and its keys. Nothing is wiped and the device gets no data. Tell the person the pool will open at `completesAt`.
2. `completeRecovery(poolId: ..., words: ..., adapter: ..., route: ...)` after `completesAt`, with the words again: the library keeps none. It wipes this device's data, joins the pool and makes this device an active member. It returns a `PoolMembership`. Show its `keyword` and ask the person to compare it with a device they trust, or with the kit they wrote down. Then `sync`. Before `completesAt` it throws `KodsyncException` with code `recovery_waiting`. Calling it again is safe. A peers-only pool also needs a member to countersign the recovery first, and so does any pool where a member first saw the start late: that member contests it until its own 72 hours have run, and `completeRecovery` throws `recovery_waiting` until it countersigns. A chain that does not admit this device for any other reason throws `IntegrityException` with code `recovery_not_admitted`.
3. The words just used are spent: they recover nothing more. `completeRecovery` has already drawn new words. Show `pendingRecoveryKit()` once, then call `confirmRecoveryKit()` after the person has written them down. Until then the pool cannot be recovered, and `status()` reports `recoveryKitSpent`.

The wait is measured on the route's clock: the server's write time for a server route, the folder provider's time for a folder route. It is never the device's clock. The wait is 72 hours, fixed in the library. The server enforces none, and no `Kodsync` option changes it. A test server that completes recoveries at once is driven by moving `FakeServer`'s clock with `advanceClock`.

A member sees an open attempt in `status()` (`recoveryAttempt`) and in each `SyncReport`. A member never starts one itself, so an attempt there is a use of the kit: show it loudly with two actions. `vetoRecovery(deviceId)` refuses the device; `vetoRecoveryAndReplaceKit(deviceId)` refuses it and makes the new kit's words in one call, returning the new `RecoveryKit` to show once. Call `confirmRecoveryKit()` after the person has the words; until then the vetoed kit stays in place. Until a new kit is in place no recovery starts.

A start is contested only when another device's write lands on the route between the start and the completion. A device that lost every other device can still recover once the wait passes.

`checkRecoveryWords(words)` answers whether the words are this pool's kit, for a "check my kit" screen. It derives the keys on the device and sends nothing.

`status().singleActiveDevice` is true when one device is the whole pool. Warn the person then: losing that device loses the pool unless the kit works.

`status().lastFullSync` is when this device last read the pool to its end. Show it where the person could act on stale data (for example "Last synced 3 days ago"). `status().writesHeld` is true while a rotation is due and has not landed, or while the latest read is one this device refused (a `staleChain` refusal): new changes stay on this device until it does. Say so, and say that a member who is online can finish it.

## Errors to messages

| Source | Tell the person |
| --- | --- |
| `InvalidCodeException` | "That QR is not valid. Scan again, or make a new one on the other device." With `code == 'other_app'`: "That code is for another app." With `unsupported_version`: "That code is from another version. Update the app on both devices." |
| `DeviceUnreachableException` from `readOffer` or `addDevice` | "Cannot reach the new device. Put both devices on the same network and try again." |
| `BlobUnavailableException` from `getBlob` | "This file is on another device. Open the app on that device, then try again." |
| `DigitsMismatchException` from `acceptWelcome` | "The digits do not match. Cancel and start again on both devices. If you did not scan it yourself, someone else may have answered." |
| `WrongRecoveryWordsException` (an `InvalidCodeException`) from `recover` or `completeRecovery` | "These words are not this pool's recovery kit." |
| `KodsyncException` with `code == 'recovery_waiting'` | "This recovery is not open yet. Come back at `completesAt`, or later." A peers-only recovery, or one a member first saw late, also waits for a member's countersign. Retry `completeRecovery` later; nothing is lost. |
| `IntegrityException` with `code == 'recovery_wraps_incomplete'` | "The pool's files for this recovery are not all here yet. Retry `completeRecovery` later, or from another device; nothing is lost." |
| `KodsyncException` with `code == 'kit_spent'` | "These words have already recovered the pool once. Ask a member to make a new kit, then try again." |
| `KodsyncException` with `code == 'no_recovery'` | "No recovery is open for this device. Start it again with the words." |
| `KodsyncException` with `code == 'not_permitted'` | "Only an active member of this pool can do that." Covers making a kit, removing a device and deleting the pool, when this device is no longer a member. Any active member may do these. |
| `KodsyncException` with `code == 'no_member_answers'` (peers route) | "No other device of this pool could be reached. Open the app on another device and try again." Not an error in the pool. |
| `FolderRequiredException` (`code == 'folder_required'`) | From `open()`: a bug in the app. The constructor lacks a `deviceFolder` (every pool) or an `openFolder` (a pool with a folder route). Pass it; do not show the first-launch prompt. From a create, join or recovery: "This version of the app cannot use that route." |
| `UnreadableStateException` from `open()` (`code == 'unreadable_state'`) | The stored device key or pool is in a form this release cannot read, such as one an earlier build wrote or a damaged store. "Sync was reset on this device. Add it to your devices again." Call `resetDevice()`, then `open()`: the device gets a new identity and joins by offer. Local app data stays. |
| `KodsyncException` `the chain entry did not land` | A removal, leave, kit, veto or delete lost its seq to other members' changes three times in a row. Nothing was forgotten. "The pool is busy. Try again." |
| `StateError` before `open()` | A bug in the app: call `open()` first. |
| `OfferExpiredException` | "That QR expired. Make a new one on the other device." |
| `OfferTakenException` | "Another device already answered this QR. If that was not you, cancel on the new device and start again." Thrown by `readOffer` when the offer was already answered. |
| `AlreadyInPoolException` | "This device already syncs here." (offer flow) or "Leave the current pool first." From `joinPool` without `confirmReplace` on a device already in a pool: a bug in the app, pass `confirmReplace`. |
| `NotInPoolException` | Show the first-launch prompt. |
| `DeviceRemovedException` | "This device was removed from the pool." See removed devices. Thrown only after the removal the server sends checks against the chain this device verified. A server alone cannot remove a device. |
| `IncompatibleProtocolException` | Compare `poolProtocol` with `deviceMin` and `deviceMax`. From `acceptWelcome` and `joinPool` the range is this device's: above it, "Update the app on this device"; below it, "Update the app on your other devices". From `approveOffer` and `addDevice` the range is the joining device's: above it, "Update the app on the new device"; below it, "Update the app on this device and your other devices". |
| `IntegrityException` from `sync`, `acceptWelcome` or `recover` (chain refused: a rollback, a fork, a broken entry, a welcome that names another chain entry, an inviter not active at its head, or a device the chain does not admit) | "The pool's records could not be verified. Stop and report it; do not retry on this device." Nothing past the last good entry is stored. |
| `IntegrityException` with `code == 'removal_unproven'` | A route says this device was removed, but the removal is signed by a member this device's chain does not show as active, so it cannot be checked. With another route reached, the claim is that route's `RouteOutcome.error` instead, and the sync does not throw. The pool keys are kept. Show "This device may have been removed from the pool by a device it has not heard from." Offer to leave with `forgetPool`; do not wipe without the person's choice. |
| `IntegrityException` with `code == 'rolled_back'` | A route showed less than this device has already seen. Nothing was changed. Show "The data on the sync route is older than this device has seen. Try again later, and contact support if it keeps happening." Log the message. |
| `IntegrityException` | "Data from the server did not check out. Nothing was changed. Try again, and contact support if it keeps happening." Log the message; never the data. |
| `IntegrityException` with `code == 'blob_missing'` | The file is gone or incomplete. Show that the attachment cannot be opened. |
| `SyncApiException` `rate_limited` (429) | "Too many tries. Wait `details['retryAfter']` seconds." From `sync`, the refusal is on the route instead: see the next row. |
| `RouteOutcome.error` is a `RouteUnavailableException` with `code` `rate_limited`, `server_busy` or `quota_exceeded` | A sync does not throw for one route. The route's `error.code` names the refusal and `error.cause` is the `SyncApiException`, whose `details` hold `retryAfter` or `limit`. `quota_exceeded` (507): "The pool is full on the server." Show `limit`. Other routes still sync. |
| `SyncApiException` `quota_exceeded` (507) | Outside sync: "The pool is full." Show `details['limit']`. |
| `pool_not_found` | "This pool no longer exists on the server." |
| `SyncApiException` `entitlement_required` (403) | Only from `createPool`. Show the paywall. If the person already paid, the backend's token was refused: retry once, then report it. |
| `SyncApiException` `pool_creation_closed` (403) | Only from `createPool`, on a server that is not open to pool creation. Not a paywall: report it as a server setup problem. |
| `SyncApiException` `protocol_retired` (426) | "Your pool uses a retired format." Read only; offer a backup. |
| `SyncApiException` `protocol_unsupported` | Mapped to `IncompatibleProtocolException`. |
| `SyncApiException` `body_too_large` or `file_too_large` (413) | A request or file is too big for the server (a JSON body over 1 MiB, a file over 8 MiB). The library refuses that one file and goes on. Log which collection or blob. A file too large is a bug in the package; log it. |
| `SyncReport.oversized` not empty | A record is too big to sync (a sealed record is at most 256 KiB). Each entry names the collection and id. The record stays dirty and the rest of the batch syncs. Log which collection; the app should keep records under 256 KiB sealed. |
| `SyncApiException` `server_busy` (503) | "The sync server is busy. Trying again shortly." Retry after `details['retryAfter']`. From `sync`, read it on the route's `error.cause`. |
| `ImpostorOfferException` (an `InvalidCodeException`) from `approveOffer` | "This QR belongs to a device pretending to be one of yours. Do not add it." |
| `RouteOutcome.error` is a `RouteUnavailableException` without a `code` | The route could not be reached: no DNS answer, a refused connection, a server that does not answer within `SyncConfig.requestTimeout`, or a TLS handshake that broke off. A sync does not throw for it; other routes still sync. A TLS pin or certificate that does not match, or a peer that breaks the protocol, is not a route failure and is never reported as one: the error goes to the caller. "Could not reach the sync server." Retry later; never wipe on a network error. |
| `RouteUnavailableException` from `serverMeta` | "Could not reach the sync server." The connection failed or the server did not answer within `requestTimeout`. Retry later. |
| other `SyncApiException`, and socket or timeout errors from a call outside sync | "Could not reach the sync server." Retry later; never wipe on a network error. |

`KodsyncException.code` is a short string, or null when none is set; branch on it, never on `message`. `SyncApiException` carries `status`, `code`, `message` and `details`; branch on `code`, show your own translated text, never the English `message`.

## Removed devices

When any call throws `DeviceRemovedException` the library has already deleted the pool keys and the sync state. It did not touch the app's data: that decision is the app's. A removal on any route throws `DeviceRemovedException` the same way. The library never wipes on its own.

- Ask "This device was removed from your pool. Erase the synced data on it?" and call `adapter.wipe()` on confirm. Offer "Keep a local copy" too.
- Default to erasing when the data concerns other people (contacts, shared places) or is sensitive; the person removed this device on purpose or lost control of it. Otherwise default to keeping a local copy.

After either, fall back to the first-launch prompt.

## Versioning

- A pool keeps the protocol it was created with. This library has no upgrade call; a pool above the protocol this library reads (`kProtocolVersion`, which is 2) throws `IncompatibleProtocolException` until the app is updated.
- After a `426 protocol_retired` the pool is read only. Reads still work, so offer a backup.

## CNSA 2.0 only

Every key, seal, signature and transport uses CNSA 2.0 algorithms and nothing else: ML-DSA-87, ML-KEM-1024, AES-256-GCM and SHA-512, in CMS containers and TLS 1.3 (see `docs/security.md`, Cryptographic inventory). There is no switch to turn it on or off. The cryptography is not in a FIPS 140-3 validated module.

An app that seals its own data, outside a pool, can use the same primitives from `package:kodsync/crypto.dart`: `KemKey` and `encapsulate` (ML-KEM-1024), `aes256GcmSeal` and `aes256GcmOpen` (32-byte keys), `hkdfSha512`, `sha512`, and `OpenSslRandom` for keys and nonces. They run in the OpenSSL the package bundles, so the app needs no second crypto library. The protocol around them is the app's: bind the context in the AAD, and never reuse a nonce under one key.

## When to run `sync`

No background push in v1. Run it:

- after a local change, debounced to a few seconds
- when the app comes to the foreground
- every few minutes while the app is open, or less often while `changes()` runs (below)
- right after `acceptWelcome` and `recover`

### Live changes

`changes()` tells the app that something in the pool may have changed, so it can sync at once instead of waiting for the timer:

```dart
final sub = sync.changes().listen((_) => syncNow());
// later, when the app leaves the screen or goes to the background:
await sub.cancel();
```

`changes()` polls the pool's routes every `pollEvery` (default 30 seconds; under 100 milliseconds it throws `ArgumentError`). It emits `resync` first. After that it emits `membership` when the epoch, the rotation flag or the active members change, and `records` when any record's heads change. Each event means that something may have changed: call `sync` on it. Events carry no content, so the kind is for logs and screens only; every kind is answered the same way. A read that fails (a refused or unreadable route) is emitted as an error, and polling continues. A pool that is gone ends the stream with `NotInPoolException`. Keep the timer too: it covers an app whose polls fail for a long time.

Cancel the subscription when the app no longer needs it. Polling stops at once.

The library queues `sync` calls itself: a second call waits for the first. `changes()` runs beside sync: its reads wait their turn in the same queue, so a poll never changes the route state a running sync reports. `status()` does not wait in that queue. While another call holds it, `status()` answers at once from the last folder read that settled, with the pool's current in-memory state, so the member list stays on screen during a long sync. Its `refusals` and `silentMembers` are then those of that read. Before any read settled, or when the queue is free, it reads the folder as usual. A Kodsync call from inside an adapter callback throws `StateError`: the adapter runs inside a sync, so call back only after it returns. `sync` is safe to call with nothing to do: it checks the pool, pushes nothing and pulls from the cursor. Show `SyncReport` on a debug screen: `pushed`, `pulled`, `conflicts`, `rotated`, `unreadable`, `oversized`, `routes` and `refusals`. Each refusal is a `FolderRefusal` with `kind` (`malformed`, `forged`, `badSignature`, `changedSegment`, `equivocation`, `broken`, `fork`, `refusedChainEntry`, `overLimit`, `emptied`, `staleChain`), `deviceId` (null when the refusal has no device) and `seq`. Show `refusals` to the person when it is not empty, and log it. A refused feed's records are missing from the pool view until the cause is fixed, so an `equivocation` or `forged` entry is a security event. A rollback throws `IntegrityException` from `sync` and `status`. `status().refusals` holds the refusals of the last read.

A `changedSegment` refusal comes only from a full check, which runs once every 24 hours per pool (`docs/security.md`, Changed segments). A `fork` refusal means two valid chain entries extend one head: a device signed two histories, or two members raced. Show it as a security event ("This device and another one were shown different histories of the pool. Stop and report it.") and never try to repair it. `status().recoveryKitOld` is true once the kit is more than a year old: ask the person to make a fresh one with `newRecoveryKit`.

- `writesHeld` is true when this sync kept local changes pending because a rotation is due (see Security, Withholding). Nothing is lost; the changes are pushed when the rotation completes.
- `unreadable` counts pulled heads that did not open. A head that fails under a key this device holds is skipped, so one bad head cannot stop sync. A head sealed under an epoch this device lacks holds its record until the key arrives, and is counted too. Above zero, log it: a faulty client or a route that tampers.
- `oversized` lists rows too large to sync even compressed (a sealed record is at most 256 KiB). They stay dirty and the rest syncs. Split them or keep them out of sync.

A sync with `rotated == true` means a device was removed since the last one and this device changed the key. The first sync after a removal can therefore take a little longer.

## Shared folder routes

A folder route is a shared folder the person controls. The pool's files live in it, and every device reads and writes it through `openFolder`.

- Create: `createPool(routes: [PoolRoute.folder(descriptor)])`, alone or with other routes. The constructor's `openFolder` opens the folder from that descriptor on every device.
- Join: the same `joinPool` as for any pool. The member reads its offer from the folder when the new device reaches the folder through `joinFolders`; otherwise it dials the new device's addresses. The welcome carries the routes, so the new device opens the folder with no typing. A new device that neither reaches the folder nor shares a network with a member cannot join until one of the two holds.
- Recover: `recover(..., route: PoolRoute.folder(descriptor))` and `completeRecovery(..., route: ...)` read and write the folder.
- `status()`: `members`, `currentEpoch`, `singleActiveDevice` and `rotationDue` come from the verified chain. `refusals` and `silentMembers` come from the last read. `lastFullSync` is set by `sync`, not by `status`. Each member's `lastSeen` is when this device's sync first read that member's newest segment, on this device's clock; null when it holds none. A segment carries no time, so it says when the member's last write arrived here, not when it was made.
- `SyncReport.refusals` and `status().refusals` carry `FolderRefusalKind.emptied` when the folder holds no feed while this device's archive does. Nothing is wiped and the refusal is not a rollback; restore the folder from a member's copy.
- `deletePool()` by any active member appends a delete entry to its own feed, then removes every other file in the folder. That one segment stays as the tombstone, so a folder with the tombstone alone still reads as deleted. Each device that reads the tombstone forgets the pool and gets `DeviceRemovedException`; the app decides whether to wipe its data. A device that is no longer a member cannot delete the pool. The tombstone carries a copy of the deleter's chain, so a device applies it even when it never read the deleting member's admission. A delete that loses its seq to a concurrent change is written again on the new head before any file is removed.
- Blobs work as on a server route. The chunks are files under `blobs/<blobId>/`. A chunk is write-once, and a name that already holds other bytes fails the put. A read fails on a missing chunk, a chunk that does not open, or a file that does not match the blob hash. A retried upload skips only the chunks the folder lists and returns at full size on a read back. Delete removes the blob's folder.

## Peer pools

A peer pool keeps its data on the devices. Its records move between devices over direct sessions. A peers route needs no server route. When the pool has no server route, a server, if one is reachable, only helps devices find each other: it relays and holds rendezvous entries, and it never sees a pool, a chain, a record or a blob. With no server reachable, the pool is created, paired and synced on the local network. Use it when the person wants no server copy, and accept the limits below.

A peer pool recovers with its kit like any other, through `route: PoolRoute.peers()`. Recovery completes only when a member countersigns the recovery. The recovering device needs a member reachable at a remembered or rendezvous address.

### What the app must do

- **A directory on each device.** Give the constructor a `deviceFolder`: a `FolderMode` over a folder the device owns, the same one on every start. On the VM the package ships it:

  ```dart
  import 'package:kodsync/directory.dart';
  import 'package:kodsync/kodsync.dart';

  final folder = FolderMode(
    store: DirectoryStore('$appSupport/kodsync-device'),
    archive: DirectoryFeedArchive('$appSupport/kodsync-device'),
  );
  ```

  The archive is the device's record of what it verified. Losing it makes the folder look like a rollback, which is refused. The library keeps each pool's records apart in it, so the same archive serves every pool the device is ever in.
- **Create or join.** `sync.createPool(routes: [PoolRoute.peers()])` makes the pool. A new device joins with the same `joinPool` as for any pool. It listens on every interface for the offer, and the QR code names each address it has, IPv4 first, up to eight. The device also posts them on the server's rendezvous, so a member that cannot reach the QR's addresses still finds them. The server sees one sealed blob under a topic it cannot link to the pool. With no server reachable, or one that runs without rendezvous, the join still works: the member dials the QR's addresses, all at once, and keeps the first that answers.
- **Serve in the foreground.** A device answers peers only while it runs `servePeers`:

  ```dart
  final server = await sync.servePeers(adapter: adapter);
  // on background or exit:
  await server.close();
  ```

  `servePeers` finds this device's network addresses and listens on every interface, on the port this device last listened on, its offer included, or a free port when that one is taken. Keeping the port lets members reach the device where they last did. Pass `host:` to listen on one address alone, and `port: 0` for a free port every time. Its `endpoints` are what the device posts in its presence. Only one server runs per device, and a second call throws.
- **Leave, delete and remove with peers alone.** `leavePool` and `deletePool` need members online, as above: they throw and keep the pool when none is reached. `removeDevice` writes the removal to the calling member's feed, and each other member learns it at that member's next exchange with it, which a `sync` runs. A member that is gone for good cannot take a delete, so another member removes it with `removeDevice` first.
- **Sync when it helps.** Call `sync(adapter)` when the app comes to the foreground, after a local change, and on a timer while the app is open. Each call posts this device's presence, dials up to four peers that the server or the device's memory names, merges what arrived and pushes local changes into the device's own feed. Read `SyncReport.peers` for each exchange: `report` on success, `error` when no address answered or the peer refused. A peer that fails does not stop the others. A route that cannot be reached is in `SyncReport.routes`, not an error.

- **Learn of sessions.** `servePeers` returns a `PeerServer`. Its `sessions` stream reports each inbound session that ran an exchange or failed, as a `PeerSessionEvent`: the member the handshake named (null when it named none), the `report` on success, whether the exchange changed which devices are active (`membershipChanged`), and the `error` on failure. A `DeviceRemovedException` error means this device was removed or the pool was deleted, and it has forgotten the pool. A session that only serves a blob chunk, the epoch wraps or a recovery snapshot reports nothing on success. A failure of the listener itself is reported the same way, with `error` set, and the server then closes, so `servePeers` can be called again. `close()` ends the stream, and waits up to 10 seconds for sessions already running, so the adapter is not called after it returns unless one runs longer. Without a listener, the app learns of such changes at its next `sync`.

### Limits to state to the person

- **Both devices must be online at once.** Data moves only in a session. A phone asleep in the background is not reached, so a pool that needs its data everywhere also needs a server or folder route.
- **Reachability.** Peers dial the addresses in the presence. Two devices on one network reach each other directly. Across the internet they reach each other directly only where the address is reachable (port forwarding or a VPN). Otherwise they use the server's relay, which needs the server to run with `KODSYNC_PEERS=true`. A hole punch then upgrades a relayed session to a direct one when both NATs allow it. A symmetric NAT stays on the relay. Without a relay, a device behind a NAT with no forwarding is not reached from outside its network.
- **The server learns some things.** It learns that some devices are online at some addresses, at what times, and how often they post. It learns nothing about records, members or keys.
- **Pairing needs both screens.** The QR code carries the offer secret, the fingerprint of the new device's key and its addresses. Show it only to the member who will approve, and check the six digits as for any join.
- **Files need their holder online.** A pool with peers alone keeps its blobs on the devices. A member reads a blob it lacks only while a device that holds it is online, and then keeps a copy. Each device frees its own copy with `deleteBlob`.

## Entitlement gate

A server that gates pool creation sets `KODSYNC_ENTITLEMENT_KEYS=app=<b64u public key>` and `KODSYNC_PUBLIC_ORIGIN=https://sync.example.com` (see `docs/protocol.md`, "Entitlement gate on pool creation"). A self-hosted server leaves the keys unset; creation then needs `KODSYNC_OPEN_POOL_CREATION=true` on the server, or `createPool` throws `pool_creation_closed`. Only `createPool` is gated. Joining, recovery and syncing in an existing pool are not.

The app passes a callback. It gets the pool id about to be created and the server's origin, and returns the token from the app's own backend. The token names that origin as `aud`, so it cannot create pools on another server:

```dart
await sync.createPool(
  entitlement: (poolId, origin) => backend.mintSyncEntitlement(poolId, origin),
);
```

On a gated server without a valid token, `createPool` throws `SyncApiException` with `code == 'entitlement_required'`. Show the paywall, not a sync error. Nothing is stored locally on failure.

The backend mints after its own purchase check. Its key is an ML-DSA-87 key (FIPS 204), a CNSA 2.0 algorithm, from a 32-byte seed kept apart from any other key the backend holds. The token is one base64url segment, without padding: the DER of a CMS SignedData (profile P1, RFC 5652 with ML-DSA-87 as RFC 9882 defines it) whose signed content is `kodsync/2/entitlement\n` followed by the payload JSON `{"app","aud","poolId","exp"}`. `app` is the app id, `aud` the server's origin, `poolId` the pool about to be created and `exp` the expiry in Unix seconds. The server refuses a token whose `exp` is more than 1 hour ahead, and any extra field. The example below uses `sign_p1` from the `kodsync` library of the `kodsync-server` package in [server/](../server/), which the sync server itself uses. That package is not published, so depend on it by path:

```rust
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kodsync::cms::sign_p1;
use kodsync::sign::SignKey;

pub struct EntitlementKey {
    key: SignKey,
}

impl EntitlementKey {
    /// The 32-byte FIPS 204 key generation seed, kept apart from every other key.
    pub fn from_seed(xi: [u8; 32]) -> Self {
        Self { key: SignKey::from_seed(&xi) }
    }

    /// The value for `KODSYNC_ENTITLEMENT_KEYS=<app>=<this>` on the sync server.
    pub fn public_b64u(&self) -> String {
        B64.encode(self.key.public())
    }

    /// `aud` is the sync server's canonical origin, the value of its `KODSYNC_PUBLIC_ORIGIN`.
    pub fn mint(&self, app: &str, aud: &str, pool_id: &str, now: i64) -> String {
        let payload =
            serde_json::json!({"app": app, "aud": aud, "poolId": pool_id, "exp": now + 600})
                .to_string();
        let message = [b"kodsync/2/entitlement\n".as_slice(), payload.as_bytes()].concat();
        B64.encode(sign_p1(&self.key, &message))
    }
}
```

A backend in Dart can sign with `SignKey.fromSeed(xi)` from `package:kodsync/src/crypto.dart` and `cmsSign(message, key, Random.secure())` from `package:kodsync/src/cms.dart`; for the same seed both give the same public key.

- Check `pool_id` is 16 Crockford base32 characters before signing. Do not sign anything the client chose beyond that.
- Keep `exp` short (minutes). A token creates one pool, but a short life limits a leaked one.
- To change the key, deploy the new public key to the sync server, then switch the backend. Tokens signed with the old key fail with `entitlement_required` once the server restarts; the app asks again.
- Rate limit the mint route per account. Each token is one pool.

## Depending on the package

Depend on a release tag, not a path or a branch:

```yaml
dependencies:
  kodsync:
    git:
      url: https://github.com/kodsama/Kodsync.git
      path: kodsync
      ref: v1.5.0
```

`pubspec.lock` pins the commit, so every machine builds the same code. Upgrade by moving `ref` to a newer tag after reading `CHANGELOG.md`; a protocol or API break is listed there.

## Upgrading

Every device of a pool runs the same release. This release cannot read a pool that a 1.4 or older build
made: `open()` throws `UnreadableStateException` for a pool an older build stored, and an older build's
feed segments do not parse. Call `resetDevice()`, make a new pool with `createPool()` and join each device
by offer. Local app data stays. The constructor has no `legacyFolder` any more.

## Adopting it in an existing app

For an app that already has a sync stack, the simplest path is a fresh start: no migration of old sync accounts or server data. Local data on each device stays. The first device creates a pool and pushes everything it has. Every other device joins by offer, which erases its synced rows (offer the backup first). A watch or any other device is a full member and joins by offer like a phone.

Order of work, any app:

1. Add the dependency as in [Depending on the package](#depending-on-the-package). Import it with a prefix where names collide: `import 'package:kodsync/kodsync.dart' as ks;`.
2. Write `SecretStore` as above, and give the device a `deviceFolder`.
3. Add change tracking: `modifiedMs`, a dirty flag or outbox, and tombstones. Test it alone before touching sync.
4. Write the `SyncAdapter`. Test it with round trips: push, pull, conflict, delete, `wipe`. `package:kodsync/testing.dart` gives `MemoryAdapter` and `MemorySecretStore` for the app's side, and an in-memory `FakeServer` that speaks the protocol and checks every signature: pass `server.client` as the `httpClient` of two `Kodsync` instances, with any https `server` URL such as `https://sync.test`, to test create, offer, join, recover and sync end to end without a network. Swap `MemoryAdapter` for the app's own adapter once the round trips pass.
5. Put a `Kodsync` provider beside the old sync, behind a build flag. Build the screens in "Screens and the facts each must show".
6. Add the mint route to the app's backend. Run a `kodsync` server beside the backend, with its own database and the backend's public key.
7. Ship with the old sync turned off for new installs. On update, stop the old sync, show "Sync was rebuilt. Set it up again on this device." and offer the first-launch prompt.
8. After the old sync has had no traffic for a release cycle, delete its Dart code, server routes and tables in one change.

Limits that shape the adapter:

- A sealed record is at most 256 KiB, a push at most 200 records, and the server's byte quota applies to the pool.
- A record is one row. Rows that only make sense together (a parent and its link rows) go in one body.
- Ordering across collections is not guaranteed. `applyRemote` must accept a child before its parent.
