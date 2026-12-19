# Integrating Kodsync in a Flutter app

<img src="brand/mark.svg" alt="" height="64" align="right">

This is for any app that integrates Kodsync. The package is Dart over OpenSSL, which it bundles: every cryptographic operation runs in its libcrypto, through `dart:ffi`, and everything platform specific is a small class the app writes.

## Wiring

```dart
final sync = Kodsync(
  config: SyncConfig(
    appId: 'notes',                       // fixed per app, never changes
    server: Uri.parse('https://sync.example.com'), // origin only, no path
    client: 'notes/${packageInfo.version}',
    platform: 'android',                    // a-z0-9-, 1 to 32
    deviceName: deviceName,                 // 1 to 64 characters, what the person sees on the other device
  ),
  secrets: FlutterSecretStore(),
  state: DriftSyncStateStore(db),
  // Only for apps that offer folder or peer pools; see "Storage for every mode".
  deviceFolder: FolderMode(
    store: DirectoryStore('$appSupport/kodsync-peer'),
    archive: DirectoryFeedArchive('$appSupport/kodsync-peer'),
  ),
  openFolder: (descriptor) => FolderMode(
    store: WebDavStore(/* address and login from descriptor */),
    archive: DirectoryFeedArchive('$appSupport/kodsync-folder'),
  ),
);
await sync.open();
```

`SyncConfig` throws `ArgumentError` naming the field when `appId`, `server`, `client`, `platform` or `deviceName` is one the server would refuse: `client` is 1 to 64 printable ASCII characters. An app with only folder or peer pools has no server but still passes a valid `server` URL, for example `https://localhost`; it is never contacted.

Call `open()` once at start up, before any sync screen. On the first run it makes the device identity (the "generated when the app first starts" identity) and stores it under `kodsync.<app>.device`. Keep one `Kodsync` for the life of the app. Every other call before `open()` throws `StateError`, so a missed `open()` is not mistaken for "not in a pool".

### Storage for every mode

The person picks the pool's mode once, when the first device calls `createPool(mode: ...)`. Every
device that joins later follows the pool it joins: it never picks hosted, folder or peer. So an
app that offers several modes gives every `Kodsync` the storage each mode needs, up front:

- `deviceFolder`: a folder only this device uses, kept across restarts. A peer pool keeps its copy
  of the pool here, under `pools/<pool id>/`, so a device that moves to another peer pool keeps
  the same folder. Without it the device cannot create, join or open a peer pool.
- `openFolder`: opens a shared folder from its descriptor, the app's own map that says how to reach
  it (a WebDAV address and login, a path). `createPool(mode: PoolMode.folder, folder: descriptor)`
  takes the descriptor; the library keeps it with the pool's keys and calls `openFolder` on every
  start. One archive serves every folder: the library keeps each pool's part apart. The descriptor reaches each new device sealed in its welcome, so nobody types it twice.
  Without `openFolder` the device cannot create, join or open a folder pool.
- `joinFolders` (optional): descriptors of shared folders this device reaches before it is in any
  pool, such as the app's iCloud container. A new device writes its offer into each, so a member of
  a pool kept there finds it with no network path between the two devices.

`open()` throws `FolderRequiredException` when the stored pool needs storage this instance was not
given, and a create or join that would need it throws the same.

### OpenSSL and trust anchors

Every connection (HTTPS, the relay WebSocket, peer sessions) is TLS 1.3 through OpenSSL, loaded
with `dart:ffi`. The same `libcrypto` does all the package's cryptography: ML-KEM, ML-DSA, AES-256-GCM,
AES key wrap, HKDF, HMAC, SHA-2. So an app needs OpenSSL even when it syncs only a local folder
and never opens a connection. It needs `libssl` and `libcrypto` 3.5.0 or later, the first release
with ML-KEM and ML-DSA. The package refuses an older one with a `TlsFailure`.

The package bundles OpenSSL 4.1.1 itself. Its build hook (`kodsync/hook/build.dart`) adds a
prebuilt library for the target to every Dart and Flutter build: Android (arm64-v8a,
armeabi-v7a, x86_64), iOS device and simulator, macOS (arm64, x64), Linux (x64, arm64) and Windows x64. The hook takes the
files from this repository's GitHub release named in `kodsync/hook/openssl_assets.dart` and
refuses one whose SHA-256 differs from the pin there. Built by `tool/openssl/build.sh` and the
`OpenSSL binaries` workflow, libssl and libcrypto are one library, `libkodsync_openssl`, so no
bundled file depends on another. The app adds nothing; CI loads the downloaded file on Linux,
macOS and Windows on every push.

A local build replaces the download through a user-define in the app's `pubspec.yaml`, naming
the directory `build.sh` wrote into, with one subdirectory per target (`macos-arm64`,
`android-arm`, and so on):

```yaml
hooks:
  user_defines:
    kodsync:
      openssl: path/to/dist/
```

`openssl: false` bundles nothing, for an app that ships its own OpenSSL, a FIPS 140-3 validated
build for example, and passes its paths in `SyncConfig`.

Three optional `SyncConfig` fields say where the library and the trust roots come from. All
default to null.

- `openSslLibssl`: path to `libssl` 3.5 or later.
- `openSslLibcrypto`: path to `libcrypto` 3.5 or later.
- `trustAnchorsPem`: `List<String>` of PEM certificates that anchor the server's chain instead of
  OpenSSL's default verify paths, for a private CA. The hostname is still checked. The bundled
  proxy serves an ML-DSA-87 certificate that no public CA issues, so a server set up as in
  `server/README.md` needs its CA here.

The order is: the `SyncConfig` paths when set, then the directory in the `KODSYNC_OPENSSL_DIR`
environment variable, then the bundled library, then the platform's default names:

| Platform | Name searched |
| --- | --- |
| macOS | `libssl.4.dylib`, `libcrypto.4.dylib` |
| Linux | `libssl.so.4`, `libcrypto.so.4` |
| Windows | `libssl-4-x64.dll`, `libcrypto-4-x64.dll` |
| Android | `libssl.so`, `libcrypto.so` |
| iOS | the process itself, no path |

On this machine, with Homebrew: `export KODSYNC_OPENSSL_DIR=$(brew --prefix openssl@4)/lib`.
`tool/check.sh` and `tool/coverage.sh` set it to that Homebrew path when it is unset.

A copy that lives elsewhere, or under another name, goes in `openSslLibssl` and
`openSslLibcrypto`. Both paths are used together; set both or neither. A process loads one explicit pair: a second `Kodsync` given different explicit paths throws `StateError`. A pair loaded from the default names is replaced by the first explicit pair. Plain `http` is accepted
only for loopback hosts.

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

The library uses `kodsync.<app>.device`, `kodsync.<app>.pool` (a pointer naming slot `a` or `b`), the two slot bodies `kodsync.<app>.pool.a` and `kodsync.<app>.pool.b`, and in folder pools `kodsync.<app>.folder-bases` and `kodsync.<app>.folder-publish`. A slot body holds the keys, server, protocol, the verified chain, the member records (sealed name and app-version records only), the recovery kit's id and wrap key, and the folder snapshot sequence. Membership and keys are never read from the member records. Do not copy them into backups or cloud device transfers. On iOS set the keychain accessibility to `first_unlock_this_device` so keys do not migrate to a new phone.

### SyncStateStore over the app database

The library keeps one cursor and one revision per synced record. A sketch with drift, one common Flutter database; any store works:

```dart
class SyncRevs extends Table {
  TextColumn get recordId => text()();
  IntColumn get rev => integer()();
  @override
  Set<Column> get primaryKey => {recordId};
}

class SyncMeta extends Table {
  IntColumn get id => integer().withDefault(const Constant(1))();
  IntColumn get cursor => integer().withDefault(const Constant(0))();
  @override
  Set<Column> get primaryKey => {id};
}

class DriftSyncStateStore implements SyncStateStore {
  DriftSyncStateStore(this.db);
  final AppDatabase db;

  @override
  Future<int> cursor() async =>
      (await db.select(db.syncMeta).getSingleOrNull())?.cursor ?? 0;

  @override
  Future<void> setCursor(int seq) => db.into(db.syncMeta).insertOnConflictUpdate(
    SyncMetaCompanion(id: const Value(1), cursor: Value(seq)),
  );

  @override
  Future<int> rev(String recordId) async =>
      (await (db.select(db.syncRevs)..where((r) => r.recordId.equals(recordId)))
          .getSingleOrNull())?.rev ?? 0;

  @override
  Future<void> setRevs(Map<String, int> revs) => db.batch((b) {
    b.insertAllOnConflictUpdate(db.syncRevs, [
      for (final e in revs.entries)
        SyncRevsCompanion(recordId: Value(e.key), rev: Value(e.value)),
    ]);
  });

  @override
  Future<void> clear() async {
    await db.delete(db.syncRevs).go();
    await db.delete(db.syncMeta).go();
  }
}
```

Keep the state in the same database as the synced tables, in the same transaction scope where you can. A cursor that moved without its records is lost data; a cursor that did not move is only repeated work.

## The SyncAdapter

The adapter is the only place that knows the app's tables.

- Every synced table gets `modifiedMs` (int, set on every local write), `dirty` (bool) and, for deletes, a tombstone row or a pending-delete table. Soft delete with a `deletedAtMs` column is simplest.
- `collection` is a stable name per table: `contacts`, `interactions`, `places`. 1 to 64 of `a-z0-9._-`. Never use a name starting with `_ks.`.
- `id` is the row's own stable id (a UUID). 1 to 128 bytes.
- `body` is the row serialised by the app, usually JSON bytes. The library compresses it when that helps.
- `schema` is the app's payload version. Bump it when the JSON shape changes and migrate on `applyRemote`. A device that meets a schema newer than it understands should keep the bytes and show an "update the app" notice instead of dropping the record.
- `pendingChanges(limit:)` returns dirty rows, oldest first, at most `limit`. The library asks for 200 at a time.
- `markPushed(changes)` clears `dirty`, but only where `modifiedMs` still equals the pushed one. A row edited during the push stays dirty.
- `applyRemote(changes)` upserts or deletes the rows and clears their dirty flag. It must not mark them dirty: that would echo the change back. Apply a batch in one transaction.
- `resolve(local, remote)`: for most data `lastWriterWins(local, remote, localDeviceId: sync.device.id)`. Pass the device id so a tie breaks the same way on every device. For counters or sets, return `Merged(body)`; the library stores it through `applyRemote` and pushes it.
- `hasPendingChange(collection, id)` is true when that row is dirty. A pulled change to a dirty row is held back and settled through `resolve` in the same sync, so an edit made while a sync runs is never overwritten. Answer from an index on the dirty flag; it is called once per pulled record.
- `hasData()` is true when the person has anything worth keeping. It feeds the "this device has data" line on the other device.
- `wipe()` deletes every synced row (not settings, not the database file). The library calls it when the device joins another pool and on `leavePool`.

Reserved `_ks.*` collections never reach the adapter.

### Sensitivity

`Sensitivity.high` pads the sealed record to the next power of two (at least 4096 bytes), so the server cannot tell a short note from a long one by size. `normal` pads to a Padmé bucket, at most about 12% larger; either way the server learns only the bucket, never the exact length. Use it where size leaks meaning.

| Kind of data | Sensitivity |
| --- | --- |
| Personal details of other people (contacts) | high |
| Places, routes, health | high |
| Ordinary records, settings | normal |

`high` costs up to double the storage for a record. Do not use it for bulk data such as logs.

### Files too large for a record

A record holds at most 256 KiB. A file that does not fit goes in as a blob: `putBlob` stores its
bytes as sealed chunks and returns a `BlobRef`. Put the reference in the record's own body, as
JSON, and the server never sees the key or the length.

```dart
final ref = await sync.putBlob(bytes, sensitivity: Sensitivity.high);
// The reference goes in the record's body. Sealing covers it like any other field.
final body = utf8.encode(jsonEncode({'title': title, 'file': ref.toJson()}));
// Later, from the record read back in applyRemote:
final file = BlobRef.fromJson(json['file'] as Map<String, Object?>);
final bytes = await sync.getBlob(file);
```

- `putBlob` takes bytes and retries a dropped upload, sending only the chunks the server lacks.
  `putBlobStream(source, length: n)` reads a stream once and does not resume.
- `getBlob` checks every chunk and the whole file's hash; `getBlobStream` yields the parts as they
  arrive, and only the final check proves the file, so keep the parts until the stream completes.
- `deleteBlob(ref)` frees the bytes. Delete a blob only when no record still names it.
- Use `Sensitivity.high` for a file whose size would give it away. A high blob holds up to twice
  the bytes, as padding chunks.
- A blob counts toward the pool quota, and a chunk costs 4 MiB whatever the file's real size.
  A failed upload deletes its own chunks. To cover a crash mid-upload, keep the id `onStart` hands
  you until the record naming the blob is saved; on the next start, free leftovers with
  `deleteBlobId(id)`.

The `FakeServer` in `package:kodsync/testing.dart` stores chunks and checks their size. It does not
enforce the quota.

## Screens and the facts each must show

Every number below comes from the library; the app does not compute it.

Screens 3 to 5 use the low-level offer calls. They are the advanced path: `joinPool` and `addDevice` (see [quickstart.md](quickstart.md#4-add-a-second-device)) wrap them for apps that need no more than the QR, the digits and a result. Use the calls below when a screen must show the keyword, pass `deleteOldPoolIfLast`, or show the preview before approving.

### 1. First launch: "Sync this device?"

Shown once, after `open()` while `sync.pool == null` and the person has not declined. Offer three choices:

- Start syncing: `createPool(mode: ...)` with the mode the person picks, then the recovery screen below. Offer only the modes the app gave storage for.
- Join an existing set of devices: the new-device flow.
- Not now: remember the choice, keep the entry in Settings.

### 2. Recovery kit (after `createPool` and `newRecoveryKit`)

Shown once, with these facts:

- the 24 words, numbered, from `kit.words`
- the pool id `kit.poolId` (`XXXX-XXXX-XXXX-XXXX`)
- the keyword `kit.keyword`: "Every device you add will show these two words"
- "We cannot recover these for you. Write them down."

Make the person confirm before leaving, for example by asking for word 4 and word 19. Do not store the words, screenshot them into the app, or log them.

Replacing a kit takes two calls. `newRecoveryKit()` makes the new words and returns them to show once; the current kit keeps working. Once the person has written the words down, call `confirmRecoveryKit()`: the server takes the new kit, and the old words stop working. The library keeps the pending words in secure storage, so after a restart `pendingRecoveryKit()` returns them to show again (null when none is pending); then call `confirmRecoveryKit()`. Calling `confirmRecoveryKit()` without a pending kit throws `StateError`. Only the owner makes a kit, spent or not; `newRecoveryKit()` throws `KodsyncException` for anyone else. After a veto or a completed recovery the owner makes the replacement. A recovered device is the owner, so it confirms its own pending kit.

### 3. New device: showing the offer

`openOffer(adapter: ...)` opens the offer. The new device does not know which kind of pool it will join, so it never asks: the offer goes out on every route the device has, and the member's pool takes the one it uses.

- Posted on the server (`SyncConfig.server`, or `server:` for a self-hosted one): a hosted pool's member reads it there.
- Served on a listener at this device's network addresses, which the library finds itself and the QR names: a folder or peer pool's member dials it directly. Only a `Kodsync` given a `deviceFolder` or an `openFolder` listens; an app with hosted pools alone opens no port and its QR names no address.
- Written into each of `joinFolders`: a folder pool kept there reads it from the folder.

A route that fails is left out: with the server down, the direct and folder routes still carry the offer. `openOffer` throws the server's error only when no route works. `offer.server` is null when the offer could not be posted there. Show:

- the QR from `offer.qrText`, drawn with a QR package such as qr_flutter
- the time left, from `offer.expiresAt` (10 minutes when only the server carries it, 15 otherwise)
- "Open the app on a device already syncing and scan this."

There is no code to type: the QR carries a 256-bit secret. Do not offer a text fallback, and do not log or copy `offer.qrText`.

Make a new offer every time the screen opens and call `cancelOffer` when it closes. Run `waitForWelcome(offer, cancelled: () => closed, onDigits: showDigits)` while it is open. The first answer on any route fixes the route, and the others close at once: only the member that answered can complete the join. Once a member answered, it calls `onDigits` with the six confirmation digits: show them at once, with "Does your other device show the same digits?" and Yes and No. The member's screen shows its own digits; the person compares the two. On No, call `cancelOffer`: a device that answered the QR in the member's place shows other digits, or the member shows none. If `waitForWelcome` returns null, the offer expired or was cancelled: offer a new one. A step that fails on the network can be called again with the same `offer`: the library resends the same bytes, which the server accepts again.

### 4. Member device: scanning

Scan with a scanner package such as mobile_scanner and pass `barcode.rawValue` to `readOffer(qrText)`, which takes only the QR text. The member's pool picks the route: a hosted pool reads the offer from its server, a folder pool from its folder when the new device wrote it there, and otherwise a folder or peer pool dials the new device at the addresses the QR names. When no address answers, `readOffer` throws `DeviceUnreachableException`: the two devices are not on one network. To explain a code before any request, read it first with `OfferCode.parse(text, expectedApp: appId)`: it gives the offer's `app`, its `server` (null for the app's default) and `direct` (whether it names addresses of the new device), and nothing secret. A code this app cannot use throws `InvalidCodeException` whose `code` says why: `not_a_code`, `other_app`, `unsupported_version`, `server_not_allowed` or `invalid_code`. Show the preview before anything is sent:

- the new device's `name` and `platform`
- whether it `hasData`: "It has data. Joining erases it."
- which pool it is in now: `currentPoolKeyword`, or "no pool" when null
- when `compatibility` is not `ok`, the reason (see [Errors to messages](#errors-to-messages)) and no Approve button

"Joining always erases the new device's data" is shown every time. On Approve call `approveOffer(preview)`, which returns a `Future<OfferApproval>`. It posts only this member's answer: no key leaves the device yet. Then call `confirmationDigits(approval)`, which returns a `Future<String>` of six confirmation digits (for example `605 970`). It waits until the new device has revealed its nonce, so start it right after `approveOffer` and show a waiting state until it completes. Show the digits large with "Do both devices show these digits?" and two buttons. Only on Yes call `admitDevice(approval)`, which seals the pool's keys to the new device and posts the welcome. `approveOffer`, `confirmationDigits` and `admitDevice` can each be called again with the same arguments after a network failure; a retry completes the same step and seals nothing twice. On No, send nothing and tell the person to cancel on the new device: someone else may have relayed the code. Then run `waitForJoin(preview, cancelled: ...)`, and show the pool keyword `sync.pool!.keyword` with "Check that the new device shows the same two words."

### 5. New device: confirmation

When `waitForWelcome` returns a welcome, show before accepting:

- the digits `welcome.digits`, the same ones `onDigits` already showed: "These must match the digits on your other device." Ask the person to confirm. Someone who answered the QR first produces other digits.
- the keyword `welcome.keyword`: "These must match the two words on your other device."
- who invited it: `invitedByName`, and when (`invitedAtMs`)
- where the pool keeps its data: `welcome.mode` (hosted, folder or peer), which `sync.pool!.mode` reports after the join
- if `replacesPoolKeyword != null`: "You are leaving the pool with the words <that keyword>. Its data on this device will be erased." And, when the person asks, a checkbox "Delete that pool from the server if I am the last device" bound to `deleteOldPoolIfLast`.
- if the adapter `hasData()`: offer a backup first (below)
- Accept and Cancel. Cancel changes nothing. Enable Accept only after the person confirmed on this device that the digits match.

The welcome is accepted only if it comes from the pool and member that answered; one from anyone else throws `IntegrityException`.

`acceptWelcome(welcome, digits: ..., adapter: ..., deleteOldPoolIfLast: ...)` takes the digits the person confirmed and throws `DigitsMismatchException` on any difference, so it never accepts silently. It runs the four steps and the old data stays put if anything fails before the wipe. Show progress and a retry.

Offer API in short: `JoinOffer` (from `openOffer`) has `qrText`, `offerId`, `expiresAt` and `server`; its other fields are library internals. An app that talks to the HTTP API itself follows [protocol.md](protocol.md). The QR text is version 3: besides the secret it carries the new device's addresses and the SHA-384 of its TLS key, which the member pins. A 1.0 device answers a version 3 code with `unsupported_version`, so both devices of a join run 1.1 or later.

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

The backup's 24 words are its key, so nothing is stretched. Show `key.words` once, like a recovery kit, and let the person share the file. Anyone can read the header with `SyncBackup.readHeader` (app, schema, date, pool keyword) without the words. Restore with `BackupKey.fromWords` and `SyncBackup.open`. An app that already holds a key can use `BackupKey.fromBytes`, which takes 64 bytes.

### 7. The keyword, both places

The keyword is the person's check that the right device joined the right pool. It appears on: the member's screen after approval, the new device's confirmation, and permanently in Settings next to the device list (`sync.pool!.keyword`).

### 8. Devices (Settings)

`status()` returns the pool with its members. Per member show `name` (null means unverified), `platform`, `client`, `library`, last seen (`lastSeenOn`), joined (`joinedOn`) and a badge for `isThisDevice`. `verified == false` means the verified chain does not list this device as active with these keys: show it as "unknown device", and offer Remove, never trust it. Removing calls `removeDevice(id)`; tell the person that the key changes at the next sync.

Also show `recordCount`, `bytes` against `limits`, and `notices` (versioning below).

### 9. Leaving and deleting

- `leavePool(adapter: ..., deletePoolIfLast: ..., wipeLocalData: ...)`: ask whether to keep the local data. Keeping it means the data stays as an unsynced copy. The owner cannot leave while other devices remain: `OwnerTransferFirstException`. Offer `transferOwnership(deviceId)` to a member first.
- `transferOwnership(deviceId)`: the owner hands the pool to another active device. Only the owner can; the old owner then loses the kit and the delete.
- `forgetPool(adapter: ..., wipeLocalData: ...)`: drops the pool on this device only, with no network or folder access. Offer it when `leavePool` fails because the server or folder is gone for good. The other devices still list this one until a member removes it. Local data stays unless `wipeLocalData` is set.
- `deletePool()`: deletes the server copy for every device (on a folder pool, the folder's files except the tombstone). State it plainly and ask twice. Local data on this device stays.

### 10. Recovery

A field for the pool id and 24 words. The words give the kit's id, the library fetches the sealed kit package for it and opens it, so recovery needs the network.

Recovery is two steps, with the server's wait between them (72 hours). Unlike a join, the recovering device has only the words, so the person says where the pool lives: nothing for a hosted pool, `peer: true` for a peer pool (kept in `deviceFolder`), or `folder: descriptor` for a folder pool, which `openFolder` opens.

1. `recover(poolId: ..., words: ...)` opens the attempt and returns a `RecoveryAttempt` (`deviceId`, `client`, `platform`, `startedAt`, `completesAt`). Nothing is wiped and the device gets no data. Tell the person the pool will open at `completesAt`.
2. `completeRecovery(poolId: ..., words: ..., adapter: ...)` after `completesAt`, with the words again: the library keeps none. In a peer pool it throws until a member has countersigned the recovery. Calling it again is safe. It wipes this device's data, joins the pool and makes this device the owner. Show the returned `keyword` and ask the person to compare it with a device they trust, or with the kit they wrote down. Then `sync`. Before `completesAt` it throws `SyncApiException` with code `recovery_waiting`.
3. The words just used are spent: they recover nothing more. `completeRecovery` has already drawn new words. Show `pendingRecoveryKit()` once, then call `confirmRecoveryKit()` after the person has written them down. Until then the pool cannot be recovered, and `status()` reports `recoveryKitSpent`.

A member sees an open attempt in `status()` (`recoveryAttempt`) and in each `SyncReport`. A member never starts one itself, so an attempt there is a use of the kit: show it loudly with two actions. `vetoRecovery(deviceId)` refuses the device; `vetoRecoveryAndReplaceKit(deviceId)` refuses it and makes the new kit's words in one call, returning the new `RecoveryKit` to show once. Call `confirmRecoveryKit()` after the person has the words; until then the vetoed kit stays in place. Until a new kit is in place no recovery starts.

The shortest wait between a recovery's start and completion is 72 hours, measured on the server's receipt times, and no `Kodsync` option changes it. A test server that completes recoveries at once is driven by moving `FakeServer`'s clock with `advanceClock`, or by leaving `advanceToCompletion` set (its default, `true`), which moves that clock to the end of the wait on an early completion.

`checkRecoveryWords(words)` answers whether the words are this pool's kit, for a "check my kit" screen. It derives the keys on the device and sends nothing.

`status().singleActiveDevice` is true when one device is the whole pool. Warn the person then: losing that device loses the pool unless the kit works.

`status().lastFullSync` is when this device last read the pool to its end. Show it where the person could act on stale data (for example "Last synced 3 days ago"). `status().writesHeld` is true while a rotation is due and has not landed: new changes stay on this device until it does. Say so, and say that a member who is online can finish it.

## Errors to messages

| Source | Tell the person |
| --- | --- |
| `InvalidCodeException` | "That QR is not valid. Scan again, or make a new one on the other device." With `code == 'other_app'`: "That code is for another app." With `unsupported_version`: "That code is from another version. Update the app on both devices." |
| `DeviceUnreachableException` from `readOffer` or `addDevice` | "Cannot reach the new device. Put both devices on the same network and try again." |
| `DigitsMismatchException` from `acceptWelcome` | "The digits do not match. Cancel and start again on both devices. If you did not scan it yourself, someone else may have answered." |
| `WrongRecoveryWordsException` (an `InvalidCodeException`) from `recover` or `completeRecovery` | "These words are not this pool's recovery kit." |
| `SyncApiException` `recovery_waiting` from `completeRecovery` | "This recovery opens at `completesAt`. Come back then." |
| `SyncApiException` `kit_spent` from `recover`, or `KodsyncException` with `code == 'kit_spent'` in a folder pool | "These words were refused or have already recovered the pool once. Ask a member to make a new kit, then try again." |
| `KodsyncException` with `code == 'recovery_waiting'` (folder pool: the wait has not passed or no member has countersigned yet; peer pool: no member has applied the recovery yet) | Same as the hosted `recovery_waiting`: "This recovery is not open yet. Come back later." Retry `completeRecovery` later; nothing is lost. |
| `KodsyncException` with `code == 'no_recovery'` (folder pool) | "No recovery is open for this device. Start it again with the words." |
| `KodsyncException` with `code == 'not_permitted'` | "Only the owner of this pool can do that." Hosted and folder pools: replacing the kit. Folder pools also: remove a device, delete the pool, transfer ownership. Hide these actions when `pool.isOwner` is false; `status().members` marks the owner with `isOwner`. |
| `KodsyncException` with `code == 'no_member_answers'` (peer pool) | "No other device of this pool could be reached. Open the app on another device and try again." Not an error in the pool. |
| `FolderRequiredException` (`code == 'folder_required'`) | From `open()`: a bug in the app, which gave the constructor no `deviceFolder` (peer pool) or `openFolder` (folder pool) for the stored pool. Pass it; do not show the first-launch prompt. From a join: "This version of the app cannot join that kind of pool." |
| `UnreadableStateException` from `open()` (`code == 'unreadable_state'`) | The stored device key or pool is in a form this release cannot read, such as one an earlier build wrote or a damaged store. "Sync was reset on this device. Add it to your devices again." Call `resetDevice()`, then `open()`: the device gets a new identity and joins by offer. Local app data stays. |
| `StateError` before `open()` | A bug in the app: call `open()` first. |
| `OfferExpiredException` | "That QR expired. Make a new one on the other device." |
| `OfferTakenException` | "Another device already used this QR. If that was not you, cancel on the new device and start again." |
| `AlreadyInPoolException` | "This device already syncs here." (offer flow) or "Leave the current pool first." |
| `NotInPoolException` | Show the first-launch prompt. |
| `DeviceRemovedException` | "This device was removed from the pool." See removed devices. |
| `OwnerTransferFirstException` | "You own this pool. Hand ownership to another device before you leave." |
| `IncompatibleProtocolException` | Compare `poolProtocol` with `deviceMin` and `deviceMax`. Above the range: "Update the app on this device." Below: "Update the app on your other devices." |
| `UnknownDeviceException` | "A device appears in your pool that none of your devices added. Open the device list and remove it." Sync is paused until then. |
| `IntegrityException` from `sync`, `acceptWelcome` or `recover` (chain refused: a rollback, a fork, a broken entry, a welcome that names another chain entry, an inviter not active at its head, or a device the chain does not admit) | "The pool's records could not be verified. Stop and report it; do not retry on this device." Nothing past the last good entry is stored. |
| `UnknownRecoveryKeyException` | "The recovery key stored on the server is not the one your devices created. The server may be compromised or misconfigured. Make a new recovery kit from a device you trust, then sync again." Sync stays paused. |
| `IntegrityException` with "rolled back" in the message | The server answered with less than this device has already seen (an older epoch, fewer records or a shorter chain). Nothing was changed. Show "The server's data is older than this device has seen. Try again later, and contact support if it keeps happening." Log the message. |
| `IntegrityException` | "Data from the server did not check out. Nothing was changed. Try again, and contact support if it keeps happening." Log the message; never the data. |
| `SyncApiException` `rate_limited` (429) | "Too many tries. Wait `details['retryAfter']` seconds." |
| `quota_exceeded` (507) | "The pool is full." Show `details['limit']`. |
| `pool_full` | "This pool has reached its device limit. Remove a device first." |
| `ImpostorOfferException` (an `InvalidCodeException`) from `approveOffer` | "This QR belongs to a device pretending to be one of yours. Do not add it." |
| `entitlement_required` (403) | Only from `createPool`. Show the paywall. If the person already paid, the backend's token was refused: retry once, then report it. |
| `pool_creation_closed` (403) | Only from `createPool`, on a server that is not open to pool creation. Not a paywall: report it as a server setup problem. |
| `pool_not_found` | "This pool no longer exists on the server." |
| `invite_expired` | "The invitation timed out. Start again." |
| `protocol_retired` (426) | "Your pool uses a retired format." Read only; offer a backup. |
| `protocol_unsupported` | Mapped to `IncompatibleProtocolException`. |
| `body_too_large`, `record_too_large`, `batch_too_large`, `chunk_too_large` (413) | A record is too big to sync. Log which collection; the app should keep records under 256 KiB sealed. A chunk too large is a bug in the package; log it. |
| `chunk_not_found` (404) | Surfaces as `IntegrityException` ("blob chunk N is missing"): the file is gone or incomplete. Show that the attachment cannot be opened. |
| `server_busy` (503) | "The sync server is busy. Trying again shortly." Retry after `details['retryAfter']`. |
| other `SyncApiException`, socket and timeout errors | "Could not reach the sync server." Retry later; never wipe on a network error. |

`KodsyncException.code` is a short string, or null when none is set; branch on it, never on `message`. `SyncApiException` carries `status`, `code`, `message` and `details`; branch on `code`, show your own translated text, never the English `message`.

## Removed devices

When any call throws `DeviceRemovedException` the library has already deleted the pool keys and the sync state. It did not touch the app's data: that decision is the app's. Folder and peer pools behave the same: removal, and a folder pool's tombstone after a delete, throw `DeviceRemovedException` and the library never wipes on its own.

- Ask "This device was removed from your pool. Erase the synced data on it?" and call `adapter.wipe()` on confirm. Offer "Keep a local copy" too.
- Default to erasing when the data concerns other people (contacts, shared places) or is sensitive; the person removed this device on purpose or lost control of it. Otherwise default to keeping a local copy.

After either, fall back to the first-launch prompt.

## Versioning

- On the Settings screen and after each sync, read `status().notices`. `protocol_deprecated` shows `message` and the `sunset` date, in a warning colour.
- A pool keeps the protocol it was created with. This library has no upgrade call; a pool above the protocol this library reads (`kProtocolVersion`) throws `IncompatibleProtocolException` until the app is updated.
- After a `426 protocol_retired` the pool is read only. Reads still work, so offer a backup.

## CNSA 2.0 only

Every key, seal, signature and transport uses CNSA 2.0 algorithms and nothing else: ML-DSA-87,
ML-KEM-1024, AES-256-GCM and SHA-512, in CMS containers and TLS 1.3 (see `docs/security.md`,
Cryptographic inventory). There is no switch to turn it on or off. The cryptography is not in a FIPS
140-3 validated module.

## When to run `sync`

No background push in v1. Run it:

- after a local change, debounced to a few seconds
- when the app comes to the foreground
- every few minutes while the app is open, or less often while `changes()` runs (below)
- right after `acceptWelcome` and `recover` (`acceptWelcome` already pulls once)

### Live changes

`changes()` tells the app that something in the pool changed, so it can sync at once instead of
waiting for the timer:

```dart
final sub = sync.changes().listen((_) => syncNow());
// later, when the app leaves the screen or goes to the background:
await sub.cancel();
```

Each event means that something may have changed: call `sync` on it. Events carry no content,
so the kind (`records`, `membership`, `resync`) is for logs and screens only; every kind is
answered the same way. The stream holds one connection, reconnects with jittered backoff and
emits `resync` on every connection, because a change made while the device was disconnected
reaches it only through `sync`. When the server or the network refuses streams three times in a
row, the stream emits `resync` every 30 seconds (its `pollEvery`) and keeps trying the stream.
Keep the timer too: it covers an app that cannot hold a connection. A removed device ends the
stream with `DeviceRemovedException`, as `sync` does.

Cancel the subscription when the app no longer needs it. A stream left open holds a connection
open to the server.

Only one `sync` at a time; queue or drop a second call. `sync` is safe to call with nothing to do: it checks the pool, pushes nothing and pulls from the cursor. Show `SyncReport` on a debug screen: `pushed`, `pulled`, `conflicts`, `rotated`, `unreadable`, `oversized`. Folder pools also report `changedSegments` and `refusals`: show `refusals` to the person when it is not empty, and log it. Each is a `FolderRefusal` with `kind` (`malformed`, `forged`, `badSignature`, `changedSegment`, `equivocation`, `broken`, `fork`, `refusedChainEntry`, `overLimit`, `emptied`, `staleChain`), `deviceId` (null when the refusal has no device) and `seq`. A refused feed's records are missing from the pool view until the cause is fixed, so an `equivocation` or `forged` entry is a security event. A rollback, or a feed with foreign bytes at the next segment path, throws `IntegrityException` from `sync` and `status`. `status().refusals` holds the last folder read's refusals this session.

`SyncReport.forks` and `status().forks` list `ForkEvidence`: a record whose writer saw a chain history this device does not hold, so the server showed the two devices different histories. The record is not applied and the evidence is kept. Show it as a security event ("This device and another one were shown different histories of the pool. Stop and report it.") and never try to repair it. `status().recoveryKitOld` is true once the kit is more than a year old: ask the person to make a fresh one with `newRecoveryKit`.

- `writesHeld` is true when this sync kept local changes pending because a rotation is due (see Security, Withholding). Nothing is lost; the changes are pushed when the rotation completes.
- `unreadable` counts pulled records that did not open or parse. They are skipped so one bad record cannot stop sync. Above zero, log it: a faulty client or a server that tampers.
- `oversized` lists rows too large to sync even compressed (a sealed record is at most 256 KiB). They stay dirty and the rest syncs. Split them or keep them out of sync.

A sync with `rotated == true` means a device was removed since the last one and this device changed the key. The first sync after a removal can therefore take a little longer.

## Folder pools

A folder pool has no server, so each call reads the folder instead. Every call that a hosted pool makes is answered from the folder; nothing is written by a refused call.

The first device creates it with `createPool(mode: PoolMode.folder, folder: descriptor)`, and the constructor's `openFolder` opens it from that descriptor on every device. A new device joins with the same `joinPool` as for any pool. The member reads its offer from the folder when the new device reaches the folder through `joinFolders`; otherwise it dials the new device's addresses, and the welcome carries the descriptor, so the new device opens the folder with no typing. A new device that neither reaches the folder nor shares a network with a member cannot join until one of the two holds.

- `status()`: one folder read per call. `members`, `currentEpoch`, `singleActiveDevice` and `rotationDue`/`writesHeld` come from the verified chain. `refusals` and `silentMembers` come from that read. `recoveryAttempt` is the open recovery the chain names, with its start taken from the folder's time for the anchor file. `lastFullSync` is set by `sync`, not by `status`. `notices` and `serverWarnings` are empty. `limits` is null. `recordCount` and `bytes` describe the last read. Member `platform`, `joinedOn`, `lastSeenOn` and the joined fields are not in the folder: blank or null. `protocolMin`/`protocolMax` come from the member record each device publishes; 0 when the record is unverified or missing.
- `SyncReport.refusals` and `status().refusals` carry `FolderRefusalKind.emptied` when the folder holds no feed while this device's archive does. Nothing is wiped and the refusal is not a rollback; restore the folder from a member's copy.
- `members`: not a call of its own. Read it from `status().members`.
- `sync`: reads and writes the folder. `SyncReport.refusals` holds that read's refusals.
- `changes({pollEvery})`: polls the folder every `pollEvery` (default 30 s) instead of a live event stream. The first read emits `resync`. Later reads emit `membership` when the epoch, the rotation flag or the active members change, and `records` when any record's heads change. A read that throws (a rollback, an unreadable folder) is emitted as an error and polling continues. A removed or left device gets an error and the stream ends.
- `checkRecoveryWords(words)`: checks the words against the folder's kit keys. No server is asked.
- `recover`, `completeRecovery`, `vetoRecovery`, `vetoRecoveryAndReplaceKit`, `newRecoveryKit`: folder variants of the hosted calls, which read and write the folder. Pass `folder:` to `recover`.
- `leavePool`: writes the device's removal to the folder and forgets the pool. `deletePoolIfLast` has no effect. The owner must transfer ownership first while other devices are active.
- `deletePool()`: owner only. Appends a delete entry (chain kind 12) to the owner's feed, then removes every other file in the folder. That one segment stays as the tombstone, so a folder with the tombstone alone still reads as deleted. Each device that reads the tombstone forgets the pool and throws `DeviceRemovedException`; the app decides whether to wipe its data, as after a removal. The owner keeps its local data. A member gets an error and the pool is kept.
- `transferOwnership(deviceId)`: writes the owner entry to the owner's feed. Only the owner can, and the target must be another active member.
- Blobs (`putBlob`, `putBlobStream`, `getBlob`, `getBlobStream`, `deleteBlob`, `deleteBlobId`) work as on a hosted pool. The chunks are files under `blobs/<blobId>/`. A chunk is write-once, and a name that already holds other bytes fails the put. A read fails on a missing chunk, a chunk that does not open, or a file that does not match the blob hash. Delete removes the blob's folder.

## Peer pools

A peer pool keeps its data only on the devices. Its records move between devices over direct
sessions. A server, when one is reachable, helps them find each other and never sees a pool, a
chain, a record or a blob. With no server, the pool is created, paired and synced on the local
network. Use it when the person wants no server copy, and accept the limits below.

A peer pool recovers with its kit like any other, with or without a server. Recovery completes only
when a member countersigns the recovery, which the member does 72 hours after it first sees the start.
The recovering device needs a member reachable at a remembered or rendezvous address.

### What the app must do

- **A directory on each device.** Give the constructor a `deviceFolder`: a `FolderMode` over a
  folder the device owns, the same one on every start. On the VM the package ships it:

  ```dart
  import 'package:kodsync/directory.dart';
  import 'package:kodsync/kodsync.dart';

  final folder = FolderMode(
    store: DirectoryStore('$appSupport/kodsync-peer'),
    archive: DirectoryFeedArchive('$appSupport/kodsync-peer'),
  );
  ```

  The archive is the device's record of what it verified. Losing it makes the folder look like a
  rollback, which is refused. The library keeps each pool's records apart in it, so the same
  archive serves every pool the device is ever in.
- **Create or join.** `sync.createPool(mode: PoolMode.peer)` makes the pool. A new device joins
  with the same `joinPool` as for any pool. It listens on every interface for the offer, and the QR
  code names each address it has, IPv4 first, up to eight. The device also posts them on the
  server's rendezvous, so a member that cannot reach the QR's addresses still finds them. The server
  sees one sealed blob under a topic it cannot link to the pool. With no server reachable, or one
  that runs without rendezvous, the join still works: the member dials the QR's addresses, all at
  once, and keeps the first that answers.
- **Serve in the foreground.** A device answers peers only while it runs `servePeers`:

  ```dart
  final server = await sync.servePeers(adapter: adapter);
  // on background or exit:
  await server.close();
  ```

  `servePeers` finds this device's network addresses and listens on every interface, on the port
  this device last listened on, its offer included, or a free port when that one is taken. Keeping
  the port lets members reach the device where they last did. Pass `host:` to listen on one address
  alone, and `port: 0` for a free port every time. Its `endpoints` are what the device posts in its
  presence. Only one server runs per device, and a second call throws.
- **Sync when it helps.** Call `sync(adapter)` when the app comes to the foreground, after a local
  change, and on a timer while the app is open. Each call posts this device's presence, dials up to
  four peers that the server or the device's memory names, merges what arrived and pushes
  local changes into the device's own feed. A server that cannot be reached shows as a `server`
  drop, not an error. Read `SyncReport.peers` for each exchange: `report` on success, `error` when no address
  answered or the peer refused. A peer that fails does not stop the others.

### Limits to state to the person

- **Both devices must be online at once.** Data moves only in a session. A phone asleep in the
  background is not reached, so a pool that needs its data everywhere also needs a folder or a
  hosted pool.
- **Reachability.** Peers dial the addresses in the presence. Two devices on one network reach
  each other directly. Across the internet they reach each other directly only where the address is
  reachable (port forwarding or a VPN). Otherwise they use the server's relay, which needs the server
  to run with `KODSYNC_PEERS=true`. A hole punch then upgrades a relayed session to a direct one when both
  NATs allow it. A symmetric NAT stays on the relay. Without a relay, a device behind a NAT with no
  forwarding is not reached from outside its network.
- **The server learns some things.** It learns that some devices are online at some addresses, at
  what times, and how often they post. It learns nothing about records, members or keys.
- **Pairing needs both screens.** The QR code carries the offer secret, the fingerprint of the new device's key and its
  addresses. Show it only to the member who will approve, and check the six digits as for any
  join.


## Entitlement gate

A hosted server sets `KODSYNC_ENTITLEMENT_KEYS=app=<b64u public key>` and `KODSYNC_PUBLIC_ORIGIN=https://sync.example.com`, which the server refuses to start without (see `docs/protocol.md`, "Entitlement gate on pool creation"). A self-hosted server leaves it unset; creation then needs `KODSYNC_OPEN_POOL_CREATION=true` on the server, or `createPool` throws `pool_creation_closed`. Only `createPool` is gated. Joining, recovery and syncing in an existing pool are not.

The app passes a callback. It gets the pool id about to be created and the server's origin, and returns the token from the app's own backend. The token names that origin as `aud`, so it cannot create pools on another server:

```dart
await sync.createPool(
  entitlement: (poolId, origin) => backend.mintSyncEntitlement(poolId, origin),
);
```

On a gated server without a valid token, `createPool` throws `SyncApiException` with `code == 'entitlement_required'`. Show the paywall, not a sync error. Nothing is stored locally on failure.

The backend mints after its own purchase check. Its key is an ML-DSA-87 key (FIPS 204), a CNSA 2.0 algorithm, from a 32-byte seed kept apart from any other key the backend holds. The token is one base64url segment, without padding: the DER of a CMS SignedData (profile P1, RFC 5652 with ML-DSA-87 as RFC 9882 defines it) whose signed content is `kodsync/2/entitlement\n` followed by the payload JSON `{"app","aud","poolId","exp"}`. `app` is the app id, `aud` the server's origin, `poolId` the pool about to be created and `exp` the expiry in Unix seconds. The server refuses a token whose `exp` is more than 1 hour ahead, and any extra field. The example below uses the Rust `kodsync` crate's `sign_p1`, which the sync server itself uses:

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
      ref: v1.1.1
```

`pubspec.lock` pins the commit, so every machine builds the same code. Upgrade by moving `ref` to a newer tag after reading `CHANGELOG.md`; a protocol or API break is listed there. 

## Adopting it in an existing app

For an app that already has a sync stack, the simplest path is a fresh start: no migration of old sync accounts or server data. Local data on each device stays. The first device creates a pool and pushes everything it has. Every other device joins by offer, which erases its synced rows (offer the backup first). A watch or any other device is a full member and joins by offer like a phone.

Order of work, any app:

1. Add the dependency as in [Depending on the package](#depending-on-the-package). Import it with a prefix where names collide: `import 'package:kodsync/kodsync.dart' as ks;`.
2. Write `SecretStore` and `SyncStateStore` as above, with the state tables added by a database migration.
3. Add change tracking: `modifiedMs`, a dirty flag or outbox, and tombstones. Test it alone before touching sync.
4. Write the `SyncAdapter`. Test it with round trips: push, pull, conflict, delete, `wipe`. `package:kodsync/testing.dart` gives `MemoryAdapter`, `MemorySecretStore` and `MemorySyncStateStore` for the app's side, and an in-memory `FakeServer` that speaks the protocol and checks every signature: pass `server.client` as the `httpClient` of two `Kodsync` instances, with a loopback `server` URL such as `http://127.0.0.1:8080`, to test create, offer, join, recover and sync end to end without a network. Swap `MemoryAdapter` for the app's own adapter once the round trips pass.
5. Put a `Kodsync` provider beside the old sync, behind a build flag. Build the screens in "Screens and the facts each must show".
6. Add the mint route to the app's backend. Run a `kodsync` server beside the backend, with its own database and the backend's public key.
7. Ship with the old sync turned off for new installs. On update, stop the old sync, show "Sync was rebuilt. Set it up again on this device." and offer the first-launch prompt.
8. After the old sync has had no traffic for a release cycle, delete its Dart code, server routes and tables in one change.

Limits that shape the adapter:

- A sealed record is at most 256 KiB, a push at most 200 records, a pool at most 32 devices and the server's byte and record quotas.
- A record is one row. Rows that only make sense together (a parent and its link rows) go in one body.
- Ordering across collections is not guaranteed. `applyRemote` must accept a child before its parent.
