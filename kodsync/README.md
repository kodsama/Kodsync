# Kodsync

<img src="../docs/brand/mark.svg" alt="" height="64" align="right">

Client for Kodsync, a zero-knowledge sync service for the devices of one person. Dart on the VM, for Flutter apps and command line tools, with every cryptographic operation done by OpenSSL through `dart:ffi`. The package bundles OpenSSL 4.1.1 into the app through its build hook. The server holds only public keys and sealed bytes; every key stays on the devices.

The wire contract is `../docs/protocol.md`. How to wire a Flutter app is `../docs/integration.md`.

## Install

```yaml
dependencies:
  kodsync:
    git:
      url: https://github.com/kodsama/Kodsync.git
      path: kodsync
      ref: v1.2.0
```

## Quick start

```dart
final sync = Kodsync(
  config: SyncConfig(
    appId: 'notes',
    server: Uri.parse('https://sync.example.com'),
    client: 'notes/2.3.1',
    platform: 'android',
    deviceName: 'Pixel 9',
  ),
  secrets: mySecretStore, // over flutter_secure_storage
  deviceFolder: myDeviceFolder, // this device's replica; required for every pool
);
await sync.open(); // makes this device's identity on first run

// First device: the server route is the default. Add a folder route with
// createPool(routes: [PoolRoute.server(), PoolRoute.folder(descriptor)]).
final kit = await sync.createPool(); // show kit.words once
await sync.sync(myAdapter); // push to every route, then pull

// Second device: show the QR, let a member approve it. The offer goes out on
// every route the device has: the server, its own addresses, and joined folders.
final offer = await sync.openOffer(adapter: myAdapter); // offer.qrText
final welcome = await sync.waitForWelcome(
  offer,
  onDigits: showDigits, // shown once a member answered; the person compares them with its screen
); // null when the offer expired or was cancelled
if (welcome != null) {
  // Show welcome.keyword, and only once the person confirmed the digits match:
  await sync.acceptWelcome(welcome, digits: confirmedDigits, adapter: myAdapter);
}

// Existing member: scan the QR, check the preview, answer, compare the digits,
// and only then send the pool's keys.
final preview = await sync.readOffer(scannedText);
final approval = await sync.approveOffer(preview);
if (await askDigitsMatch(await sync.confirmationDigits(approval))) {
  await sync.admitDevice(approval);
}
```

## Test your app

`package:kodsync/testing.dart` has a protocol-2 `FakeServer` and in-memory stores, so an app can test its sync with no network:

```dart
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';

final server = FakeServer();
final adapter = MemoryAdapter(); // or the app's own SyncAdapter
final sync = Kodsync(
  config: SyncConfig(
    appId: 'notes',
    server: Uri.parse('https://sync.test'), // the fake ignores the host
    client: 'notes/test',
    platform: 'test',
    deviceName: 'Test device',
  ),
  secrets: MemorySecretStore(),
  httpClient: server.client,
  deviceFolder: myTestDeviceFolder, // a FolderMode over a temp directory
);
await sync.open();
await sync.createPool();
adapter.put('notes', 'n1', 'hello', modifiedMs: 1);
await sync.sync(adapter);
```

`FakeServer.advanceClock` moves its clock past the 72 hour recovery wait.

`FakeServer` speaks the server route. Each device needs its own `deviceFolder`, because every pool keeps a replica there.

## Tests

```
dart test            # unit tests and the offline scenarios, no network
bash ../tool/e2e.sh  # the e2e preset against a real server behind a TLS front
```

The offline scenarios run against `FakeServer` (`package:kodsync/testing.dart`), with the scenarios in `test/support/`. The same scenarios run unchanged against a real server in the `e2e` preset.
