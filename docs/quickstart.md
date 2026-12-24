# Quickstart

One page to a working sync between two devices. The rest is in [integration.md](integration.md).

## 1. Run a server

With Docker:

```sh
tool/serve.sh
```

This starts the server behind an nginx TLS proxy and waits until `/healthz` answers on the proxy's loopback port. The proxy serves only TLS 1.3 with ML-KEM-1024 and needs an ML-DSA-87 certificate in `server/secrets/tls` (`fullchain.pem`, `privkey.pem`); [server/README.md](../server/README.md#tls-proxy) shows how to make one. The app must trust the CA that signed it (`trustAnchorsPem` in [integration.md](integration.md#openssl-and-trust-anchors)). The first build takes several minutes. Pool creation is closed by default, and the image binds a non-loopback address, so the server refuses `KODSYNC_OPEN_POOL_CREATION=true` there: anyone on the network could fill the pool count. To create pools on this stack, set `KODSYNC_ENTITLEMENT_KEYS` and `KODSYNC_PUBLIC_ORIGIN` and have the app's backend mint entitlement tokens ([integration.md](integration.md#entitlement-gate)). To try the library first, use the development server below.

Without Docker, for development:

```sh
tool/dev-server.sh
```

It serves `https://localhost:8443` with pool creation open and a scratch database that is removed on exit. The server itself listens on plain `http://127.0.0.1:8080`, behind a TLS front that the script starts, since clients speak https only, loopback included. The script prints the front's certificate file: pass its text in `trustAnchorsPem`.

From a release, without building: each tag's GitHub release carries `kodsync-server-<tag>.tar.gz`.

```sh
gunzip -c kodsync-server-v1.4.0.tar.gz | docker load
docker run -p 127.0.0.1:8080:8080 -v kodsync-data:/data \
  -e KODSYNC_PUBLIC_ORIGIN=https://sync.example.com \
  kodsync:v1.4.0
```

The image serves plain HTTP on port 8080. Put a TLS proxy in front of it, as the compose file does, or reach it only from the same host. The command publishes the port on loopback only. Pool creation answers `403 pool_creation_closed` until `KODSYNC_ENTITLEMENT_KEYS` is set, and then answers `403 entitlement_required` to a request without a valid token.

The settings a public server needs, TLS and backups are in [server/README.md](../server/README.md#settings).

Steps 3 to 5 create and join a pool, so run them against the development server, or against a stack with `KODSYNC_ENTITLEMENT_KEYS` set and a backend that mints tokens.

## 2. Add the package

In the app's `pubspec.yaml`, depend on a release tag of this repository:

```yaml
dependencies:
  kodsync:
    git:
      url: https://github.com/kodsama/Kodsync.git
      path: kodsync
      ref: v1.4.0
```

`pubspec.lock` pins the commit. To upgrade, change `ref` to a newer tag and read `CHANGELOG.md`.

The package bundles OpenSSL 4.1.1 into the app through its build hook; nothing to install ([integration.md](integration.md#openssl-and-trust-anchors)).

Wire a `Kodsync` once at start up, as [integration.md](integration.md#wiring) shows. Give it `server` set to the origin of the server from step 1, and a `deviceFolder` for this device's replica. Every pool needs one.

## 3. Create a pool

On the first device:

```dart
await sync.open();
final kit = await sync.createPool();
// Show kit.words once. Every device you add shows the same two-word keyword.
```

`createPool()` uses the server route. To add a shared folder or the devices themselves, pass the routes:

```dart
final kit = await sync.createPool(
  routes: [
    const PoolRoute.server(),
    PoolRoute.folder(folderDescriptor), // needs openFolder in the constructor
    const PoolRoute.peers(),
  ],
);
```

A pool can use any mix of routes, and the list can change later with `addRoute` and `removeRoute` ([integration.md](integration.md#routes)). A pool keeps at least one route.

## 4. Add a second device

On the new device, `joinPool` opens the offer, shows its QR code, and passes the six digits to `confirmDigits` once a member answers:

```dart
final membership = await sync.joinPool(
  adapter: adapter,
  showQr: (qrText) => showQrScreen(qrText), // keep it on screen until confirmDigits is called
  // Show the digits and return whether the person says the other device shows the same.
  confirmDigits: (digits) => askDigitsMatch(digits),
);
if (membership == null) return; // refused, expired or cancelled: nothing joined
```

The new device does not choose a route. Its offer goes out on every route it has: the server, the folders it joined, and its own network addresses. A peers route on the same network adds it even with the server down.

It returns the new membership, or null when the person said the digits differ, the offer expired or `cancelled` returned true. Any error cancels the offer and is rethrown. A device already in a pool needs `confirmReplace`: it gets the current pool's keyword once the welcome arrives, and the join goes on only when it returns true, since joining leaves that pool and erases its synced rows. Without `confirmReplace`, such a device gets `AlreadyInPoolException` before any offer opens.

On the device already in the pool, scan the QR and call `addDevice`:

```dart
final joined = await sync.addDevice(
  scannedText,
  // Show the digits and return whether the person says both screens match.
  // No key leaves this device before it returns true.
  confirmDigits: (digits) => askDigitsMatch(digits),
);
```

It returns true once the new device is a member and its first segment is on a store route. It returns false when the person said the digits differ or the offer was cancelled or expired. `OfferExpiredException`, `OfferTakenException` and `AlreadyInPoolException` pass through for the app to show.

Both devices show the same six digits, and the person confirms on each that they match. The member sends the pool's keys only after its confirmation, and the new device accepts them only after its own. The step-by-step calls behind these two, for apps that show the keyword or need more control, are in [integration.md](integration.md). Most apps need only `joinPool` and `addDevice`.

## 5. Sync

```dart
await sync.sync(adapter); // push local changes to every route, then pull remote ones
```

Run it when the app starts, after local writes, and when the app returns to the foreground. A route that fails is skipped for that sync and listed in `SyncReport.routes`. [integration.md](integration.md#when-to-run-sync) covers the rest, including the screens the person must see.
