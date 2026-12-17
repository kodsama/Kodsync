/// Test support for apps that integrate Kodsync.
///
/// [FakeServer] is an in-memory server that speaks protocol 2 and checks every
/// P1 signature, so an app can drive createPool, offers, recovery and sync end
/// to end without a network. Pass `server.client` as the `httpClient` of each
/// [Kodsync] and use a loopback `server` URL such as `http://127.0.0.1:8080`.
/// [MemoryAdapter], [MemorySecretStore] and [MemorySyncStateStore] stand in
/// for the app's storage. [buildQrText] makes a well-formed offer code with a
/// chosen secret, for testing how an app handles a scanned code. Not a reference server: the end-to-end suite covers
/// the real one.
library;

import 'kodsync.dart' show Kodsync;

export 'src/codes.dart' show buildQrText;
export 'src/config.dart' show MemorySecretStore, MemorySyncStateStore;
export 'src/testing/fake_server.dart'
    show FakeChainEntry, FakeDevice, FakeOffer, FakePool, FakeRec, FakeServer;
export 'src/testing/memory_adapter.dart' show MemoryAdapter, MemoryRow;
