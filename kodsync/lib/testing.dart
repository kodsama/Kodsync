/// Test support for apps that integrate Kodsync.
///
/// [FakeServer] is an in-memory server route: it stores a pool's files and
/// checks who writes them, so an app can drive createPool, offers, recovery
/// and sync end to end without a network. Pass `server.client` as the
/// `httpClient` of each [Kodsync] and any https `server` URL, such as
/// `https://sync.test`. [MemoryAdapter] and [MemorySecretStore] stand in
/// for the app's storage. [buildQrText] makes a well-formed offer code with a
/// chosen secret, for testing how an app handles a scanned code. Not a
/// reference server: the end-to-end suite covers the real one.
library;

import 'kodsync.dart' show Kodsync;

export 'src/codes.dart' show buildQrText;
export 'src/config.dart' show MemorySecretStore;
export 'src/testing/fake_server.dart'
    show FakeDevice, FakeFile, FakeOffer, FakePool, FakeServer;
export 'src/testing/memory_adapter.dart' show MemoryAdapter, MemoryRow;
