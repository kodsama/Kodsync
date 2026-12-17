import 'dart:async';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// An app whose applyRemote calls back into the library, the mistake the
/// queue must refuse rather than wait on or run inline.
class _Reentrant extends MemoryAdapter {
  Kodsync? sync;
  SyncAdapter? self;

  @override
  Future<void> applyRemote(List<IncomingChange> changes) async {
    await super.applyRemote(changes);
    await sync!.sync(self!);
  }
}

void main() {
  test(
    'a Kodsync call from an app callback is refused, not run inline',
    () async {
      final server = FakeServer();
      final env = Env(Uri.parse('https://sync.test'), server.client);
      final a = await TestDevice.create(env, 'A');
      await a.sync.createPool();
      a.adapter.put('notes', 'n1', 'from A', modifiedMs: 1);
      await a.sync.sync(a.adapter);

      final b = await TestDevice.create(env, 'B');
      await b.joinThrough(a);
      await b.sync.sync(b.adapter);
      final reentrant = _Reentrant()..sync = b.sync;
      reentrant.self = reentrant;
      a.adapter.put('notes', 'n2', 'later', modifiedMs: 2);
      await a.sync.sync(a.adapter);

      await expectLater(
        b.sync.sync(reentrant).timeout(const Duration(seconds: 10)),
        throwsA(isA<StateError>()),
      );
    },
  );
}
