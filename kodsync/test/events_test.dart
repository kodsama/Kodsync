import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:http/http.dart' as http;
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/events.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

final _server = Uri.parse('https://sync.test');

/// Reads the next change, or fails if the stream ends first.
Future<PoolChangeKind> next(StreamIterator<PoolChange> changes) async {
  expect(await changes.moveNext().timeout(const Duration(seconds: 5)), isTrue);
  return changes.current.kind;
}

Stream<List<int>> _bytes(String text) => Stream.value(utf8.encode(text));

void main() {
  group('the event stream text', () {
    test('records, membership and resync notices map to their kinds', () async {
      final kinds = await parseChanges(
        _bytes(
          'data: {"seq": 4}\n\n'
          'data: {"chain": 7}\n\n'
          'data: {"resync": true}\n\n',
        ),
      ).map((c) => c.kind).toList();
      expect(kinds, [
        PoolChangeKind.records,
        PoolChangeKind.membership,
        PoolChangeKind.resync,
      ]);
    });

    test(
      'comments send nothing and unreadable data reads as a resync',
      () async {
        final kinds = await parseChanges(
          _bytes(': keep-alive\n\ndata: not json\n\ndata: [1]\n\n'),
        ).map((c) => c.kind).toList();
        expect(kinds, [PoolChangeKind.resync, PoolChangeKind.resync]);
      },
    );

    test('an oversized event is an error, and closes its source', () async {
      var closed = false;
      final source = StreamController<List<int>>(onCancel: () => closed = true);
      final errors = <Object>[];
      final sub = parseChanges(source.stream)
          .listen((_) {}, onError: errors.add);
      // Five 1000-byte data lines pass the event cap before any blank line.
      source.add(utf8.encode('data: ${'x' * 1000}\n' * 5));
      await pumpEventQueue();
      expect(errors.single, isA<FormatException>());
      expect(closed, isTrue);
      await sub.cancel();
      await source.close();
    });

    test('a line is bounded by its whole length, not its last chunk', () async {
      // 4000 bytes with no newline, then 10000 bytes that end one: a 14000
      // byte line, so the stream fails before it reaches the event cap.
      final chunks = Stream<List<int>>.fromIterable([
        utf8.encode('x' * 4000),
        utf8.encode('y' * 10000 + '\n'),
      ]);
      await expectLater(
        parseChanges(chunks),
        emitsError(isA<FormatException>()),
      );
    });

    test('lines that each fit are not refused for sharing a chunk', () async {
      final chunks = Stream<List<int>>.fromIterable([
        utf8.encode('a\n${'y' * 3000}\n${'z' * 3000}\n'),
      ]);
      await expectLater(parseChanges(chunks), emitsDone);
    });

    test('an event split across chunks still parses', () async {
      final chunks = Stream.fromIterable([
        utf8.encode('data: {"se'),
        utf8.encode('q": 9}\n'),
        utf8.encode('\n'),
      ]);
      final kinds = await parseChanges(chunks).map((c) => c.kind).toList();
      expect(kinds, [PoolChangeKind.records]);
    });
  });

  group('ReconnectBackoff', () {
    test('delays sit in the upper half of a growing, capped ceiling', () {
      final backoff = ReconnectBackoff(
        Random(1),
        base: const Duration(seconds: 1),
        cap: const Duration(seconds: 8),
      );
      final ceilings = [1000, 2000, 4000, 8000, 8000, 8000];
      for (final ceiling in ceilings) {
        final delay = backoff.next().inMilliseconds;
        expect(delay, inInclusiveRange(ceiling ~/ 2, ceiling));
      }
    });

    test('reset starts the ceiling over', () {
      final backoff = ReconnectBackoff(Random(2));
      for (var i = 0; i < 10; i++) {
        backoff.next();
      }
      backoff.reset();
      expect(backoff.next().inMilliseconds, inInclusiveRange(500, 1000));
    });

    test('two devices do not pick the same delay every time', () {
      final a = ReconnectBackoff(Random(3));
      final b = ReconnectBackoff(Random(4));
      final sameFirst = a.next() == b.next();
      final sameSecond = a.next() == b.next();
      expect(sameFirst && sameSecond, isFalse);
    });
  });

  group('changes() against the fake server', () {
    late FakeServer server;
    late Env env;
    late List<Duration> sleeps;

    setUp(() {
      server = FakeServer();
      env = Env(_server, server.client);
      sleeps = [];
    });

    Future<void> recordSleep(Duration d) async => sleeps.add(d);

    test(
      'the first event is a resync, and a push by another device wakes it',
      () async {
        final a = await TestDevice.create(env, 'A', sleep: recordSleep);
        await a.sync.createPool();
        final b = await TestDevice.create(env, 'B');
        await b.joinThrough(a);
        sleeps.clear();

        final changes = StreamIterator(a.sync.changes());
        addTearDown(changes.cancel);
        expect(await next(changes), PoolChangeKind.resync);

        b.adapter.put('notes', 'n1', 'hello', modifiedMs: 1000);
        await b.sync.sync(b.adapter);
        expect(await next(changes), PoolChangeKind.records);
        expect(sleeps, isEmpty);
      },
    );

    test('a membership change reaches the listeners as membership', () async {
      final a = await TestDevice.create(env, 'A', sleep: recordSleep);
      await a.sync.createPool();
      final changes = StreamIterator(a.sync.changes());
      addTearDown(changes.cancel);
      expect(await next(changes), PoolChangeKind.resync);

      final c = await TestDevice.create(env, 'C');
      await c.joinThrough(a);
      // The join also writes member records, in whichever order the server sees them.
      final seen = <PoolChangeKind>[];
      while (!seen.contains(PoolChangeKind.membership)) {
        seen.add(await next(changes));
      }
      expect(seen.last, PoolChangeKind.membership);
    });

    test(
      'a dropped connection reconnects after jittered backoff and resyncs',
      () async {
        final a = await TestDevice.create(env, 'A', sleep: recordSleep);
        await a.sync.createPool();
        final b = await TestDevice.create(env, 'B');
        await b.joinThrough(a);
        final pool = a.sync.pool!.poolId;

        final changes = StreamIterator(a.sync.changes());
        addTearDown(changes.cancel);
        expect(await next(changes), PoolChangeKind.resync);
        // A connection that has carried bytes counts as working; one that never
        // did would count as refused.
        b.adapter.put('notes', 'n1', 'hello', modifiedMs: 1000);
        await b.sync.sync(b.adapter);
        expect(await next(changes), PoolChangeKind.records);

        server.closeEvents(pool);
        expect(await next(changes), PoolChangeKind.resync);
        expect(sleeps, hasLength(1));
        expect(sleeps.single.inMilliseconds, inInclusiveRange(500, 1000));
        expect(server.streamCount(pool), 1);
      },
    );

    test('three refusals in a row switch to polling every pollEvery', () async {
      final a = await TestDevice.create(env, 'A', sleep: recordSleep);
      await a.sync.createPool();
      var refusals = 0;
      server.intercept = (r) {
        if (!r.url.path.endsWith('/events') || refusals == 3) return null;
        refusals++;
        return http.Response(
          '{"error":{"code":"server_busy","message":"busy"}}',
          503,
          headers: {'content-type': 'application/json'},
        );
      };

      const pollEvery = Duration(seconds: 45);
      final changes = StreamIterator(a.sync.changes(pollEvery: pollEvery));
      addTearDown(changes.cancel);

      // Two quick retries first, then the third refusal yields the first poll
      // tick and the wait becomes pollEvery; the next attempt connects.
      expect(await next(changes), PoolChangeKind.resync);
      expect(await next(changes), PoolChangeKind.resync);
      expect(refusals, 3);
      expect(sleeps, hasLength(3));
      expect(sleeps.take(2).every((d) => d.inSeconds <= 2), isTrue);
      expect(sleeps.last, pollEvery);
      expect(server.streamCount(a.sync.pool!.poolId), 1);
    });

    test(
      'a removed device ends the stream with DeviceRemovedException',
      () async {
        final a = await TestDevice.create(env, 'A', sleep: recordSleep);
        await a.sync.createPool();
        final b = await TestDevice.create(env, 'B');
        await b.joinThrough(a);

        final changes = StreamIterator(b.sync.changes());
        addTearDown(changes.cancel);
        expect(await next(changes), PoolChangeKind.resync);

        await a.sync.removeDevice(b.sync.device.id);
        await expectLater(() async {
          while (await changes.moveNext()) {}
        }(), throwsA(isA<DeviceRemovedException>()));
        expect(sleeps, isEmpty, reason: 'removal is not a reconnect');
        expect(b.sync.pool, isNull);
      },
    );

    test('cancelling the subscription closes the connection', () async {
      final a = await TestDevice.create(env, 'A', sleep: recordSleep);
      await a.sync.createPool();
      final pool = a.sync.pool!.poolId;
      final changes = StreamIterator(a.sync.changes());
      expect(await next(changes), PoolChangeKind.resync);
      expect(server.streamCount(pool), 1);

      await changes.cancel();
      await pumpEventQueue();
      expect(server.streamCount(pool), 0);
    });
  });

  test('a change names its kind when printed', () {
    expect(
      PoolChange(PoolChangeKind.values.first).toString(),
      'PoolChange(${PoolChangeKind.values.first.name})',
    );
  });
}
