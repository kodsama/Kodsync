import 'dart:typed_data';

import 'package:kodsync/src/adapter.dart';
import 'package:test/test.dart';

OutgoingChange _local(int modifiedMs) => OutgoingChange(
  collection: 'notes',
  id: 'n1',
  body: Uint8List.fromList([1]),
  modifiedMs: modifiedMs,
);

IncomingChange _remote(int modifiedMs, String writer) => IncomingChange(
  collection: 'notes',
  id: 'n1',
  body: Uint8List.fromList([2]),
  deleted: false,
  modifiedMs: modifiedMs,
  schema: 0,
  writerDeviceId: writer,
);

void main() {
  group('lastWriterWins', () {
    test('the newer change wins on either side', () {
      expect(
        lastWriterWins(_local(200), _remote(100, 'dev-a')),
        isA<KeepLocal>(),
      );
      expect(
        lastWriterWins(_local(100), _remote(200, 'dev-a')),
        isA<KeepRemote>(),
      );
    });

    test('a tie goes to the larger device id', () {
      expect(
        lastWriterWins(
          _local(100),
          _remote(100, 'dev-a'),
          localDeviceId: 'dev-b',
        ),
        isA<KeepLocal>(),
      );
      expect(
        lastWriterWins(
          _local(100),
          _remote(100, 'dev-b'),
          localDeviceId: 'dev-a',
        ),
        isA<KeepRemote>(),
      );
    });

    test('a tie goes to the larger writer of the two versions, not to the '
        'device that resolves', () {
      final local = OutgoingChange(
        collection: 'notes',
        id: 'n1',
        body: Uint8List.fromList([1]),
        modifiedMs: 100,
        writerDeviceId: 'dev-b',
      );
      expect(
        lastWriterWins(local, _remote(100, 'dev-a'), localDeviceId: 'dev-z'),
        isA<KeepLocal>(),
      );
      expect(
        lastWriterWins(local, _remote(100, 'dev-c'), localDeviceId: 'dev-z'),
        isA<KeepRemote>(),
      );
    });

    test('a tie without a local device id keeps the remote value', () {
      expect(
        lastWriterWins(_local(100), _remote(100, 'dev-z')),
        isA<KeepRemote>(),
      );
    });
  });
}
