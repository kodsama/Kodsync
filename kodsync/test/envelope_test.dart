import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/envelope.dart';
import 'package:kodsync/src/errors.dart' show RecordTooLargeException;
import 'package:kodsync/src/pool_keys.dart';
import 'package:test/test.dart';

Uint8List bytes(int n, [int start = 0]) =>
    Uint8List.fromList([for (var i = 0; i < n; i++) (start + i * 7) & 0xff]);

void main() {
  final random = Random(5);
  PoolKeys keys({String pool = 'ABCDEFGH23456789', int k = 0}) => PoolKeys(
    naming: Uint8List(64),
    app: 'notes',
    poolId: pool,
    epochs: {1: bytes(32, k), 2: bytes(32, k + 100)},
  );

  Future<Uint8List> seal(
    PoolKeys k, {
    Uint8List? body,
    Sensitivity s = Sensitivity.normal,
    int? epoch,
  }) => sealRecordData(
    keys: k,
    collection: 'notes',
    localId: 'n1',
    body: body,
    modifiedMs: 1700000000123,
    schema: 7,
    writerDeviceId: 'device-a',
    writerHead: ChainHead(3, Uint8List(kChainHashBytes)),
    random: random,
    sensitivity: s,
    epoch: epoch,
  );

  Future<String> idOf(PoolKeys k) => k.recordId('notes', 'n1');

  test('a record that does not compress below the cap is refused', () async {
    // Random bytes do not deflate, so the plain body stays over the cap.
    final body = Uint8List.fromList([
      for (var i = 0; i < kPlainMaxBytes; i++) random.nextInt(256),
    ]);
    await expectLater(
      seal(keys(), body: body),
      throwsA(isA<RecordTooLargeException>()),
    );
  });

  test('round trip keeps every field', () async {
    final k = keys();
    final body = bytes(100);
    final data = await seal(k, body: body);
    final o = await openRecordData(
      keys: k,
      recordId: await idOf(k),
      data: data,
    );
    expect(o.collection, 'notes');
    expect(o.localId, 'n1');
    expect(o.body, body);
    expect(o.deleted, isFalse);
    expect(o.modifiedMs, 1700000000123);
    expect(o.schema, 7);
    expect(o.writerDeviceId, 'device-a');
    expect(o.epoch, 2);
    expect(data[0], kProtocolVersion);
    expect(peekEpoch(data), 2);
  });

  test('high sensitivity round trips too', () async {
    final k = keys();
    final data = await seal(k, body: bytes(100), s: Sensitivity.high);
    final o = await openRecordData(
      keys: k,
      recordId: await idOf(k),
      data: data,
    );
    expect(o.body, bytes(100));
  });

  group('padding', () {
    test('normal uses Padmé buckets, at most about 12 percent over', () {
      expect(paddedLength(1, Sensitivity.normal), 64);
      expect(paddedLength(65, Sensitivity.normal), 72);
      expect(paddedLength(1000, Sensitivity.normal), 1024);
      expect(paddedLength(1025, Sensitivity.normal), 1088);
      for (var n = 64; n < 20000; n += 37) {
        final p = paddedLength(n, Sensitivity.normal);
        expect(p, greaterThanOrEqualTo(n));
        expect(p - n, lessThanOrEqualTo(n ~/ 8), reason: 'length $n');
      }
    });

    test('high pads to a power of two, at least 4 KiB', () {
      expect(paddedLength(1, Sensitivity.high), 4096);
      expect(paddedLength(4096, Sensitivity.high), 4096);
      expect(paddedLength(4097, Sensitivity.high), 8192);
      expect(paddedLength(1000, Sensitivity.high), 4096);
    });

    test(
      'a sealed record adds no more than kRecordOverhead to its plain',
      () async {
        final k = keys();
        // Random-looking bytes do not compress, so the plain length is known:
        // 2+5 + 2+2 + 8 + 2+8 + 2 + 4 + 50 = 85, padded to 88 (normal).
        final body = Uint8List.fromList(
          List.generate(50, (i) => (i * 167 + 13) % 251),
        );
        final normal = await seal(k, body: body);
        final high = await seal(k, body: body, s: Sensitivity.high);
        expect(
          normal.length - 88,
          inInclusiveRange(kHeaderBytes, kRecordOverhead),
        );
        expect(
          high.length - 4096,
          inInclusiveRange(kHeaderBytes, kRecordOverhead),
        );
      },
    );
  });

  group('sensitivity flag', () {
    test('a high record keeps its class through open and re-seal', () async {
      final k = keys();
      final body = bytes(100);
      final high = await seal(k, body: body, s: Sensitivity.high);
      expect(high[1] & 4, 4);
      final opened = await openRecordData(
        keys: k,
        recordId: await idOf(k),
        data: high,
      );
      expect(opened.sensitivity, Sensitivity.high);
      final resealed = await seal(
        k,
        body: opened.body,
        s: opened.sensitivity,
        epoch: 2,
      );
      expect(
        resealed.length - 4096,
        inInclusiveRange(kHeaderBytes, kRecordOverhead),
      );
    });

    test('a normal record stays unflagged', () async {
      final k = keys();
      final data = await seal(k, body: bytes(100));
      expect(data[1] & 4, 0);
      final opened = await openRecordData(
        keys: k,
        recordId: await idOf(k),
        data: data,
      );
      expect(opened.sensitivity, Sensitivity.normal);
    });
  });

  group('compression', () {
    test('is used when it makes the body smaller', () async {
      final k = keys();
      final body = Uint8List.fromList(List.filled(2000, 97));
      final data = await seal(k, body: body);
      expect(data[1] & 1, 1);
      // 2000 bytes of one letter compress to a few bytes; the rest is header
      // and seal overhead.
      expect(data.length, lessThan(400));
      final o = await openRecordData(
        keys: k,
        recordId: await idOf(k),
        data: data,
      );
      expect(o.body, body);
    });

    test('is skipped when it does not help', () async {
      final k = keys();
      final body = Uint8List.fromList(
        List.generate(64, (i) => (i * 167 + 13) % 251),
      );
      expect((await seal(k, body: body))[1] & 1, 0);
    });

    test('inflating past 8 MiB is refused', () async {
      final k = keys();
      final bomb = Uint8List(kMaxInflated + 1);
      final data = await seal(k, body: bomb);
      expect(data.length, lessThan(100000));
      await expectLater(
        openRecordData(keys: k, recordId: await idOf(k), data: data),
        throwsA(isA<IntegrityException>()),
      );
    }, timeout: const Timeout(Duration(minutes: 2)));
  });

  test(
    'a record over the server limit is refused before it is parsed',
    () async {
      final k = keys();
      await expectLater(
        openRecordData(
          keys: k,
          recordId: await idOf(k),
          data: Uint8List(kRecordMaxBytes + 1),
        ),
        throwsA(
          isA<IntegrityException>().having(
            (e) => e.message,
            'message',
            'record too large',
          ),
        ),
      );
    },
  );

  test('tombstone has flag 2, an empty body and opens as deleted', () async {
    final k = keys();
    final data = await seal(k);
    expect(data[1] & 2, 2);
    final o = await openRecordData(
      keys: k,
      recordId: await idOf(k),
      data: data,
    );
    expect(o.deleted, isTrue);
    expect(o.body, isEmpty);
  });

  group('integrity', () {
    test('changing any single byte fails', () async {
      final k = keys();
      final id = await idOf(k);
      final data = await seal(k, body: bytes(20));
      for (var i = 0; i < data.length; i++) {
        final t = Uint8List.fromList(data)..[i] ^= 0x01;
        await expectLater(
          openRecordData(keys: k, recordId: id, data: t),
          throwsA(isA<IntegrityException>()),
          reason: 'byte $i',
        );
      }
    });

    test('a truncated or extended record fails', () async {
      final k = keys();
      final id = await idOf(k);
      final data = await seal(k, body: bytes(20));
      for (final t in [
        data.sublist(0, data.length - 1),
        Uint8List.fromList([...data, 0]),
        Uint8List(10),
      ]) {
        await expectLater(
          openRecordData(keys: k, recordId: id, data: t),
          throwsA(isA<IntegrityException>()),
        );
      }
    });

    test('another record id fails: the server cannot move a record', () async {
      final k = keys();
      final data = await seal(k, body: bytes(20));
      await expectLater(
        openRecordData(
          keys: k,
          recordId: await k.recordId('notes', 'n2'),
          data: data,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('another pool fails', () async {
      final data = await seal(keys(), body: bytes(20));
      final other = keys(pool: 'ZZZZZZZZ23456789');
      await expectLater(
        openRecordData(keys: other, recordId: await idOf(keys()), data: data),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('a wrong epoch key fails', () async {
      final k = keys();
      final data = await seal(k, body: bytes(20), epoch: 2);
      final wrong = PoolKeys(
        naming: Uint8List(64),
        app: 'notes',
        poolId: k.poolId,
        epochs: {1: k.key(1), 2: bytes(32, 3)},
      );
      await expectLater(
        openRecordData(keys: wrong, recordId: await idOf(k), data: data),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('an epoch the reader does not hold fails', () async {
      final k = keys();
      final data = await seal(k, body: bytes(20), epoch: 2);
      final partial = PoolKeys(
        naming: Uint8List(64),
        app: 'notes',
        poolId: k.poolId,
        epochs: {1: k.key(1)},
      );
      await expectLater(
        openRecordData(keys: partial, recordId: await idOf(k), data: data),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('another app fails', () async {
      final k = keys();
      final data = await seal(k, body: bytes(20));
      final other = PoolKeys(
        naming: Uint8List(64),
        app: 'photos',
        poolId: k.poolId,
        epochs: k.epochs,
      );
      await expectLater(
        openRecordData(keys: other, recordId: await idOf(k), data: data),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  test('invalid names are refused before sealing', () {
    expect(() => checkRecordName('Bad Name', 'x'), throwsArgumentError);
    expect(() => checkRecordName('ok', ''), throwsArgumentError);
    expect(() => checkRecordName('ok', 'x' * 129), throwsArgumentError);
    expect(() => checkRecordName('ok', 'a\nb'), throwsArgumentError);
    expect(() => checkRecordName('ok', 'a\u0085b'), throwsArgumentError);
    expect(() => checkRecordName('ok', 'txt.\u202egpj'), throwsArgumentError);
    expect(() => checkRecordName('ok', 'caf\u00e9-\u{1f600}'), returnsNormally);
    expect(isReservedCollection('_ks.member'), isTrue);
    expect(isReservedCollection('notes'), isFalse);
  });
}
