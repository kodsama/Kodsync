import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/directory.dart';
import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/client.dart' show encodePeerVector, kPeerWrapsMax;
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/peer_socket_io.dart';
import 'package:kodsync/testing.dart' show MemoryAdapter, MemorySecretStore;
import 'package:kodsync/src/tls/openssl.dart' show TlsIntegrityFailure;
import 'package:test/test.dart';

import 'support/folder_group.dart';

import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;

import 'tls/support/tls_support.dart';
import 'support/memory_feed_archive.dart';

import 'package:kodsync/src/client.dart' show KodsyncPeerSteps;
import 'package:kodsync/src/chain.dart';
import 'package:kodsync/src/codec.dart' show unb64u;
import 'package:kodsync/src/crypto.dart' show sha512;
import 'package:kodsync/src/feed.dart';
import 'package:kodsync/src/feed_writer.dart';
import 'package:kodsync/src/pool_scope.dart';

import 'support/admit.dart';
import 'support/member_key.dart';
import 'support/pool_layout.dart';

/// A folder store that refuses every call once [locked] is set.
class _GuardedFolder implements FolderStore {
  _GuardedFolder(this._inner);

  final FolderStore _inner;
  bool locked = false;

  void _check() {
    if (locked) throw StateError('the folder was read during a peer exchange');
  }

  @override
  Future<List<String>> list(String dir) async {
    _check();
    return _inner.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) async {
    _check();
    return _inner.read(path);
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    _check();
    return _inner.writeOnce(path, bytes);
  }

  @override
  Future<void> delete(String path) async {
    _check();
    return _inner.delete(path);
  }

  @override
  Future<int?> modifiedMs(String path) async {
    _check();
    return _inner.modifiedMs(path);
  }
}

/// An archive whose next read of one segment hands out altered bytes. The
/// exchange reads a segment to send it before it verifies its own copy, so the
/// altered bytes go to the peer while this device's own view stays intact.
class _TamperArchive implements FeedArchive {
  _TamperArchive(this._inner);

  final FeedArchive _inner;
  int? _tamperSeq;

  void tamperNextRead(int seq) => _tamperSeq = seq;

  @override
  Future<int?> highestSeq(String deviceId) => _inner.highestSeq(deviceId);

  @override
  Future<Uint8List?> segment(String deviceId, int seq) async {
    final raw = await _inner.segment(deviceId, seq);
    if (raw == null || _tamperSeq != seq) return raw;
    _tamperSeq = null;
    final altered = Uint8List.fromList(raw);
    altered[altered.length - 1] ^= 0x01;
    return altered;
  }

  @override
  Future<void> store(String deviceId, int seq, Uint8List raw) =>
      _inner.store(deviceId, seq, raw);
}

Kodsync _device(
  String name,
  int seed, {
  SecretStore? secrets,
  FeedArchive? archive,
  FolderStore? join,
}) =>
    folderDevice(name, seed, secrets: secrets, archive: archive, folder: join);

/// Opens [name] again over the storage it had, with [folder] as its folder.
/// The restart is how a test gives a device other folder limits.
Future<Kodsync> _restart(
  String name,
  int seed,
  SecretStore secrets,
  FolderMode folder,
) async {
  final d = folderDevice(
    name,
    seed,
    secrets: secrets,
    archive: folder.archive,
    limits: folder.limits,
    openFolder: (_) => folder,
  );
  await d.open();
  return d;
}

/// [a] creates a folder pool at [folder]; [b] joins it, and A takes B in.
Future<void> _join(
  Kodsync a,
  MemoryAdapter adA,
  Kodsync b,
  MemoryAdapter adB,
) async {
  final offer = await b.openOffer(adapter: adB);
  final approval = await a.approveOffer(await a.readOffer(offer.qrText));
  final (incoming, _) = await admitOffer(a, approval, b, offer);
  await b.acceptWelcome(incoming!, digits: incoming.digits, adapter: adB);
  await a.sync(adA);
}

/// Opens one peer session between [dialer] and [acceptor] over loopback.
/// Each side's result is its session or the error it refused with.
Future<(Object, Object)> _handshake(Kodsync dialer, Kodsync acceptor) async {
  final listener = await listenPeer('127.0.0.1', 0);
  try {
    final accepted = listener.connections.first;
    final dialed = await dialPeer(
      '127.0.0.1',
      listener.port,
      allowLoopback: true,
    );
    final served = await accepted;
    Future<Object> open(
      Kodsync d,
      PeerChannel c,
      bool initiator,
      String? expect,
    ) => d
        .openPeerSession(c, initiator: initiator, expectPeer: expect)
        .then<Object>((s) => s, onError: (Object err) => err);
    final r = await Future.wait([
      open(dialer, dialed, true, acceptor.device.id),
      open(acceptor, served, false, null),
    ]);
    return (r[0], r[1]);
  } finally {
    await listener.close();
  }
}

/// Runs one segment exchange between [x] and [y] over a fresh session. Each
/// side's result is its report or the error it refused with.
Future<(Object, Object)> _exchange(
  Kodsync x,
  MemoryAdapter adX,
  Kodsync y,
  MemoryAdapter adY,
) async {
  final listener = await listenPeer('127.0.0.1', 0);
  PeerSession? sx;
  PeerSession? sy;
  try {
    final accepted = listener.connections.first;
    final dialed = await dialPeer(
      '127.0.0.1',
      listener.port,
      allowLoopback: true,
    );
    final served = await accepted;
    // Both handshakes run at once: each side waits for the other's hello.
    final opened = await Future.wait([
      x.openPeerSession(dialed, initiator: true, expectPeer: y.device.id),
      y.openPeerSession(served, initiator: false),
    ]);
    sx = opened[0];
    sy = opened[1];
    Future<Object> run(Kodsync d, MemoryAdapter ad, PeerSession s) => d
        .syncWithPeer(s, ad)
        .then<Object>((r) => r, onError: (Object err) => err);
    // Both sides send their vector before either reads, so they run at once.
    final r = await Future.wait([run(x, adX, sx), run(y, adY, sy)]);
    return (r[0], r[1]);
  } finally {
    await sx?.close();
    await sy?.close();
    await listener.close();
  }
}

/// Copies every file under [from] to the same path under [to].
void _copyTree(Directory from, Directory to) {
  for (final entry in from.listSync(recursive: true)) {
    if (entry is! File) continue;
    final rel = entry.path.substring(from.path.length);
    final target = File('${to.path}$rel');
    target.parent.createSync(recursive: true);
    target.writeAsBytesSync(entry.readAsBytesSync());
  }
}

/// Copies the newest segment [device] wrote under [from] to the same path
/// under [to], as a folder that accepts a late write would hold it. Returns
/// its seq.
int _leakNewest(Directory from, Directory to, String device) {
  final seqs = [
    for (final f in Directory('${from.path}/feeds/$device').listSync())
      int.parse(f.uri.pathSegments.last.split('.').first),
  ];
  final seq = seqs.reduce((x, y) => x > y ? x : y);
  final rel = 'feeds/$device/$seq.seg';
  File('${to.path}/$rel')
    ..parent.createSync(recursive: true)
    ..writeAsBytesSync(File('${from.path}/$rel').readAsBytesSync());
  return seq;
}

class _Pair {
  _Pair({
    required this.a,
    required this.b,
    required this.adA,
    required this.adB,
    required this.guardB,
    required this.archiveA,
    required this.archiveB,
    required this.bSecrets,
  });

  final Kodsync a;
  Kodsync b;
  final MemoryAdapter adA;
  final MemoryAdapter adB;
  final _GuardedFolder guardB;
  final _TamperArchive archiveA;
  final MemoryFeedArchive archiveB;
  final SecretStore bSecrets;
}

/// A creates a folder pool in memory; B joins it through the folder.
Future<_Pair> _pair() async {
  final folder = MemoryFolderStore();
  final archiveA = _TamperArchive(MemoryFeedArchive());
  final a = _device('AAAAAAAAAAAAAAAAAAAAAA', 1, archive: archiveA);
  await a.open();
  await a.createPool(routes: [PoolRoute.folder(folderDescriptor(folder))]);
  final bSecrets = MemorySecretStore();
  final guardB = _GuardedFolder(folder);
  final archiveB = MemoryFeedArchive();
  final b = _device(
    'BAAAAAAAAAAAAAAAAAAAAA',
    2,
    secrets: bSecrets,
    archive: archiveB,
    join: guardB,
  );
  await b.open();
  final adA = MemoryAdapter();
  final adB = MemoryAdapter();
  await _join(a, adA, b, adB);
  return _Pair(
    a: a,
    b: b,
    adA: adA,
    adB: adB,
    guardB: guardB,
    archiveA: archiveA,
    archiveB: archiveB,
    bSecrets: bSecrets,
  );
}

void main() {
  setUpAll(() {
    if (openSslSkip == null) loadOpenSsl();
  });

  group('exchange between members', () {
    test(
      'B learns A\'s new record from A directly, with no folder read',
      () async {
        final p = await _pair();
        p.adA.put('notes', 'n1', 'hello', modifiedMs: 1);
        await p.a.sync(p.adA);
        p.guardB.locked = true;
        final (_, rb) = await _exchange(p.a, p.adA, p.b, p.adB);
        expect(p.adB.text('notes', 'n1'), 'hello');
        expect(rb, isA<PeerSyncReport>());
        expect((rb as PeerSyncReport).applied, 1);
        expect(rb.refusals, isEmpty);
        expect(
          await p.archiveB.highestSeq(
            archiveKey(p.a.pool!.poolId, p.a.device.id),
          ),
          isNotNull,
        );
      },
    );

    test('an altered segment is refused and reported, never applied', () async {
      final p = await _pair();
      p.adA.put('notes', 'n1', 'first', modifiedMs: 1);
      await p.a.sync(p.adA);
      await _exchange(p.a, p.adA, p.b, p.adB);
      expect(p.adB.text('notes', 'n1'), 'first');

      p.adA.put('notes', 'n2', 'forged', modifiedMs: 2);
      await p.a.sync(p.adA);
      p.archiveA.tamperNextRead(
        (await p.archiveA.highestSeq(
          archiveKey(p.a.pool!.poolId, p.a.device.id),
        ))!,
      );
      final (_, rb) = await _exchange(p.a, p.adA, p.b, p.adB);
      expect(p.adB.text('notes', 'n2'), isNull);
      expect(rb, isA<PeerSyncReport>());
      expect((rb as PeerSyncReport).applied, 0);
      expect(rb.refusals, isNotEmpty);
    });

    test('a seen vector over its device cap closes the exchange', () async {
      final p = await _pair();
      final (ra, rb) = await _rawVector(p);
      expect(ra, isA<PeerSession>());
      expect(rb, isA<PeerException>());
      expect((rb as PeerException).message, 'seen vector over its cap');
    });

    test('an answer over the receiver\'s file cap applies nothing', () async {
      final p = await _pair();
      p.adA.put('notes', 'n1', 'one', modifiedMs: 1);
      await p.a.sync(p.adA);
      p.adA.put('notes', 'n2', 'two', modifiedMs: 2);
      await p.a.sync(p.adA);
      // B restarts over the same storage with a one-file cap for the sync.
      p.b = await _restart(
        'BAAAAAAAAAAAAAAAAAAAAA',
        2,
        p.bSecrets,
        FolderMode(
          store: p.guardB,
          archive: p.archiveB,
          limits: const FolderLimits(filesPerSync: 1),
        ),
      );
      final (_, rb) = await _exchange(p.a, p.adA, p.b, p.adB);
      expect(rb, isA<PeerException>());
      expect((rb as PeerException).message, 'answer over the file cap');
      expect(p.adB.text('notes', 'n1'), isNull);
      expect(p.adB.text('notes', 'n2'), isNull);
    });

    test('an epoch wrap over its byte cap closes the exchange', () async {
      final p = await _pair();
      final (ra, rb) = await _rawWraps(p, [(2, 100 * 1024)]);
      expect(ra, isA<PeerSession>());
      expect(rb, isA<PeerException>());
      expect((rb as PeerException).message, 'wrap over its cap');
    });

    test('an answer over the wrap cap closes the exchange', () async {
      final p = await _pair();
      final (_, rb) = await _rawWraps(p, [
        for (var e = 2; e <= kPeerWrapsMax + 2; e++) (e, 16),
      ]);
      expect(rb, isA<PeerException>());
      expect((rb as PeerException).message, 'answer over the wrap cap');
    });

    test('an answer that repeats an epoch wrap closes the exchange', () async {
      final p = await _pair();
      final (_, rb) = await _rawWraps(p, [(2, 16), (2, 16)]);
      expect(rb, isA<PeerException>());
      expect((rb as PeerException).message, 'answer repeats an epoch wrap');
    });

    test('a segment that is no member\'s signed bytes is dropped on arrival, '
        'and the sync still reads the rest', () async {
      final p = await _pair();
      final junk = Uint8List.fromList(List.filled(1024 * 1024, 7));
      final (_, rb) = await _rawAnswer(p, (sa) async {
        await sa.send(Uint8List.fromList([0x01, ...junk]));
        await sa.send(Uint8List.fromList([0x02, 0, 0, 0, 1]));
        await sa.send(Uint8List.fromList([0x04, 0, 0, 0, 0]));
      });
      expect(rb, isA<PeerSyncReport>());
      expect((rb as PeerSyncReport).received, 0);
      expect(rb.applied, 0);
      expect(rb.refusals, isNotEmpty);
    });

    test('a real segment with a broken signature is dropped on arrival, '
        'not held for the read', () async {
      final p = await _pair();
      p.adA.put('notes', 'n1', 'signed', modifiedMs: 1);
      await p.a.sync(p.adA);
      final feed = archiveKey(p.a.pool!.poolId, p.a.device.id);
      final seq = (await p.archiveA.highestSeq(feed))!;
      final raw = Uint8List.fromList((await p.archiveA.segment(feed, seq))!);
      raw[raw.length - 1] ^= 0xff;
      final (_, rb) = await _rawAnswer(p, (sa) async {
        await sa.send(Uint8List.fromList([0x01, ...raw]));
        await sa.send(Uint8List.fromList([0x02, 0, 0, 0, 1]));
        await sa.send(Uint8List.fromList([0x04, 0, 0, 0, 0]));
      });
      expect(rb, isA<PeerSyncReport>());
      expect((rb as PeerSyncReport).received, 0);
      expect(rb.refusals.single.kind, FolderRefusalKind.badSignature);
      expect(p.adB.text('notes', 'n1'), isNull);
    });
  });

  group('a dialed peer', () {
    test('that is not an active member, or is this device, is refused before '
        'the handshake', () async {
      final p = await _pair();
      final listener = await listenPeer('127.0.0.1', 0);
      try {
        for (final expect in ['NOTAMEMBERAAAAAAAAAAAA', p.a.device.id]) {
          final dialed = await dialPeer(
            '127.0.0.1',
            listener.port,
            allowLoopback: true,
          );
          await expectLater(
            p.a.openPeerSession(dialed, initiator: true, expectPeer: expect),
            throwsA(isA<PeerException>()),
          );
        }
      } finally {
        await listener.close();
      }
    });
  });

  group('a removed member', () {
    late Directory root;
    late Directory dirA;
    late Directory dirC;
    late Kodsync a;
    late Kodsync b;
    late Kodsync c;
    late MemoryAdapter adA;
    late MemoryAdapter adB;
    late MemoryAdapter adC;
    late MemoryFeedArchive archiveA;
    late MemoryFeedArchive archiveB;
    late SecretStore secretsC;
    late MemoryFeedArchive archiveC;

    setUp(() async {
      root = Directory.systemTemp.createTempSync('kodsync-peer-');
      dirA = Directory('${root.path}/a')..createSync();
      dirC = Directory('${root.path}/c')..createSync();
      archiveA = MemoryFeedArchive();
      archiveB = MemoryFeedArchive();
      archiveC = MemoryFeedArchive();
      secretsC = MemorySecretStore();
      adA = MemoryAdapter();
      adB = MemoryAdapter();
      adC = MemoryAdapter();

      a = _device('AAAAAAAAAAAAAAAAAAAAAA', 1, archive: archiveA);
      await a.open();
      await a.createPool(
        routes: [PoolRoute.folder(folderDescriptor(DirectoryStore(dirA.path)))],
      );
      b = _device(
        'BAAAAAAAAAAAAAAAAAAAAA',
        2,
        archive: archiveB,
        join: DirectoryStore(dirA.path),
      );
      await b.open();
      await _join(a, adA, b, adB);
      c = _device(
        'CAAAAAAAAAAAAAAAAAAAAA',
        3,
        secrets: secretsC,
        archive: archiveC,
        join: DirectoryStore(dirA.path),
      );
      await c.open();
      await _join(a, adA, c, adC);

      // C keeps a private copy of the folder, taken while it is a member.
      _copyTree(dirA, dirC);
      await a.removeDevice(c.device.id);

      // C writes into its copy only. That segment then reaches the shared
      // folder late, as a stale client's write would.
      c = await _restart(
        'CAAAAAAAAAAAAAAAAAAAAA',
        3,
        secretsC,
        FolderMode(store: DirectoryStore(dirC.path), archive: archiveC),
      );
      adC.put('notes', 'secret', 'after removal', modifiedMs: 5);
      await c.sync(adC);
      _leakNewest(dirC, dirA, c.device.id);
    });

    tearDown(() => root.deleteSync(recursive: true));

    test('a peer that has the removal refuses the removed device', () async {
      await b.sync(adB);
      expect(adB.text('notes', 'secret'), isNull);
      final (_, rb) = await _handshake(c, b);
      expect(rb, isA<TlsIntegrityFailure>());
      expect((rb as TlsIntegrityFailure).message, contains('not pinned'));
    });

    test('a member that missed the rotation catches up over the session alone, '
        'and the removed member stays refused', () async {
      // B has not synced since before the removal: it holds epoch 1 and no
      // removal entry. The session's key comes from epoch 1, which A keeps.
      adA.put('notes', 'after', 'rotated', modifiedMs: 6);
      await a.sync(adA);
      expect(b.pool!.currentEpoch, 1);

      final (ra, rb) = await _exchange(a, adA, b, adB);
      expect(ra, isA<PeerSyncReport>());
      expect(rb, isA<PeerSyncReport>());
      expect(adB.text('notes', 'after'), 'rotated');
      expect(b.pool!.currentEpoch, 2);

      // The removed member, still on epoch 1, is refused by the caught-up B.
      final (_, rc) = await _handshake(c, b);
      expect(rc, isA<TlsIntegrityFailure>());
      expect((rc as TlsIntegrityFailure).message, contains('not pinned'));
    });
  });

  group('a fork settled over a peer exchange', () {
    test('keeps the stored sibling of a member that acknowledged it before it '
        'signed its own entry at that seq', () async {
      final folder = MemoryFolderStore();
      final archiveA = MemoryFeedArchive();
      final secretsA = MemorySecretStore();
      final secretsB = MemorySecretStore();
      final a = _device(
        'AAAAAAAAAAAAAAAAAAAAAA',
        1,
        secrets: secretsA,
        archive: archiveA,
      );
      await a.open();
      await a.createPool(routes: [PoolRoute.folder(folderDescriptor(folder))]);
      final b = _device(
        'BAAAAAAAAAAAAAAAAAAAAA',
        2,
        secrets: secretsB,
        archive: MemoryFeedArchive(),
        join: folder,
      );
      await b.open();
      final c = _device(
        'CAAAAAAAAAAAAAAAAAAAAA',
        3,
        archive: MemoryFeedArchive(),
        join: folder,
      );
      await c.open();
      final adA = MemoryAdapter();
      final adB = MemoryAdapter();
      await _join(a, adA, b, adB);
      await _join(a, adA, c, MemoryAdapter());
      await b.sync(adB);

      // B removes C at seq n. A adopts it and acknowledges it, and B stores
      // that acknowledgement. C never syncs again, so it votes for nothing.
      Future<Map<String, Object?>> chainOfB() async =>
          (await storedPoolJson(secretsB))['chain']! as Map<String, Object?>;
      final n = ((await chainOfB())['hashes']! as List).length;
      await b.removeDevice(c.device.id);
      await a.sync(adA);
      await b.sync(adB);
      final stored = await chainOfB();
      final storedAtN = (stored['hashes']! as List)[n];
      expect(
        (stored['confirmed']! as Map)[a.device.id],
        greaterThanOrEqualTo(n),
      );

      // A then signs its own removal of B at seq n, after the fact, and names
      // that entry as its head. Only a peer exchange carries it to B.
      final poolId = a.pool!.poolId;
      final signer = await storedSignKey(secretsA, folderTestApp);
      final backdated = await buildChainEntry(
        app: folderTestApp,
        poolId: poolId,
        seq: n,
        prev: unb64u((stored['hashes']! as List)[n - 1]! as String),
        kind: ChainKind.remove,
        actor: a.device.id,
        payload: ChainPayload.remove(deviceId: b.device.id),
        signer: signer,
        random: Random(7),
      );
      await FeedWriter(
        app: folderTestApp,
        poolId: poolId,
        deviceId: a.device.id,
        archive: scopeToPool(
          FolderMode(store: MemoryFolderStore(), archive: archiveA),
          poolId,
        ).archive,
        folder: MemoryFolderStore(),
        signer: signer,
        random: Random(8),
        marker: PublishMarker(MemorySecretStore(), 'publish'),
      ).append([
        FeedEntry(FeedKind.chain, backdated),
        FeedEntry(
          FeedKind.seen,
          encodeSeenVector(ChainHead(n, await sha512(backdated)), const {}),
        ),
      ]);

      // The votes split, and the order rules alone would pick A's entry, which
      // removes B. A confirmed B's entry first, so A's entry is withdrawn.
      final (_, rb) = await _exchange(a, adA, b, adB);
      expect(rb, isA<PeerSyncReport>());
      expect(b.pool, isNotNull);
      expect(((await chainOfB())['hashes']! as List)[n], storedAtN);
    });
  });
}

/// A member that answers with the epoch wraps [wraps] names, as (epoch, size)
/// pairs, after the seen vector and the segment and wrap ends of B.
Future<(Object, Object)> _rawWraps(_Pair p, List<(int, int)> wraps) =>
    _rawAnswer(p, (sa) async {
      await sa.send(Uint8List.fromList([0x02, 0, 0, 0, 0]));
      for (final (epoch, size) in wraps) {
        await sa.send(
          Uint8List.fromList([
            0x03,
            ...(ByteData(4)..setUint32(0, epoch)).buffer.asUint8List(),
            ...List.filled(size, 7),
          ]),
        );
      }
    });

/// A member that sends its answer through [answer]: the frames after B's seen
/// vector. B reads them as a sync would. Returns A's session and B's outcome.
Future<(Object, Object)> _rawAnswer(
  _Pair p,
  Future<void> Function(PeerSession sa) answer,
) async {
  final listener = await listenPeer('127.0.0.1', 0);
  try {
    final accepted = listener.connections.first;
    final dialed = await dialPeer(
      '127.0.0.1',
      listener.port,
      allowLoopback: true,
    );
    final served = await accepted;
    final opened = await Future.wait([
      p.a.openPeerSession(dialed, initiator: true, expectPeer: p.b.device.id),
      p.b.openPeerSession(served, initiator: false),
    ]);
    final sa = opened[0];
    final sb = opened[1];
    final rb = p.b
        .syncWithPeer(sb, p.adB)
        .then<Object>((r) => r, onError: (Object e) => e);
    await sa.send(encodePeerVector({}, 1));
    await sa.receive();
    while (true) {
      final frame = await sa.receive();
      if (frame.isNotEmpty && frame[0] == 0x04) break;
    }
    await answer(sa);
    final result = await rb;
    await sa.close();
    await sb.close();
    return (sa, result);
  } finally {
    await listener.close();
  }
}

/// A seen vector over its device cap, sent by A, then read by B. Returns each
/// side's outcome: A's session, and B's error.
Future<(Object, Object)> _rawVector(_Pair p) async {
  final listener = await listenPeer('127.0.0.1', 0);
  try {
    final accepted = listener.connections.first;
    final dialed = await dialPeer(
      '127.0.0.1',
      listener.port,
      allowLoopback: true,
    );
    final served = await accepted;
    final opened = await Future.wait([
      p.a.openPeerSession(dialed, initiator: true, expectPeer: p.b.device.id),
      p.b.openPeerSession(served, initiator: false),
    ]);
    final sa = opened[0];
    final sb = opened[1];
    await sa.send(
      encodePeerVector({for (var i = 0; i < 300; i++) 'd$i': 0}, 1),
    );
    final rb = await p.b
        .syncWithPeer(sb, p.adB)
        .then<Object>((r) => r, onError: (Object e) => e);
    await sa.close();
    await sb.close();
    return (sa, rb);
  } finally {
    await listener.close();
  }
}
