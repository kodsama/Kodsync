import 'dart:math';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'adapter.dart';
import 'app_callback.dart';
import 'chain.dart';
import 'cms.dart' show wireVerifies;
import 'chain_rules.dart';
import 'chain_state.dart';
import 'codec.dart';
import 'config.dart';
import 'crypto.dart';
import 'der.dart' show compareDerBytes;
import 'envelope.dart';
import 'errors.dart';
import 'feed.dart';
import 'feed_archive.dart';
import 'models.dart';
import 'pool_keys.dart';
import 'members.dart' show kRouteCollection;

/// Why a device's feed is not applied at all. Its other segments and its
/// chain entries are judged on their own.
enum FeedRefusal {
  /// The folder shows a lower seq than the archive holds.
  rollback,

  /// The device signed two different segments with one seq.
  equivocation,

  /// Seqs are missing, or a segment does not follow the one before it.
  broken,
}

/// One device as the chain describes it.
class FeedMember implements ChainMemberRecord {
  FeedMember({
    required this.id,
    required this.signPub,
    required this.boxPub,
    this.addSeq,
    this.addedBy,
    this.admittedSeq,
  });

  final String id;
  @override
  Uint8List signPub;
  @override
  Uint8List boxPub;
  @override
  bool active = true;

  /// The chain seq of the add entry that admitted this device. Null for the
  /// genesis device.
  final int? addSeq;

  /// The member whose add entry admitted this device, which also wrote its
  /// first member record. Null for a device that came in on its own: the
  /// genesis device and a recovered one.
  final String? addedBy;

  /// The chain seq at which this device was admitted: 0 for the genesis device,
  /// the add's seq, or the recover-complete's seq. Null while a recovery of the
  /// device is open. It ranks members when their entries fork (see
  /// [_settlesBefore]).
  final int? admittedSeq;

  /// The first feed seq the current [signPub] signs. Segments below it are
  /// not its to sign.
  int signFromSeq = 0;

  /// The signing keys this device used before its last rekey, each with the
  /// seqs it covered. A superseded key signs nothing from its end point on.
  List<KeyEra> formerSignEras = [];

  /// The sealing keys this device used before its rekeys. A device id keeps
  /// them, so no later device may be admitted under one.
  List<Uint8List> formerBoxPubs = [];

  @override
  Iterable<Uint8List> get pastSignPubs => [
    for (final era in formerSignEras) era.signPub,
  ];

  @override
  Iterable<Uint8List> get pastBoxPubs => formerBoxPubs;

  FeedMember copy() =>
      FeedMember(
          id: id,
          signPub: signPub,
          boxPub: boxPub,
          addSeq: addSeq,
          addedBy: addedBy,
          admittedSeq: admittedSeq,
        )
        ..active = active
        ..signFromSeq = signFromSeq
        ..formerSignEras = List.of(formerSignEras)
        ..formerBoxPubs = List.of(formerBoxPubs);
}

/// A signing key and the feed seqs it signs: [fromSeq] up to [untilSeq],
/// which is null for the current key.
class KeyEra {
  const KeyEra({required this.signPub, required this.fromSeq, this.untilSeq});

  final Uint8List signPub;
  final int fromSeq;
  final int? untilSeq;

  bool covers(int seq) =>
      seq >= fromSeq && (untilSeq == null || seq < untilSeq!);
}

/// The membership chain as the feeds say it is. Built from the entries that
/// verify, under the rules in `docs/modes.md`.
class ChainView {
  ChainView({
    required this.members,
    required this.removedBy,
    required this.head,
    required this.kitSignPub,
    this.kitId,
    this.kitPackage,
    required this.kitBoxPub,
    this.kitWrapCommit,
    required this.forks,
    this.refusedEntries = const [],
    required this.epoch,
    required this.rotations,
    required this.rotationDue,
    required this.pendingRecovery,
    required this.pendingRecoveryStart,
    required this.entryHashes,
    this.siblingHashes = const {},
    this.protocol = kProtocolMin,
    this.deleted = false,
    this.kitSpent = false,
  });

  /// Every device the chain ever admitted. Removed devices have `active` false.
  final Map<String, FeedMember> members;

  /// The pool's protocol. Upgrade entries are refused while this build speaks
  /// one protocol, so it stays at genesis's.
  final int protocol;

  /// True when a verified delete entry is in the folder. The pool is gone.
  final bool deleted;

  /// True from a recover-cancel or recover-complete until a kit entry
  /// replaces the kit. A spent kit recovers nothing more.
  final bool kitSpent;

  /// The actor of the remove entry for each removed device.
  final Map<String, String> removedBy;

  /// The newest entry that joined the chain, or null when there is none.
  final ChainHead? head;
  final Uint8List? kitSignPub;

  /// The kit's id, from the genesis or the latest kit entry.
  final Uint8List? kitId;
  final Uint8List? kitPackage;
  final Uint8List? kitBoxPub;

  /// The commitment the kit's wrap key must match, from the genesis or kit entry.
  final Uint8List? kitWrapCommit;

  /// Every seq where two or more valid entries competed. Apps must show these:
  /// a fork means some device signed two histories or two members raced.
  final List<ChainFork> forks;

  /// Chain entries that reached their seq and were refused there, by actor.
  /// Entries behind a stopped head are never tried and are not listed.
  final List<({int seq, String actor})> refusedEntries;

  /// The newest epoch a rotate entry named, and the rotate entry behind each
  /// epoch: its commitment `SHA-512(auth)` and the head it follows. Epoch 1
  /// has no rotate entry: its wraps are bound to genesis.
  final int epoch;
  final Map<int, EpochBinding> rotations;

  /// Whether the chain says the next rotation is due. Devices hold their record
  /// writes until the rotate entry lands.
  final bool rotationDue;

  /// A device the kit started to recover, waiting for a member's veto or the
  /// kit's completion. Null when no recovery is open.
  final FeedMember? pendingRecovery;

  /// The hash of the recover-start entry that opened [pendingRecovery]. A
  /// member countersigns this hash, and a route's store clock times it
  /// too.
  final Uint8List? pendingRecoveryStart;

  /// The hash of the entry the chain follows at each seq, so a welcome that
  /// names a seq can be checked against the entry this device verified there.
  final Map<int, Uint8List> entryHashes;

  /// The other adds applied at a seq beside its head: adds by different members
  /// for different devices commute, so each is applied and the lowest hash
  /// heads the seq. They are kept so a later read still finds them.
  final Map<int, List<Uint8List>> siblingHashes;

  bool hasEntry(int seq, Uint8List hash) {
    final held = entryHashes[seq];
    if (held != null && constantTimeEquals(held, hash)) return true;
    for (final sibling in siblingHashes[seq] ?? const <Uint8List>[]) {
      if (constantTimeEquals(sibling, hash)) return true;
    }
    return false;
  }

  bool isActive(String deviceId) => members[deviceId]?.active ?? false;

  /// The active member admitted first (see [FeedMember.admittedSeq]). Work that
  /// must not race, such as re-sealing a removed device's records, is done by
  /// this member alone. Null when no member is active.
  String? get senior {
    FeedMember? first;
    for (final m in members.values) {
      if (m.active && (first == null || _admittedBefore(m, first))) first = m;
    }
    return first?.id;
  }

  /// The view of a read that verified no genesis. It is empty, but it still
  /// lists the forks and refusals the read found: two genesis entries compete
  /// with no winner, and the folder must show that.
  ChainView.none({required this.forks, required this.refusedEntries})
    : members = const {},
      removedBy = const {},
      head = null,
      kitSignPub = null,
      kitId = null,
      kitPackage = null,
      kitBoxPub = null,
      kitWrapCommit = null,
      epoch = 1,
      rotations = const {},
      rotationDue = false,
      pendingRecovery = null,
      pendingRecoveryStart = null,
      entryHashes = const {},
      siblingHashes = const {},
      protocol = kProtocolMin,
      deleted = false,
      kitSpent = false;

  static final ChainView empty = ChainView.none(
    forks: const [],
    refusedEntries: const [],
  );
}

/// Valid entries that extend one head. [winner] is the entry the chain
/// follows. Only a fork at genesis has no winner, since no member is admitted
/// there, and the chain stops at [seq].
class ChainFork {
  const ChainFork({
    required this.seq,
    required this.entries,
    required this.winner,
  });

  final int seq;
  final List<Uint8List> entries;
  final Uint8List? winner;
}

class _ChainState with ChainMembership implements ChainFacts {
  _ChainState({
    required this.members,
    required this.removedBy,
    required this.kitSignPub,
    required this.kitId,
    required this.kitPackage,
    required this.kitBoxPub,
    required this.kitKeys,
    this.kitWrapCommit,
  });

  final Map<String, FeedMember> members;
  final Map<String, String> removedBy;
  @override
  Uint8List? kitSignPub;
  Uint8List? kitId;
  Uint8List? kitPackage;
  @override
  Uint8List? kitBoxPub;
  @override
  final List<Uint8List> kitKeys;
  Uint8List? kitWrapCommit;
  int epoch = 1;
  final Map<int, EpochBinding> rotations = {};
  FeedMember? pending;
  Uint8List? pendingStart;
  @override
  bool kitSpent = false;

  /// Whether a rotation is due: a removal or rekey that leaves another member
  /// active makes it due, and a rotate clears it. See [rotationDueAfter].
  @override
  bool rotationDue = false;

  @override
  int get currentEpoch => epoch;

  @override
  int protocol = kProtocolMin;

  @override
  bool deleted = false;

  @override
  String? get pendingDevice => pending?.id;

  @override
  bool recoveryHoldsKey(Uint8List signPub, Uint8List boxPub) =>
      pending != null &&
      (constantTimeEquals(pending!.signPub, signPub) ||
          constantTimeEquals(pending!.boxPub, boxPub));

  @override
  Map<String, ChainMemberRecord> get devices => members;

  /// Applies [rotationDueAfter] for entry [e].
  void rotationAfter(ChainEntry e, {required bool othersActive}) {
    rotationDue = rotationDueAfter(
      due: rotationDue,
      kind: e.kind,
      othersActive: othersActive,
    );
  }

  _ChainState copy() =>
      _ChainState(
          members: {for (final e in members.entries) e.key: e.value.copy()},
          removedBy: Map.of(removedBy),
          kitSignPub: kitSignPub,
          kitId: kitId,
          kitPackage: kitPackage,
          kitBoxPub: kitBoxPub,
          kitKeys: [...kitKeys],
          kitWrapCommit: kitWrapCommit,
        )
        ..epoch = epoch
        ..rotations.addAll(rotations)
        ..pending = pending?.copy()
        ..pendingStart = pendingStart
        ..kitSpent = kitSpent
        ..rotationDue = rotationDue
        ..protocol = protocol
        ..deleted = deleted;
}

class _Candidate {
  _Candidate(this.entry, this.hash, this.carriers);

  final ChainEntry entry;
  final Uint8List hash;

  /// The segments that carry this entry. Usually one, but a copy in several
  /// feeds is one candidate.
  final List<Segment> carriers;
}

/// A candidate that verifies and follows the head, with the state it leads to.
class _Contender {
  _Contender(this.candidate, this.after, {this.siblings = const []});

  final _Candidate candidate;
  final _ChainState after;

  /// The hashes of the other adds applied beside this one, when it headed a
  /// commuted seq.
  final List<Uint8List> siblings;
}

/// Candidates a read holds for one seq from carriers other than their actor's
/// own segment. A folder can plant more at a seq; the rest are not read.
/// Entries in their actor's own segment are not capped: a folder can plant
/// forged segments under any device's name, so a cap there would let a forger
/// crowd out the real entry.
const int kChainCandidatesPerSeq = 32;

/// Per actor and seq, how many entries a read tries whose signature fails, and
/// how many whose signature verifies. A member signs a few entries at one seq
/// at most, so more verified ones are a flood. A failed signature is a forgery
/// and only costs its own budget, so it never stops a verified entry.
const int kChainAttemptsPerActor = 4;

/// Most own-segment signatures one read checks. A feed's segments are checked in
/// seq order and the first forgery ends that feed, so planted segments cost one
/// check per feed. This also bounds the genuine segments of a long history. Past
/// it, no own segment is taken, and its entries are judged as any other candidate.
const int kChainOwnSegmentChecksMax = 2048;

/// The inputs of one chain evaluation: what it verifies against, the outside
/// clocks, and the verdicts it shares with the other passes of the read.
class _ChainReader {
  const _ChainReader({
    required this.app,
    required this.poolId,
    required this.verdicts,
    required this.signatures,
    required this.own,
    required this.candidates,
    required this.acks,
    required this.confirmed,
    required this.stored,
    this.recoveryElapsed,
    this.recoveryContested,
  });

  final String app;
  final String poolId;
  final SignatureCache signatures;
  final ChainVerdicts verdicts;
  final _OwnCarriers own;
  final RecoveryElapsed? recoveryElapsed;
  final RecoveryContested? recoveryContested;

  /// Every parsed candidate of the read by the b64u of its hash, valid or not.
  /// An ack's path runs through them.
  final Map<String, _Candidate> candidates;

  /// Each member's acked head. Only the members active in a fork's parent vote.
  final Map<String, ChainHead> acks;

  /// The highest stored seq each ack named (see [ChainState.confirmed]).
  final Map<String, int> confirmed;

  /// The stored chain's entry hashes by seq.
  final List<Uint8List> stored;
}

/// The segments that carry a candidate in their own actor's feed, by feed and
/// in seq order, with the signature checks one read has spent on them.
class _OwnCarriers {
  _OwnCarriers(
    Iterable<Segment> segments, {
    this.maxChecks = kChainOwnSegmentChecksMax,
  }) {
    final seen = <Segment>{};
    for (final s in segments) {
      if (seen.add(s)) {
        (_feeds[s.deviceId] ??= []).add(s);
      }
    }
    for (final feed in _feeds.values) {
      feed.sort((a, b) => a.seq.compareTo(b.seq));
    }
  }

  final int maxChecks;
  final Map<String, List<Segment>> _feeds = {};
  final Map<Segment, ({FeedMember member, bool verdict})> _verdicts = {};
  int _checks = 0;

  /// Whether [carrier] verifies under [member], the key its feed's device held
  /// at its seq. Every earlier segment of the feed verifies first, so a forgery
  /// ends the feed: nothing after it is checked, and nothing after it is taken.
  Future<bool> signed(
    Segment carrier,
    FeedMember member,
    SignatureCache signatures,
  ) async {
    for (final s in _feeds[carrier.deviceId]!) {
      final known = _verdicts[s];
      if (known != null && identical(known.member, member)) {
        if (!known.verdict) return false;
      } else {
        if (_checks >= maxChecks) return false;
        _checks++;
        final ok = await _signedByMember(s, member, signatures);
        _verdicts[s] = (member: member, verdict: ok);
        if (!ok) return false;
      }
      if (identical(s, carrier)) return true;
    }
    // Unreachable: the carrier is in its feed's list, so the loop returns first.
    // coverage:ignore-line
    return false;
  }
}

/// Builds the chain from every entry in [raw] and [carried] that verifies and
/// extends the chain. Entries are self-signed, so a segment's own signature
/// does not matter for the chain itself. It does order the tries: see
/// [_contenders].
///
/// Where valid entries extend the same head, [_forkWinner] picks one from the
/// members' acks and from the entries' actors and kinds. Only the acks in
/// [acks] move a fork that the rules would otherwise settle the same way: a
/// member's ack names the branch it has verified, and [confirmed] and [stored]
/// say which branch the stored chain took. A fork after genesis always has a
/// winner, so the chain never stops there.
///
/// A read holds at most [kChainCandidatesPerSeq] candidates per seq from other
/// carriers, and tries at most [kChainAttemptsPerActor] verified and as many
/// unverified entries per actor at each seq, so a folder that plants entries
/// cannot force unbounded verification. Entries past those caps are never
/// tried and never listed.
Future<ChainView> evaluateChain({
  required String app,
  required String poolId,
  required Iterable<Uint8List> raw,
  Iterable<({Uint8List raw, Segment carrier})> carried = const [],
  RecoveryElapsed? recoveryElapsed,
  RecoveryContested? recoveryContested,
  ChainVerdicts? verdicts,
  SignatureCache? signatures,
  int ownSegmentChecks = kChainOwnSegmentChecksMax,
  Map<String, ChainHead> acks = const {},
  Map<String, int> confirmed = const {},
  List<Uint8List> stored = const [],
}) async {
  final bySeq = await _candidatesBySeq([
    for (final c in carried) (raw: c.raw, carrier: c.carrier),
    for (final r in raw) (raw: r, carrier: null),
  ]);
  final reader = _ChainReader(
    app: app,
    poolId: poolId,
    verdicts: verdicts ?? ChainVerdicts(),
    signatures: signatures ?? SignatureCache(),
    own: _OwnCarriers([
      for (final cands in bySeq.values)
        for (final c in cands)
          for (final carrier in c.carriers)
            if (carrier.deviceId == c.entry.actor) carrier,
    ], maxChecks: ownSegmentChecks),
    recoveryElapsed: recoveryElapsed,
    recoveryContested: recoveryContested,
    candidates: {
      for (final cands in bySeq.values)
        for (final c in cands) b64u(c.hash): c,
    },
    acks: acks,
    confirmed: confirmed,
    stored: stored,
  );
  _ChainState? state;
  var headSeq = -1;
  var headHash = ChainHead.zeroHash;
  final forks = <ChainFork>[];
  final refusedEntries = <({int seq, String actor})>[];
  final hashes = <int, Uint8List>{};
  final siblingHashes = <int, List<Uint8List>>{};
  while (true) {
    final contenders = await _contenders(
      bySeq[headSeq + 1] ?? const [],
      headHash,
      state,
      reader,
      refusedEntries,
    );
    if (contenders.isEmpty) break;
    final _Contender chosen;
    if (contenders.length == 1) {
      chosen = contenders.single;
    } else {
      final winner =
          await _commutedAdds(contenders, state, reader) ??
          _forkWinner(contenders, state, reader, headSeq + 1);
      forks.add(
        ChainFork(
          seq: headSeq + 1,
          entries: [for (final c in contenders) c.candidate.entry.raw],
          winner: winner?.candidate.entry.raw,
        ),
      );
      if (winner == null) break;
      chosen = winner;
    }
    state = chosen.after;
    headSeq = chosen.candidate.entry.seq;
    headHash = chosen.candidate.hash;
    hashes[headSeq] = headHash;
    if (chosen.siblings.isNotEmpty) siblingHashes[headSeq] = chosen.siblings;
  }
  final s = state;
  if (s == null) {
    return ChainView.none(forks: forks, refusedEntries: refusedEntries);
  }
  return ChainView(
    members: s.members,
    removedBy: s.removedBy,
    head: ChainHead(headSeq, headHash),
    kitSignPub: s.kitSignPub,
    kitId: s.kitId,
    kitPackage: s.kitPackage,
    kitBoxPub: s.kitBoxPub,
    kitWrapCommit: s.kitWrapCommit,
    forks: forks,
    refusedEntries: refusedEntries,
    epoch: s.epoch,
    rotations: Map.unmodifiable(s.rotations),
    rotationDue: s.rotationDue,
    pendingRecovery: s.pending,
    pendingRecoveryStart: s.pendingStart,
    entryHashes: Map.unmodifiable(hashes),
    siblingHashes: Map.unmodifiable(siblingHashes),
    protocol: s.protocol,
    deleted: s.deleted,
    kitSpent: s.kitSpent,
  );
}

/// The candidates at one seq that extend [headHash] and verify, each with the
/// state it leads to. Those in their actor's own segment come first, and only
/// when that segment's signature verifies under the actor's key: a forged
/// segment cannot move an entry ahead. The rest follow with their own budget,
/// so a forger's entries never use up what the real ones need.
///
/// Each group allows an actor [kChainAttemptsPerActor] failed signatures and
/// [kChainAttemptsPerActor] verified entries at this seq. A failed signature
/// is charged only when it fails, and a candidate whose budget is spent is not
/// verified at all. An entry whose actor holds no key costs nothing to check,
/// so only the first [kChainCandidatesPerSeq] such refusals at a seq are listed.
Future<List<_Contender>> _contenders(
  List<_Candidate> candidates,
  Uint8List headHash,
  _ChainState? state,
  _ChainReader reader,
  List<({int seq, String actor})> refusedEntries,
) async {
  final ownFirst = <_Candidate>[];
  final rest = <_Candidate>[];
  for (final c in candidates) {
    if (!_same(c.entry.prev, headHash)) continue;
    if (await _signedInOwnSegment(c, state, reader)) {
      ownFirst.add(c);
    } else {
      rest.add(c);
    }
  }
  final contenders = <_Contender>[];
  var keyless = 0;
  for (final group in [ownFirst, rest]) {
    final forged = <String, int>{};
    final verified = <String, int>{};
    for (final c in group) {
      final e = c.entry;
      final signer = await _signerOf(c, state);
      if (signer == null) {
        if (keyless++ < kChainCandidatesPerSeq) {
          refusedEntries.add((seq: e.seq, actor: e.actor));
        }
        continue;
      }
      if ((forged[e.actor] ?? 0) >= kChainAttemptsPerActor) continue;
      if (!await reader.verdicts.verifies(
        app: reader.app,
        poolId: reader.poolId,
        entry: e,
        signPub: signer,
      )) {
        forged[e.actor] = (forged[e.actor] ?? 0) + 1;
        refusedEntries.add((seq: e.seq, actor: e.actor));
        continue;
      }
      if ((verified[e.actor] ?? 0) >= kChainAttemptsPerActor) continue;
      verified[e.actor] = (verified[e.actor] ?? 0) + 1;
      final after = await _apply(state, c, reader);
      if (after == null) {
        refusedEntries.add((seq: e.seq, actor: e.actor));
      } else {
        contenders.add(_Contender(c, after));
      }
    }
  }
  return contenders;
}

/// Whether [c] is carried in its actor's own segment, and that segment's
/// signature verifies under the actor's key at [s]. Before genesis no key is
/// known, so nothing is.
Future<bool> _signedInOwnSegment(
  _Candidate c,
  _ChainState? s,
  _ChainReader reader,
) async {
  if (s == null) return false;
  final member = s.members[c.entry.actor];
  if (member == null) return false;
  for (final carrier in c.carriers) {
    if (carrier.deviceId != c.entry.actor) continue;
    if (await reader.own.signed(carrier, member, reader.signatures)) {
      return true;
    }
  }
  return false;
}

/// The key that must sign [c] to extend [state], or null when no key can: the
/// actor is not an active member, or, before genesis, the entry is not one its
/// creator signs.
Future<Uint8List?> _signerOf(_Candidate c, _ChainState? state) async {
  final e = c.entry;
  if (state != null) {
    if (e.kind == ChainKind.genesis) return null;
    return chainEntrySigner(e, state);
  }
  if (e.kind != ChainKind.genesis) return null;
  try {
    final body = ChainBody.parse(e.kind, e.payload);
    return e.actor == body.deviceId ? body.signPub : null;
  } on FormatException {
    return null;
  }
}

/// The entries of [items] that parse, by seq. An entry carried by several
/// segments is one candidate that remembers each carrier. The cap of
/// [kChainCandidatesPerSeq] counts the entries that no segment of their own
/// actor carries. Genesis at seq 0 is capped in full, since no segment can be
/// checked before there is a chain.
Future<Map<int, List<_Candidate>>> _candidatesBySeq(
  List<({Uint8List raw, Segment? carrier})> items,
) async {
  final byKey = <String, _Candidate>{};
  final bySeq = <int, List<_Candidate>>{};
  final capped = <int, int>{};
  for (final item in items) {
    final ChainEntry entry;
    try {
      entry = ChainEntry.parse(item.raw);
    } on FormatException {
      continue;
    }
    final hash = await entry.hash();
    final key = b64u(hash);
    final carrier = item.carrier;
    final held = byKey[key];
    if (held != null) {
      if (carrier != null) held.carriers.add(carrier);
      continue;
    }
    final ownCarried =
        carrier != null && carrier.deviceId == entry.actor && entry.seq > 0;
    if (!ownCarried) {
      final n = capped[entry.seq] ?? 0;
      if (n >= kChainCandidatesPerSeq) continue;
      capped[entry.seq] = n + 1;
    }
    final c = _Candidate(entry, hash, [?carrier]);
    byKey[key] = c;
    bySeq.putIfAbsent(entry.seq, () => []).add(c);
  }
  return bySeq;
}

/// The head that adds by different members at one seq lead to, with every add
/// applied, or null when they do not commute. Adds commute when each is a
/// member's add, by a distinct actor, for a distinct device: each then still
/// needs its actor active and the device new, checked on the state the others
/// left. The lower hash is the head, so every device reads the same head from
/// the same files. An add that fails in that order stalls the fork as before.
Future<_Contender?> _commutedAdds(
  List<_Contender> contenders,
  _ChainState? s,
  _ChainReader reader,
) async {
  if (s == null) return null;
  final actors = <String>{};
  final subjects = <String>{};
  for (final c in contenders) {
    final e = c.candidate.entry;
    if (e.kind != ChainKind.add || e.actor == kKitActor) return null;
    if (!actors.add(e.actor)) return null;
    final subject = ChainBody.parse(e.kind, e.payload).deviceId!;
    if (!subjects.add(subject)) return null;
  }
  final ordered = [...contenders]
    ..sort((a, b) => _compare(a.candidate.hash, b.candidate.hash));
  var after = ordered.first.after;
  for (final c in ordered.skip(1)) {
    final next = await _apply(after, c.candidate, reader);
    if (next == null) return null;
    after = next;
  }
  return _Contender(
    ordered.first.candidate,
    after,
    siblings: [for (final c in ordered.skip(1)) c.candidate.hash],
  );
}

/// The contender that settles the fork at [seq], or null before genesis, where
/// no member is admitted and no fork has a winner. In three steps:
///
/// 1. A contender that more than half of the active members of [s] acknowledged
///    wins. Each member votes for the contender on the path of its ack (see
///    [_ackedAt]); an absent or stale ack counts against every contender.
/// 2. A contender is withdrawn when its actor acknowledged a sibling of it (see
///    [_withdrawn]). The withdrawn ones are dropped unless that drops them all.
/// 3. The rest settle by [_settlesBefore], a total order, so the winner never
///    depends on the order the entries were read in.
_Contender? _forkWinner(
  List<_Contender> contenders,
  _ChainState? s,
  _ChainReader reader,
  int seq,
) {
  if (s == null) return null;
  final voters = [
    for (final m in s.members.values)
      if (m.active) m.id,
  ];
  final byCandidate = {for (final c in contenders) c.candidate: c};
  final votes = <String, _Contender>{};
  for (final id in voters) {
    final ack = reader.acks[id];
    if (ack == null) continue;
    final named = _ackedAt(ack, seq, reader.candidates);
    final target = named == null ? null : byCandidate[named];
    if (target != null) votes[id] = target;
  }
  for (final c in contenders) {
    final count = votes.values.where((v) => identical(v, c)).length;
    if (count * 2 > voters.length) return c;
  }
  final alive = [
    for (final c in contenders)
      if (!_withdrawn(c, votes, contenders, reader, seq)) c,
  ];
  final open = alive.isEmpty ? contenders : alive;
  final demoted = {for (final c in open) c: _demoted(c, open)};
  return open.reduce((a, b) => _settlesBefore(a, b, demoted, s) ? a : b);
}

/// The candidate that [ack] names at [seq]: the entry on the path from the acked
/// head back down to [seq], through every parsed entry whatever its validity.
/// Null when the path breaks or the head lies below [seq].
_Candidate? _ackedAt(
  ChainHead ack,
  int seq,
  Map<String, _Candidate> candidates,
) {
  if (ack.seq < seq) return null;
  var hash = ack.hash;
  while (true) {
    final c = candidates[b64u(hash)];
    if (c == null || c.entry.seq < seq) return null;
    if (c.entry.seq == seq) return c;
    hash = c.entry.prev;
  }
}

/// Whether [c] is withdrawn. Its actor, by its own ack, either took a sibling at
/// the fork's seq, or took the stored chain's entry there after a sibling of its
/// own was stored: either way it gave its entry up.
bool _withdrawn(
  _Contender c,
  Map<String, _Contender> votes,
  List<_Contender> contenders,
  _ChainReader reader,
  int seq,
) {
  final actor = c.candidate.entry.actor;
  final voted = votes[actor];
  if (voted != null && !identical(voted, c)) return true;
  if (seq >= reader.stored.length) return false;
  if ((reader.confirmed[actor] ?? -1) < seq) return false;
  final held = reader.stored[seq];
  if (_same(held, c.candidate.hash)) return false;
  return contenders.any((d) => _same(d.candidate.hash, held));
}

/// Whether [c] is demoted among [open]: another contender by a different actor
/// removes [c]'s actor, and [c] does not remove that actor back. A mutual
/// removal demotes neither side, and a cycle of removals demotes all of it.
bool _demoted(_Contender c, List<_Contender> open) => open.any((d) {
  final de = d.candidate.entry;
  final ce = c.candidate.entry;
  return de.actor != ce.actor &&
      _removesActor(de, ce.actor) &&
      !_removesActor(ce, de.actor);
});

/// Whether [a] settles a fork before [b]. The order is total, and it ends in the
/// hash, which is distinct for every entry:
///
/// 1. A demoted contender loses to one that is not (see [_demoted]).
/// 2. A member's entry beats the recovery kit's. A removed device may still
///    sign kit entries, and a kit entry that won would orphan the members'
///    branch. A member's entry only delays a recovery: the kit retries at a
///    later seq.
/// 3. Entries by two members: the more senior member wins. See
///    [FeedMember.admittedSeq]; equal seqs order by device id.
/// 4. Entries by one actor: the smaller hash wins. A removed device can sign
///    many entries at one seq, so the hash is the last word, and it is the
///    same on every device.
bool _settlesBefore(
  _Contender a,
  _Contender b,
  Map<_Contender, bool> demoted,
  _ChainState s,
) {
  final demotedA = demoted[a]!;
  if (demotedA != demoted[b]!) return !demotedA;
  final ea = a.candidate.entry;
  final eb = b.candidate.entry;
  final kitA = ea.actor == kKitActor;
  if (kitA != (eb.actor == kKitActor)) return !kitA;
  if (!kitA && ea.actor != eb.actor) {
    return _admittedBefore(s.members[ea.actor]!, s.members[eb.actor]!);
  }
  return _compare(a.candidate.hash, b.candidate.hash) < 0;
}

/// Whether [a] was admitted before [b]: at an earlier seq, or at the same seq
/// with the lower device id. Only active members of a verified chain have
/// an admission seq.
bool _admittedBefore(FeedMember a, FeedMember b) {
  final bySeq = a.admittedSeq!.compareTo(b.admittedSeq!);
  return bySeq != 0 ? bySeq < 0 : a.id.compareTo(b.id) < 0;
}

/// Whether [e] is a removal of [actor].
bool _removesActor(ChainEntry e, String actor) =>
    e.kind == ChainKind.remove &&
    ChainBody.parse(e.kind, e.payload).deviceId == actor;

/// The state a verified genesis entry starts: its creator is the only member,
/// admitted at seq 0, and the kit is the one the entry names.
_ChainState _genesisState(ChainBody body) {
  final id = body.deviceId!;
  return _ChainState(
    members: {
      id: FeedMember(
        id: id,
        signPub: body.signPub!,
        boxPub: body.boxPub!,
        admittedSeq: 0,
      ),
    },
    removedBy: {},
    kitSignPub: body.kitSignPub,
    kitId: body.kitId,
    kitPackage: body.kitPackage,
    kitBoxPub: body.kitBoxPub,
    kitKeys: [body.kitSignPub!, body.kitBoxPub!],
    kitWrapCommit: body.kitWrapCommit,
  );
}

/// Moves the actor of rekey [e] to its new keys in [next]. False when the new
/// key would not start after the current one: a later rekey cannot reopen
/// seqs an earlier key already gave up, nor leave the current key an era of
/// no seqs.
bool _applyRekey(_ChainState next, ChainEntry e, ChainBody body) {
  final actor = next.members[e.actor]!;
  final fromSeq = body.fromSeq!;
  if (fromSeq <= actor.signFromSeq) return false;
  actor.formerSignEras = [
    ...actor.formerSignEras,
    KeyEra(
      signPub: actor.signPub,
      fromSeq: actor.signFromSeq,
      untilSeq: fromSeq,
    ),
  ];
  actor.signPub = body.signPub!;
  actor.signFromSeq = fromSeq;
  actor.formerBoxPubs = [...actor.formerBoxPubs, actor.boxPub];
  actor.boxPub = body.boxPub!;
  next.rotationAfter(
    e,
    othersActive: next.members.values.any((m) => m.id != e.actor && m.active),
  );
  return true;
}

/// The state after [c], or null when it does not verify or breaks a rule.
/// Only genesis applies to an empty state.
Future<_ChainState?> _apply(
  _ChainState? s,
  _Candidate c,
  _ChainReader reader,
) async {
  final e = c.entry;
  final ChainBody body;
  try {
    body = ChainBody.parse(e.kind, e.payload);
  } on FormatException {
    return null;
  }
  final refusal = await refuseChainEntry(
    app: reader.app,
    poolId: reader.poolId,
    entry: e,
    body: body,
    facts: s,
    verdicts: reader.verdicts,
  );
  if (refusal != null) return null;
  if (e.kind == ChainKind.genesis) return _genesisState(body);
  final next = s!.copy();
  switch (e.kind) {
    case ChainKind.add:
      final id = body.deviceId!;
      next.members[id] = FeedMember(
        id: id,
        signPub: body.signPub!,
        boxPub: body.boxPub!,
        addSeq: e.seq,
        addedBy: e.actor,
        admittedSeq: e.seq,
      );
    case ChainKind.remove:
      final id = body.deviceId!;
      next.members[id]!.active = false;
      next.removedBy[id] = e.actor;
      next.rotationAfter(e, othersActive: next.activeDeviceIds.isNotEmpty);
    case ChainKind.delete:
      next.deleted = true;
    case ChainKind.kit:
      next.kitSignPub = body.signPub;
      next.kitId = body.kitId;
      next.kitPackage = body.kitPackage;
      next.kitBoxPub = body.boxPub;
      next.kitKeys.addAll([body.signPub!, body.boxPub!]);
      next.kitWrapCommit = body.kitWrapCommit;
      next.kitSpent = false;
      // A recovery the previous kit started must not complete under this one,
      // and while it stays open no new recovery can start.
      next.pending = null;
      next.pendingStart = null;
    case ChainKind.rotate:
      // Each rotation names the next epoch and commits to its auth tag. The
      // wraps for it sit beside the feeds, bound to that tag.
      final epoch = body.epoch!;
      next.epoch = epoch;
      next.rotations[epoch] = EpochBinding(
        actor: e.actor,
        authHash: body.authHash!,
        chainHead: e.prev,
      );
      next.rotationAfter(e, othersActive: false);
    case ChainKind.rekey:
      if (!_applyRekey(next, e, body)) return null;
    case ChainKind.recoverStart:
      final id = body.deviceId!;
      next.pending = FeedMember(
        id: id,
        signPub: body.signPub!,
        boxPub: body.boxPub!,
      );
      next.pendingStart = c.hash;
    case ChainKind.recoverCancel:
      next.pending = null;
      next.pendingStart = null;
      next.kitSpent = true;
    case ChainKind.recoverComplete:
      final pending = next.pending!;
      final start = next.pendingStart!;
      if (!await _recoveryWaited(s, reader, pending, start, c, body)) {
        return null;
      }
      next.members[pending.id] = FeedMember(
        id: pending.id,
        signPub: pending.signPub,
        boxPub: pending.boxPub,
        admittedSeq: c.entry.seq,
      );
      next.pending = null;
      next.pendingStart = null;
      // The words that recovered once must not recover again.
      next.kitSpent = true;
    default:
    // A genesis entry returned above, so no other kind reaches this switch.
  }
  return next;
}

/// Whether the open recovery of [pending], started by the entry hashed [start],
/// has waited long enough for the recover-complete [complete]: on a store's
/// clock, or on the countersign of an active member of [s].
Future<bool> _recoveryWaited(
  _ChainState s,
  _ChainReader reader,
  FeedMember pending,
  Uint8List start,
  _Candidate complete,
  ChainBody body,
) async {
  final attester = body.attester!;
  if (attester.isEmpty) {
    // Without a countersign, only an outside clock completes a start, and a
    // pool with none (peers alone) has no such way. The store sets the file
    // times, so its clock alone may complete a start only while no active
    // member has written past it before this completion.
    final contested = reader.recoveryContested;
    if (contested != null &&
        await contested(start, pending.id, complete.hash)) {
      return false;
    }
    final elapsed = reader.recoveryElapsed;
    return elapsed != null && await elapsed(start);
  }
  // A pool with a store route keeps the wait on its clock on top of the
  // countersign, which does not shorten it. Peers alone have no clock, so the
  // member's countersign, given only after its own wait, is the wait.
  final elapsed = reader.recoveryElapsed;
  if (elapsed != null && !await elapsed(start)) return false;
  // The member must be active now, and it signs this recovery's start, not
  // another one.
  final member = s.members[attester];
  if (member == null || !member.active) return false;
  final message = await chainRecoverAttestMessage(
    app: reader.app,
    poolId: reader.poolId,
    deviceId: pending.id,
    startHash: start,
  );
  return wireVerifies(member.signPub, message, body.attestSig!);
}

bool _same(List<int> a, List<int> b) => constantTimeEquals(a, b);

int _compare(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return a[i] - b[i];
  }
  return 0;
}

/// A record version that counts, with the id and the device that wrote it.
class VersionNode {
  VersionNode({
    required this.id,
    required this.version,
    required this.deviceId,
    required this.seq,
  });

  final Uint8List id;
  final RecordVersion version;
  final String deviceId;
  final int seq;
}

/// A member's ack of the chain: the head in its newest seen entry, and the feed
/// seq of the segment that carries that entry.
typedef FeedAck = ({int feedSeq, ChainHead head});

/// What the feeds say, after every check. Record heads are per record id.
class FeedView {
  FeedView({
    required this.chain,
    required this.refused,
    required this.refusals,
    required this.rejectedSegments,
    required this.heads,
    required this.seen,
    required this.seenBy,
    this.chainAt = const {},
    this.changedSegments = const {},
    this.namedParents = const {},
    this.acks = const {},
  });

  final ChainView chain;

  /// Folder segments whose bytes differ from the archive, by device id and
  /// seq. The read used the archived copy for each, so the feed stays applied.
  final Map<String, List<int>> changedSegments;

  /// Feeds not applied, by device id.
  final Map<String, FeedRefusal> refused;

  /// Every refusal and flag the read raised, in the order it found them.
  final List<FolderRefusal> refusals;

  /// Segments that failed to parse, belong to another pool, or fail their
  /// signature. Their chain entries still count when they verify alone.
  final int rejectedSegments;

  /// Per record id, the versions no other counted version names as a parent.
  final Map<String, List<VersionNode>> heads;

  /// The highest seq applied for each device feed. Equals the archive's view
  /// after this read.
  final Map<String, int> seen;

  /// Each applied device's own seen vector, from its latest seen entry. A
  /// device absent here has published none. Compaction reads these.
  final Map<String, Map<String, int>> seenBy;

  /// Where each chain entry sits in the feeds, by chain seq: the device whose
  /// segment carries it and that segment's seq. A rotation's segment is what
  /// the members' seen vectors must pass before the epoch before it is dropped.
  final Map<int, ({String device, int seq})> chainAt;

  /// The parent ids (base64url) that each device's counted versions name, by
  /// that device. A version named here is superseded, so it is not a head, but
  /// it must survive in its author's feed while the naming version counts.
  final Map<String, Set<String>> namedParents;

  /// Each member's ack: the newest one among the stored acks and the segments
  /// this read verified. A member absent here has acked nothing yet.
  final Map<String, FeedAck> acks;

  /// This read with one more refusal, for a check the read does not make itself.
  FeedView withRefusal(FolderRefusal refusal) => FeedView(
    chain: chain,
    refused: refused,
    refusals: [...refusals, refusal],
    rejectedSegments: rejectedSegments,
    heads: heads,
    seen: seen,
    seenBy: seenBy,
    chainAt: chainAt,
    changedSegments: changedSegments,
    namedParents: namedParents,
    acks: acks,
  );

  /// Active members that the folder holds no accepted segment of. Compaction
  /// does not wait for them, so a member should remove one that never writes.
  List<String> get silentMembers => [
    for (final id in chain.members.keys)
      if (chain.isActive(id) && !seen.containsKey(id)) id,
  ];
}

/// Reads every segment in [segments] against [archive]. Nothing is trusted
/// because it sits in the folder: each segment is checked for its signer, its
/// position in the device's feed and its cut, and the verified segments go to
/// [archive].
///
/// The chain is evaluated once per pass. A pass repeats only when a rekey the
/// chain took is backed by no segment, signed or archived (see
/// [_FeedRead.unbackedRekeys]), and then that rekey is left out of the next pass.
///
/// [knownMembers] and [knownChain] are the stored chain's devices and entry
/// hashes. An entry the stored chain holds but the folder does not is read
/// from the archives of those members, so deleting a device's own files does
/// not shorten the chain. [acks] and [confirmed] are the stored ones, which
/// settle forks with the acks the verified segments add (see [evaluateChain]).
Future<FeedView> readFeeds({
  required String app,
  required String poolId,
  required Iterable<Uint8List> segments,
  required FeedArchive archive,
  RecoveryElapsed? recoveryElapsed,
  RecoveryContested? recoveryContested,
  Iterable<Uint8List> loose = const [],
  Map<String, List<int>> changedSegments = const {},
  Iterable<FolderRefusal> listingRefusals = const [],
  required SignatureCache signatures,
  Uint8List? genesis,
  Iterable<String> knownMembers = const [],
  List<Uint8List> knownChain = const [],
  Map<String, FeedAck> acks = const {},
  Map<String, int> confirmed = const {},
}) async {
  final read = _FeedRead(
    app: app,
    poolId: poolId,
    archive: archive,
    signatures: signatures,
    recoveryElapsed: recoveryElapsed,
    recoveryContested: recoveryContested,
    changedSegments: changedSegments,
    refusals: [...listingRefusals],
    confirmed: confirmed,
    stored: knownChain,
  )..parse(segments);
  final items = await read.chainItems(loose, genesis, knownMembers, knownChain);
  final excluded = <String, ({String actor, int seq})>{};
  // The acks a read settles forks with are the stored ones, plus the newer
  // ones its verified segments carry. A fork that settles on the stored acks
  // can move the segments' acks, so a fork is evaluated again on the merged
  // acks, at most [_forkAckRereads] times.
  var used = acks;
  var rereads = 0;
  while (true) {
    final live = [
      for (final i in items)
        if (!excluded.containsKey(i.key)) i,
    ];
    final chain = await read.evaluate(live, used);
    final verified = await read.verify(chain);
    final unbacked = await read.unbackedRekeys(live, chain);
    if (unbacked.isNotEmpty) {
      excluded.addAll(unbacked);
      continue;
    }
    // A stored ack counts only while its member's feed is accepted in this read.
    // A member whose feed this read refuses casts no vote, so every device that
    // reads the same segments settles the fork the same way.
    final merged = mergeFeedAcks({
      for (final e in acks.entries)
        if (verified.accepted.containsKey(e.key)) e.key: e.value,
    }, _claimedAcks(verified.accepted));
    if (chain.forks.isEmpty ||
        rereads == _forkAckRereads ||
        sameFeedAcks(merged, used)) {
      return read.finish(chain, verified, excluded.values, merged);
    }
    used = merged;
    rereads++;
  }
}

const int _forkAckRereads = 2;

/// [held] with each member's ack replaced by its [newer] one where that one
/// comes from a later feed seq.
Map<String, FeedAck> mergeFeedAcks(
  Map<String, FeedAck> held,
  Map<String, FeedAck> newer,
) {
  final out = Map.of(held);
  for (final e in newer.entries) {
    final old = out[e.key];
    if (old == null || e.value.feedSeq > old.feedSeq) out[e.key] = e.value;
  }
  return out;
}

/// Whether [a] and [b] hold the same acks, by member.
bool sameFeedAcks(Map<String, FeedAck> a, Map<String, FeedAck> b) =>
    a.length == b.length &&
    a.entries.every(
      (e) => b[e.key] != null && _ackKey(b[e.key]!) == _ackKey(e.value),
    );

String _ackKey(FeedAck a) => '${a.feedSeq} ${a.head.seq} ${b64u(a.head.hash)}';

/// The acks of the accepted feeds: each feed's newest seen entry.
Map<String, FeedAck> _claimedAcks(Map<String, Map<int, _Checked>> accepted) => {
  for (final e in _newestSeen(accepted).entries)
    e.key: (feedSeq: e.value.seq, head: e.value.claim.head),
};

/// The newest seen entry of each accepted feed, with the seq of its segment.
Map<String, ({int seq, SeenVector claim})> _newestSeen(
  Map<String, Map<int, _Checked>> accepted,
) {
  final out = <String, ({int seq, SeenVector claim})>{};
  for (final entry in accepted.entries) {
    final seqs = entry.value.keys.toList()..sort((a, b) => b.compareTo(a));
    for (final seq in seqs) {
      final seen = entry.value[seq]!.segment.entries.where(
        (e) => e.kind == FeedKind.seen,
      );
      if (seen.isEmpty) continue;
      out[entry.key] = (seq: seq, claim: parseSeenVector(seen.single.bytes));
      break;
    }
  }
  return out;
}

/// The checks one feed read makes, and the inputs they share.
class _FeedRead {
  _FeedRead({
    required this.app,
    required this.poolId,
    required this.archive,
    required this.signatures,
    required this.recoveryElapsed,
    required this.recoveryContested,
    required this.changedSegments,
    required this.refusals,
    required this.confirmed,
    required this.stored,
  });

  final String app;
  final String poolId;
  final FeedArchive archive;
  final SignatureCache signatures;
  final RecoveryElapsed? recoveryElapsed;
  final RecoveryContested? recoveryContested;
  final Map<String, List<int>> changedSegments;

  /// The stored chain's confirmed seqs and entry hashes (see [evaluateChain]).
  final Map<String, int> confirmed;
  final List<Uint8List> stored;

  /// Every chain entry signature this read checks, once each per signing key.
  final ChainVerdicts verdicts = ChainVerdicts();

  /// Segments that parse and belong to this pool, with well-formed entries.
  final List<Segment> parsed = [];

  /// Refusals already found: the listing's, then the parse's.
  final List<FolderRefusal> refusals;

  /// Segments that failed to parse or belong to another app or pool.
  int parseRejected = 0;

  void parse(Iterable<Uint8List> segments) {
    for (final raw in segments) {
      try {
        final s = Segment.parse(raw);
        if (s.app != app || s.poolId != poolId || !_entriesParse(s)) {
          parseRejected++;
          refusals.add(
            FolderRefusal(
              kind: FolderRefusalKind.malformed,
              deviceId: s.deviceId,
              seq: s.seq,
            ),
          );
        } else {
          parsed.add(s);
        }
      } on FormatException {
        parseRejected++;
        refusals.add(const FolderRefusal(kind: FolderRefusalKind.malformed));
      }
    }
  }

  /// The chain entries this read may use: the loose recovery files, then every
  /// chain entry of the parsed segments, whoever's segment carries it. A genesis
  /// other than [genesis], the one this device already verified, is dropped.
  Future<List<_ChainItem>> chainItems(
    Iterable<Uint8List> loose,
    Uint8List? genesis,
    Iterable<String> knownMembers,
    List<Uint8List> knownChain,
  ) async {
    final items = <_ChainItem>[];
    for (final raw in loose) {
      if (!await _fromGenesis(raw, genesis)) continue;
      items.add(_ChainItem(raw, b64u(await sha512(raw))));
    }
    for (final s in parsed) {
      for (final e in s.entries) {
        if (e.kind != FeedKind.chain) continue;
        if (!await _fromGenesis(e.bytes, genesis)) continue;
        items.add(_ChainItem(e.bytes, b64u(await sha512(e.bytes)), s));
      }
    }
    // A stored entry the folder no longer holds is taken from the archive, so
    // a device that deletes its own files cannot shorten the chain. Only the
    // archives of the stored members are searched, and only when one is missing.
    final held = {for (final i in items) i.key};
    final missing = {
      for (final h in knownChain)
        if (!held.contains(b64u(h))) b64u(h),
    };
    for (final id in knownMembers) {
      if (missing.isEmpty) break;
      final high = await archive.highestSeq(id);
      if (high == null) continue;
      for (var seq = 0; seq <= high && missing.isNotEmpty; seq++) {
        final raw = await archive.segment(id, seq);
        if (raw == null) continue;
        final s = Segment.parse(raw);
        for (final e in s.entries) {
          if (e.kind != FeedKind.chain) continue;
          final key = b64u(await sha512(e.bytes));
          if (!missing.contains(key)) continue;
          if (!await _fromGenesis(e.bytes, genesis)) continue;
          items.add(_ChainItem(e.bytes, key, s));
          missing.remove(key);
        }
      }
    }
    return items;
  }

  /// The chain the [live] entries make. A folder read asks its store's clock
  /// about each recovery completion as the chain applies it.
  Future<ChainView> evaluate(
    List<_ChainItem> live,
    Map<String, FeedAck> acks,
  ) async => evaluateChain(
    app: app,
    poolId: poolId,
    raw: [
      for (final i in live)
        if (i.carrier == null) i.raw,
    ],
    carried: [
      for (final i in live)
        if (i.carrier != null) (raw: i.raw, carrier: i.carrier!),
    ],
    recoveryElapsed: recoveryElapsed,
    recoveryContested: recoveryContested ?? await _segmentContest(live, acks),
    verdicts: verdicts,
    signatures: signatures,
    acks: _heads(acks),
    confirmed: confirmed,
    stored: stored,
  );

  static Map<String, ChainHead> _heads(Map<String, FeedAck> acks) => {
    for (final e in acks.entries) e.key: e.value.head,
  };

  /// The contest of a read with no store clock: a start is contested when the
  /// segments show a member wrote past it (see [_contestedStarts]). The members
  /// pass runs only when the chain holds a recover-start to contest.
  Future<RecoveryContested?> _segmentContest(
    List<_ChainItem> live,
    Map<String, FeedAck> acks,
  ) async {
    final raws = [for (final i in live) i.raw];
    if (!await _holdsStart(raws)) return null;
    final members = await evaluateChain(
      app: app,
      poolId: poolId,
      raw: [
        for (final i in live)
          if (i.carrier == null) i.raw,
      ],
      carried: [
        for (final i in live)
          if (i.carrier != null) (raw: i.raw, carrier: i.carrier!),
      ],
      recoveryElapsed: (_) async => true,
      verdicts: verdicts,
      signatures: signatures,
      acks: _heads(acks),
      confirmed: confirmed,
      stored: stored,
    );
    final contested = await _contestedStarts(raws, parsed, members, signatures);
    return (
      Uint8List startHash,
      String deviceId,
      Uint8List completeHash,
    ) async => contested.contains(b64u(startHash));
  }

  Future<bool> _holdsStart(List<Uint8List> raws) async {
    for (final raw in raws) {
      try {
        if (ChainEntry.parse(raw).kind == ChainKind.recoverStart) return true;
      } on FormatException {
        continue;
      }
    }
    return false;
  }

  /// Judges every parsed segment against [chain]: its signer, its feed's shape
  /// and the archive. Returns the feeds that are applied.
  Future<_Verified> verify(ChainView chain) async {
    final refusals = <FolderRefusal>[];
    final refused = <String, FeedRefusal>{};
    final byDevice = <String, Map<int, _Checked>>{};
    var rejected = 0;
    for (final s in parsed) {
      final member = chain.members[s.deviceId];
      if (member == null) {
        rejected++;
        refusals.add(
          FolderRefusal(
            kind: FolderRefusalKind.forged,
            deviceId: s.deviceId,
            seq: s.seq,
          ),
        );
        continue;
      }
      if (!await _signedByMember(s, member, signatures)) {
        rejected++;
        refusals.add(
          FolderRefusal(
            kind: FolderRefusalKind.badSignature,
            deviceId: s.deviceId,
            seq: s.seq,
          ),
        );
        continue;
      }
      final hash = await s.hash();
      final feed = byDevice.putIfAbsent(s.deviceId, () => {});
      final seen = feed[s.seq];
      if (seen == null) {
        feed[s.seq] = _Checked(s, hash);
      } else if (!_same(seen.hash, hash)) {
        refused[s.deviceId] = FeedRefusal.equivocation;
        refusals.add(
          FolderRefusal(
            kind: FolderRefusalKind.equivocation,
            deviceId: s.deviceId,
            seq: s.seq,
          ),
        );
      }
    }
    for (final e in changedSegments.entries) {
      for (final seq in e.value) {
        refusals.add(
          FolderRefusal(
            kind: FolderRefusalKind.changedSegment,
            deviceId: e.key,
            seq: seq,
          ),
        );
      }
    }

    // A member the archive has seen but the folder no longer holds is rolled
    // back to nothing. Such a feed is never found in `byDevice`, so it is
    // checked here.
    for (final id in chain.members.keys) {
      if (byDevice.containsKey(id) || refused.containsKey(id)) continue;
      if (await archive.highestSeq(id) != null) {
        refused[id] = FeedRefusal.rollback;
      }
    }

    final accepted = <String, Map<int, _Checked>>{};
    for (final entry in byDevice.entries) {
      final device = entry.key;
      final feed = entry.value;
      if (refused.containsKey(device)) continue;
      final refusal = await _checkFeed(device, feed, archive);
      if (refusal != null) {
        refused[device] = refusal;
        if (refusal != FeedRefusal.rollback) {
          refusals.add(
            FolderRefusal(
              kind: refusal == FeedRefusal.equivocation
                  ? FolderRefusalKind.equivocation
                  : FolderRefusalKind.broken,
              deviceId: device,
            ),
          );
        }
        continue;
      }
      accepted[device] = feed;
    }
    return _Verified(
      refused: refused,
      refusals: refusals,
      rejected: rejected,
      accepted: accepted,
    );
  }

  /// The rekeys [chain] took that no segment backs. A rekey names the first feed
  /// seq its new key signs, and the device carries it in its own segment at a
  /// seq one below that at most, so a carrier at seq s backs a rekey whose
  /// fromSeq is at most s + 1.
  ///
  /// A carrier backs its rekey while its signature verifies, whether or not the
  /// feed it sits in is applied: a device that deletes its own feed cannot
  /// unback its rekey. Where the folder holds no such carrier, the device's own
  /// archived segments count, since the archive keeps what it verified. Returns
  /// the unbacked rekeys by key, with their actor and chain seq.
  Future<Map<String, ({String actor, int seq})>> unbackedRekeys(
    List<_ChainItem> live,
    ChainView chain,
  ) async {
    final reach = <String, int>{};
    for (final s in parsed) {
      final member = chain.members[s.deviceId];
      if (member == null || !await _signedByMember(s, member, signatures)) {
        continue;
      }
      for (final e in s.entries) {
        // The segment's entries parsed when it was read (see _entriesParse).
        if (e.kind != FeedKind.chain) continue;
        final entry = ChainEntry.parse(e.bytes);
        // A rekey copied into another device's segment is not backed by it: the
        // key holder must carry its own rekey, or the new key is not applied.
        if (entry.kind != ChainKind.rekey || entry.actor != s.deviceId) {
          continue;
        }
        final key = b64u(await entry.hash());
        reach[key] = max(reach[key] ?? -1, s.seq + 1);
      }
    }
    final unbacked = <String, ({String actor, int seq})>{};
    for (final item in live) {
      final ChainEntry entry;
      try {
        entry = ChainEntry.parse(item.raw);
      } on FormatException {
        continue;
      }
      // Only a rekey the chain took is judged; one it refused is not in it.
      if (entry.kind != ChainKind.rekey ||
          !chain.hasEntry(entry.seq, await entry.hash())) {
        continue;
      }
      final fromSeq = ChainBody.parse(entry.kind, entry.payload).fromSeq!;
      if ((reach[item.key] ?? -1) >= fromSeq) continue;
      if (await _archivedBacks(entry.actor, item.key, fromSeq)) continue;
      unbacked[item.key] = (actor: entry.actor, seq: entry.seq);
    }
    return unbacked;
  }

  /// Whether the archived segments of [actor] carry the rekey with key [key] at
  /// a seq that backs [fromSeq]. Only the actor's own feed is searched: a
  /// rekey is carried there, and the search stops at the first seq too low.
  Future<bool> _archivedBacks(String actor, String key, int fromSeq) async {
    final high = await archive.highestSeq(actor);
    if (high == null) return false;
    for (var seq = high; seq >= 0 && seq + 1 >= fromSeq; seq--) {
      final raw = await archive.segment(actor, seq);
      if (raw == null) continue;
      for (final e in Segment.parse(raw).entries) {
        if (e.kind != FeedKind.chain) continue;
        final entry = ChainEntry.parse(e.bytes);
        if (entry.kind == ChainKind.rekey && b64u(await entry.hash()) == key) {
          return true;
        }
      }
    }
    return false;
  }

  /// The view of a read whose checks are done: stores the applied segments in
  /// the archive and derives what the feeds say. [rekeyRefusals] are the rekeys
  /// left out for want of a backing segment.
  Future<FeedView> finish(
    ChainView chain,
    _Verified v,
    Iterable<({String actor, int seq})> rekeyRefusals,
    Map<String, FeedAck> acks,
  ) async {
    final accepted = v.accepted;
    // A cut counts only when the chain says the device was removed and the
    // same actor that removed it signed the cut. A device's own cut is also
    // its own removal, so the rule is the same for both.
    final cuts = <String, RemovalCut>{};
    for (final feed in accepted.values) {
      for (final c in feed.values) {
        for (final e in c.segment.entries) {
          if (e.kind != FeedKind.cut) continue;
          final cut = RemovalCut.parse(e.bytes);
          if (chain.removedBy[cut.deviceId] != c.segment.deviceId) continue;
          // A device's own cut ends at the segment that carries it, so a
          // leaver cannot name a later seq and keep writing past its leave.
          if (cut.deviceId == c.segment.deviceId && cut.seq != c.segment.seq) {
            continue;
          }
          final prior = cuts[cut.deviceId];
          // Two cuts at one seq settle on the lower encoding, so every reader
          // takes the same one whatever order the route lists them in.
          if (prior == null ||
              cut.seq < prior.seq ||
              (cut.seq == prior.seq &&
                  compareDerBytes(e.bytes, prior.encode()) < 0)) {
            cuts[cut.deviceId] = cut;
          }
        }
      }
    }

    final byRecord = <String, Map<String, VersionNode>>{};
    for (final entry in accepted.entries) {
      final device = entry.key;
      final active = chain.isActive(device);
      final cut = cuts[device];
      // A cut that names the segment at its seq counts the feed only when the
      // folder's segment there is that one. The feed is linked by hash up to
      // it, so a removed device that signed its old seqs again counts nothing.
      final cutHash = active ? null : cut?.hash;
      if (cutHash != null) {
        final atCut = entry.value[cut!.seq];
        if (atCut == null || !_same(atCut.hash, cutHash)) continue;
      } else if (!active && cut != null && chain.removedBy[device] != device) {
        // A cut of another device from 1.5.0 or older names no segment, so a
        // removed device could sign its old seqs again. It counts only where
        // this device archived the segment at the cut before the removed
        // device could change it, and only when the folder still holds that one.
        final held = await archive.segment(device, cut.seq);
        final atCut = entry.value[cut.seq];
        if (held == null ||
            atCut == null ||
            !_same(await sha512(held), atCut.hash)) {
          continue;
        }
      }
      for (final c in entry.value.values) {
        if (!active && (cut == null || c.segment.seq > cut.seq)) continue;
        for (final e in c.segment.entries) {
          if (e.kind != FeedKind.record) continue;
          final version = RecordVersion.parse(e.bytes);
          final id = await version.id();
          byRecord.putIfAbsent(version.recordId, () => {})[b64u(
            id,
          )] = VersionNode(
            id: id,
            version: version,
            deviceId: device,
            seq: c.segment.seq,
          );
        }
      }
    }

    for (final feed in accepted.values) {
      for (final c in feed.values) {
        await archive.store(c.segment.deviceId, c.segment.seq, c.segment.raw);
      }
    }

    final heads = <String, List<VersionNode>>{};
    for (final entry in byRecord.entries) {
      final nodes = entry.value.values.toList();
      final named = <String>{
        for (final n in nodes)
          for (final p in n.version.parents) b64u(p),
      };
      heads[entry.key] = [
        for (final n in nodes)
          if (!named.contains(b64u(n.id))) n,
      ];
    }
    final namedParents = <String, Set<String>>{};
    for (final nodes in byRecord.values) {
      for (final n in nodes.values) {
        namedParents.putIfAbsent(n.deviceId, () => {}).addAll([
          for (final p in n.version.parents) b64u(p),
        ]);
      }
    }
    final seen = <String, int>{
      for (final entry in accepted.entries)
        entry.key: entry.value.keys.reduce(max),
    };
    // A vector is the member's own claim. A claim past the newest segment the
    // folder holds names segments that do not exist, so it is ignored; the
    // compactor then waits on that member instead of deleting unread history.
    final seenBy = <String, Map<String, int>>{
      for (final entry in _newestSeen(accepted).entries)
        entry.key: {
          for (final c in entry.value.claim.seen.entries)
            if (accepted[c.key] != null &&
                c.value <= accepted[c.key]!.keys.reduce(max))
              c.key: c.value,
        },
    };
    // Only the entries the chain holds place a seq: a fork loser or a refused
    // entry carried by an accepted segment must not date the chain's entry.
    final chainAt = <int, ({String device, int seq})>{};
    for (final feed in accepted.values) {
      for (final c in feed.values) {
        for (final e in c.segment.entries) {
          if (e.kind != FeedKind.chain) continue;
          final seq = ChainEntry.parse(e.bytes).seq;
          if (chainAt.containsKey(seq)) continue;
          if (!chain.hasEntry(seq, await sha512(e.bytes))) continue;
          chainAt[seq] = (device: c.segment.deviceId, seq: c.segment.seq);
        }
      }
    }
    return FeedView(
      chain: chain,
      refused: v.refused,
      refusals: [
        ...refusals,
        ...v.refusals,
        for (final r in rekeyRefusals)
          FolderRefusal(
            kind: FolderRefusalKind.refusedChainEntry,
            deviceId: r.actor,
            seq: r.seq,
          ),
        for (final f in chain.forks)
          FolderRefusal(kind: FolderRefusalKind.fork, seq: f.seq),
        for (final r in chain.refusedEntries)
          FolderRefusal(
            kind: FolderRefusalKind.refusedChainEntry,
            deviceId: r.actor,
            seq: r.seq,
          ),
      ],
      rejectedSegments: parseRejected + v.rejected,
      heads: heads,
      seen: seen,
      seenBy: seenBy,
      chainAt: chainAt,
      changedSegments: changedSegments,
      namedParents: namedParents,
      acks: acks,
    );
  }
}

/// A chain entry a read may use, with its key: the b64u of its SHA-512.
class _ChainItem {
  const _ChainItem(this.raw, this.key, [this.carrier]);

  final Uint8List raw;
  final String key;

  /// The parsed segment that carries [raw], or null for a loose recovery file.
  final Segment? carrier;
}

/// The feeds one [_FeedRead.verify] applies, and what it refused on the way.
class _Verified {
  const _Verified({
    required this.refused,
    required this.refusals,
    required this.rejected,
    required this.accepted,
  });

  final Map<String, FeedRefusal> refused;
  final List<FolderRefusal> refusals;
  final int rejected;
  final Map<String, Map<int, _Checked>> accepted;
}

/// The b64u hashes of the recover-start entries that an active member has
/// written past. A segment of an active member counts as written after a start
/// unless the same device wrote it at or before the segment holding the start.
/// Segments of different devices have no order in the folder, so every other
/// device's segment counts: the rule then errs toward a countersign. A start
/// that no segment holds yet is contested by any member segment.
Future<Set<String>> _contestedStarts(
  List<Uint8List> chainRaw,
  List<Segment> parsed,
  ChainView members,
  SignatureCache verdicts,
) async {
  final holders = <String, ({String device, int seq})>{};
  for (final s in parsed) {
    // A start names its holder only from a segment its own member signed. A
    // copied entry in another device's segment must not change who holds it.
    final signer = members.members[s.deviceId];
    if (signer == null || !await _signedByMember(s, signer, verdicts)) continue;
    for (final e in s.entries) {
      if (e.kind != FeedKind.chain) continue;
      final entry = ChainEntry.parse(e.bytes);
      if (entry.kind != ChainKind.recoverStart) continue;
      holders[b64u(await entry.hash())] = (device: s.deviceId, seq: s.seq);
    }
  }
  final writers = <({String device, int seq})>[];
  for (final s in parsed) {
    // A removed device's segments count too: its signed write past the start
    // was made while it was a member, and removing it must not reopen the
    // start to the clock.
    final member = members.members[s.deviceId];
    if (member == null) continue;
    if (!await _signedByMember(s, member, verdicts)) continue;
    writers.add((device: s.deviceId, seq: s.seq));
  }
  final contested = <String>{};
  if (writers.isEmpty) return contested;
  for (final raw in chainRaw) {
    final ChainEntry entry;
    try {
      entry = ChainEntry.parse(raw);
    } on FormatException {
      continue;
    }
    if (entry.kind != ChainKind.recoverStart) continue;
    final key = b64u(await entry.hash());
    final holder = holders[key];
    final after = writers.any(
      (w) => holder == null || w.device != holder.device || w.seq > holder.seq,
    );
    if (after) contested.add(key);
  }
  return contested;
}

/// Whether a member wrote past the recover-start entry with hash [startHash]
/// before the recover-complete entry with hash [completeHash] of [deviceId]
/// was made, by the clock of the store the feeds are on. Asked only about a
/// completion the chain applies, so the store's time read is the chain's.
typedef RecoveryContested = Future<bool> Function(
  Uint8List startHash,
  String deviceId,
  Uint8List completeHash,
);

/// Whether a recovery opened by the recover-start entry with hash [startHash]
/// has waited long enough on a clock outside the chain. A pool with a store route
/// passes one (`docs/modes.md`, "Recovery clocks"); peers alone pass none,
/// so a recovery completes only with a member's countersign.
typedef RecoveryElapsed = Future<bool> Function(Uint8List startHash);

/// Whether every entry of [s] parses and the segment holds at most one seen
/// vector. A malformed entry is refused with its segment, so one bad payload
/// cannot fail reads of the whole pool. Runs before the signature check, so a
/// removed device's entries are held to the same rule as an active member's.
bool _entriesParse(Segment s) {
  var seenVectors = 0;
  try {
    for (final e in s.entries) {
      switch (e.kind) {
        case FeedKind.record:
          RecordVersion.parse(e.bytes);
        case FeedKind.chain:
          ChainEntry.parse(e.bytes);
        case FeedKind.cut:
          RemovalCut.parse(e.bytes);
        case FeedKind.seen:
          parseSeenVector(e.bytes);
          seenVectors++;
        case FeedKind.generation:
          parseGeneration(e.bytes);
      }
    }
  } on FormatException {
    return false;
  }
  return seenVectors <= 1;
}

/// Whether a signature verdict for segment bytes, by signer key, is already
/// known. A verdict is a pure function of the signer and the bytes, so the
/// archive's unchanged segments are not verified again on every read. Who may
/// sign at [s]'s seq is not cached: [_signedByMember] checks it each time.
class SignatureCache {
  final Map<String, bool> _verdicts = {};

  int _verifications = 0;

  /// Signatures checked, not answered from the cache.
  @visibleForTesting
  int get verifications => _verifications;

  /// Characters of key text held. A key is the digest of the signer, not the
  /// signer: a public key is 2592 bytes, and a hostile host can plant many
  /// bogus segments, so each entry stays small.
  @visibleForTesting
  int get keyChars => _verdicts.keys.fold(0, (n, k) => n + k.length);

  Future<bool> verifies(Segment s, Uint8List signPub) async {
    final signer = b64u(await sha512(signPub));
    final key = '$signer.${b64u(await s.hash())}';
    final known = _verdicts[key];
    if (known != null) return known;
    if (_verdicts.length >= kSignatureCacheMax) _verdicts.clear();
    _verifications++;
    final verdict = await s.verify(signPub);
    _verdicts[key] = verdict;
    return verdict;
  }
}

/// Most verdicts a [SignatureCache] holds before it starts over.
const int kSignatureCacheMax = 4096;

/// Whether [s] carries a signature by a key [member] held at [s]'s seq. A
/// superseded key counts only for the seqs its era covers, so a stolen old key
/// cannot write into the feed after the rekey.
Future<bool> _signedByMember(
  Segment s,
  FeedMember member,
  SignatureCache verdicts,
) async {
  if (s.seq >= member.signFromSeq &&
      await verdicts.verifies(s, member.signPub)) {
    return true;
  }
  for (final era in member.formerSignEras) {
    if (era.covers(s.seq) && await verdicts.verifies(s, era.signPub)) {
      return true;
    }
  }
  return false;
}

/// Whether [s] verifies under a signing key [device] has held, its current one
/// or one from its rekeys. This is looser than a read, which also checks the
/// seq each key covers, so a segment this passes may still be refused by the
/// read. A segment that fails it would be refused by every read.
Future<bool> segmentSignedByAnyKey(
  Segment s,
  ChainMemberRecord device,
  SignatureCache signatures,
) async {
  if (await signatures.verifies(s, device.signPub)) return true;
  for (final key in device.pastSignPubs) {
    if (await signatures.verifies(s, key)) return true;
  }
  return false;
}

class _Checked {
  _Checked(this.segment, this.hash);

  final Segment segment;
  final Uint8List hash;
}

bool _isSnapshot(_Checked c) =>
    c.segment.entries.any((e) => e.kind == FeedKind.generation);

/// Whether a device feed is applied: no rollback against the archive, no
/// gap, and every segment follows the one before it by hash. Returns the
/// refusal, or null when the feed is good.
Future<FeedRefusal?> _checkFeed(
  String device,
  Map<int, _Checked> feed,
  FeedArchive archive,
) async {
  final archived = await archive.highestSeq(device);
  final high = feed.keys.reduce(max);
  if (archived != null && high < archived) return FeedRefusal.rollback;
  for (final c in feed.values) {
    final old = await archive.segment(device, c.segment.seq);
    if (old != null && !_same(old, c.segment.raw)) {
      return FeedRefusal.equivocation;
    }
  }
  final first = feed.keys.reduce(min);
  for (final entry in feed.entries) {
    final seq = entry.key;
    final c = entry.value;
    if (seq == first) {
      if (seq == 0) continue;
      // Compaction deletes the segments before the first one present, and only
      // after it writes a snapshot segment in the feed. A prefix with no
      // snapshot is a deletion, even where the link to the archive holds.
      if (!feed.values.any(_isSnapshot)) return FeedRefusal.broken;
      final archivedBefore = await archive.segment(device, seq - 1);
      if (archivedBefore == null) continue;
      if (!_same(await sha512(archivedBefore), c.segment.prev)) {
        return FeedRefusal.broken;
      }
      continue;
    }
    final before = feed[seq - 1];
    if (before == null || !_same(before.hash, c.segment.prev)) {
      return FeedRefusal.broken;
    }
  }
  return null;
}

/// The next position of [deviceId]'s own feed: its seq and the hash of the
/// segment before it. Reads only the archive, so a folder that hides the
/// device's own segments cannot make it reuse a seq.
Future<({int seq, Uint8List prev})> nextPosition(
  FeedArchive archive,
  String deviceId,
) async {
  final high = await archive.highestSeq(deviceId);
  if (high == null) return (seq: 0, prev: ChainHead.zeroHash);
  final last = await archive.segment(deviceId, high);
  return (seq: high + 1, prev: await sha512(last!));
}

/// One record as the app sees it after the merge.
class MergedRecord {
  MergedRecord({
    required this.collection,
    required this.localId,
    required this.body,
    required this.modifiedMs,
    required this.schema,
    required this.writerDeviceId,
    required this.heads,
  });

  final String collection;
  final String localId;

  /// Null for a deleted record.
  final Uint8List? body;
  final int modifiedMs;
  final int schema;
  final String writerDeviceId;

  /// Ids of every head the record had when it was read, readable or not, so a
  /// later read compares the same set. A local edit names the ones it opens as
  /// parents, which ends the conflict.
  final List<Uint8List> heads;

  bool get deleted => body == null;
}

/// Whether [envelope] is sealed under an epoch [keys] does not hold. Such a
/// head may open once the key arrives, so it holds its record. A head that
/// fails under a held epoch, or has no epoch at all, is garbage: any member can
/// write one, and it must not freeze the record for the pool.
///
/// Only an epoch the chain has reached can be waited for: a head naming a later
/// one was sealed under no key any member holds, so it is garbage, and holding
/// its record would let one member freeze it for everyone.
bool sealedUnderMissingEpoch(
  PoolKeys keys,
  Uint8List envelope, {
  required int chainEpoch,
}) {
  final epoch = peekEpoch(envelope);
  return epoch != null &&
      epoch <= chainEpoch &&
      !keys.epochs.containsKey(epoch);
}

/// Opens each record's heads and folds concurrent ones through the app's
/// [SyncAdapter.resolve]. Heads sort by id, so every device folds the same
/// sequence and gets the same value. The fold writes nothing: only a later
/// edit ends a conflict.
///
/// A head sealed under an epoch [keys] lacks holds its record: the record is
/// left out of the result, so the app keeps its value and the base does not
/// move, until the key arrives. A head that fails under a held epoch is
/// skipped, and the record folds from its other heads, so a member cannot
/// freeze a record for everyone with garbage. Every head that fails is counted
/// in [unreadable]. A record with a held head never folds from its readable
/// heads alone: a device that reads them all would fold a different value.
///
/// [routes] holds each route record by its id, with its body, or null once
/// deleted. Concurrent heads settle on the newest write, a delete winning a
/// tie, so every device lands on the same list without the app's resolve.
///
/// [isWriter] keeps only the heads whose writer it accepts. A read older than
/// the chain a device holds passes the chain's own membership, so the caller
/// passes the held chain's here to drop the records of a device it removed.
Future<
  ({List<MergedRecord> records, int unreadable, Map<String, Uint8List?> routes})
>
mergeFeedRecords({
  required PoolKeys keys,
  required FeedView view,
  required SyncAdapter adapter,
  bool Function(String deviceId)? isWriter,
}) async {
  final out = <MergedRecord>[];
  final routes = <String, Uint8List?>{};
  var unreadable = 0;
  for (final entry in view.heads.entries) {
    final heads = [
      for (final h in entry.value)
        if (isWriter == null || isWriter(h.deviceId)) h,
    ]..sort((a, b) => _compare(a.id, b.id));
    final opened = <({VersionNode node, OpenedRecord rec})>[];
    var held = false;
    for (final h in heads) {
      try {
        final rec = await openRecordData(
          keys: keys,
          recordId: entry.key,
          data: h.version.envelope,
        );
        opened.add((node: h, rec: rec));
      } on IntegrityException {
        unreadable++;
        if (sealedUnderMissingEpoch(
          keys,
          h.version.envelope,
          chainEpoch: view.chain.epoch,
        )) {
          held = true;
        }
      }
    }
    if (held || opened.isEmpty) continue;
    if (opened.first.rec.collection == kRouteCollection) {
      final newest = opened
          .map((o) => o.rec)
          .reduce(
            (a, b) =>
                b.modifiedMs > a.modifiedMs ||
                    (b.modifiedMs == a.modifiedMs && b.deleted)
                ? b
                : a,
          );
      routes[newest.localId] = newest.deleted ? null : newest.body;
      continue;
    }
    // The library's own records (members, kit) never reach the app's adapter.
    if (isReservedCollection(opened.first.rec.collection)) continue;
    final ids = [for (final h in heads) h.id];
    var current = opened.first.rec;
    for (final next in opened.skip(1)) {
      final choice = await runAppCallback(
        () => adapter.resolve(
          OutgoingChange(
            collection: current.collection,
            id: current.localId,
            body: current.deleted ? null : current.body,
            modifiedMs: current.modifiedMs,
            schema: current.schema,
            writerDeviceId: current.writerDeviceId,
          ),
          IncomingChange(
            collection: next.rec.collection,
            id: next.rec.localId,
            body: next.rec.deleted ? null : next.rec.body,
            deleted: next.rec.deleted,
            modifiedMs: next.rec.modifiedMs,
            schema: next.rec.schema,
            writerDeviceId: next.rec.writerDeviceId,
          ),
        ),
      );
      current = switch (choice) {
        KeepLocal() => current,
        KeepRemote() => next.rec,
        Merged(:final body) => OpenedRecord(
          collection: current.collection,
          localId: current.localId,
          body: body,
          deleted: false,
          modifiedMs: current.modifiedMs > next.rec.modifiedMs
              ? current.modifiedMs
              : next.rec.modifiedMs,
          schema: current.schema,
          writerDeviceId: current.writerDeviceId,
          writerHead: current.writerHead,
          epoch: current.epoch,
          sensitivity: current.sensitivity,
        ),
      };
    }
    out.add(
      MergedRecord(
        collection: current.collection,
        localId: current.localId,
        body: current.deleted ? null : current.body,
        modifiedMs: current.modifiedMs,
        schema: current.schema,
        writerDeviceId: current.writerDeviceId,
        heads: ids,
      ),
    );
  }
  return (records: out, unreadable: unreadable, routes: routes);
}

/// False for a genesis entry other than [genesis], the one this device already
/// verified. Anyone who can write a feed file can sign a genesis of their own,
/// and two genesis entries have no winner, so the chain would read as empty.
Future<bool> _fromGenesis(Uint8List raw, Uint8List? genesis) async {
  if (genesis == null) return true;
  final ChainEntry entry;
  try {
    entry = ChainEntry.parse(raw);
  } on FormatException {
    return true;
  }
  return entry.kind != ChainKind.genesis || _same(await entry.hash(), genesis);
}
