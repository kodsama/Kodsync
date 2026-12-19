import 'dart:async';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'api.dart';
import 'crypto.dart';
import 'feed_archive.dart';
import 'folder_store.dart';
import 'offers.dart';

/// This device's identity in its pool.
class DeviceIdentity {
  const DeviceIdentity({
    required this.id,
    required this.signPub,
    required this.boxPub,
  });

  /// The device id, 22 base64url characters.
  final String id;

  /// The ML-DSA-87 public key that verifies what this device signs.
  final Uint8List signPub;

  /// The ML-KEM-1024 public key that others seal to this device.
  final Uint8List boxPub;
}

/// The pool this device belongs to, as [Kodsync.pool] reports it.
class PoolMembership {
  const PoolMembership({
    required this.poolId,
    required this.keyword,
    required this.server,
    required this.protocol,
    required this.currentEpoch,
    this.isOwner = false,
    this.mode = PoolMode.hosted,
    this.routes = const [],
  });

  /// 16 Crockford symbols, no dashes.
  final String poolId;

  /// Two words every member shows, so a person can see two devices are in the
  /// same pool.
  final String keyword;

  /// The server of a hosted pool. A folder or peer pool keeps no data there;
  /// this holds [SyncConfig.server], which a peer pool asks only to find its
  /// devices.
  final Uri server;

  /// Where the pool keeps its data, chosen once by [Kodsync.createPool]. Every
  /// other call follows it: a device joins, syncs and serves the pool the
  /// same way whatever the mode.
  final PoolMode mode;

  /// Where the pool's files live off the device. Empty for a hosted pool.
  final List<PoolRoute> routes;

  /// The protocol version the pool runs.
  final int protocol;

  /// The epoch whose key seals new records, from 1.
  final int currentEpoch;

  /// True when this device owns the pool, as of the chain it last verified.
  /// Only the owner makes a new recovery kit, deletes the pool or hands over
  /// ownership, so an app hides those actions from other members. Read with
  /// no network call.
  final bool isOwner;
}

/// The recovery words of a pool, shown once. No device keeps them: show them
/// to the person, then drop the object.
class RecoveryKit {
  const RecoveryKit({
    required this.poolId,
    required this.words,
    required this.keyword,
  });

  /// `XXXX-XXXX-XXXX-XXXX`.
  final String poolId;

  /// The 24 BIP-39 words, in order.
  final List<String> words;

  /// The pool keyword, as in [PoolMembership.keyword].
  final String keyword;

  /// [words] joined by single spaces, as [Kodsync.recover] reads them.
  String get wordsText => words.join(' ');
}

/// Whether a device may join the pool an offer or welcome names.
enum Compatibility {
  /// The device can join.
  ok,

  /// The device is already in this pool.
  alreadyMember,

  /// The pool's protocol is above what the new device supports.
  deviceTooOld,

  /// The pool's protocol is below what the new device supports.
  deviceTooNew,

  /// The offer is on a server other than the one this device would use.
  differentServer,

  /// The offer is for another app.
  appMismatch,
}

/// One way a new device's offer travels. The offer goes out on every route
/// the device has, and the first member answer fixes the route the rest of
/// the join takes. Library internals; not part of the contract.
@internal
sealed class OfferRoute {}

/// The offer posted on a server, which a hosted pool's member answers.
@internal
final class ServerRoute extends OfferRoute {
  ServerRoute(this.server, this.mailbox);

  final Uri server;

  /// The server's offer mailbox, holding the offer's files as a shared
  /// folder would. Only this device can remove the offer from it.
  final FolderStore mailbox;
}

/// The offer written to a shared folder this device already reaches, where a
/// member of a pool kept in that folder reads it.
@internal
final class FolderRoute extends OfferRoute {
  FolderRoute(this.folder, this.descriptor);

  final FolderMode folder;
  final Map<String, Object?> descriptor;
}

/// The offer served on a listener of this device, which a member dials at the
/// addresses the QR names. The session's messages land in [mailbox].
@internal
final class PeerRoute extends OfferRoute {
  PeerRoute(this.mailbox);

  final FolderStore mailbox;
}

/// An offer the new device has posted and now waits on. Show [qrText] to a
/// member, then call [Kodsync.waitForWelcome], which reports the digits to
/// show as soon as the member answered.
class JoinOffer {
  JoinOffer({
    required this.qrText,
    required this.offerId,
    required this.expiresAt,
    required this.keys,
    required this.ephemeral,
    required this.helloBlob,
    required this.nonce,
    required this.routes,
  });

  /// The QR text to show. It carries the offer secret, so show it only to the
  /// person who will approve.
  final String qrText;

  /// The offer's id, as the server or folder names it.
  final String offerId;

  /// After this time nobody can approve the offer.
  final DateTime expiresAt;

  /// Library internals; not part of the contract.
  @internal
  final OfferKeys keys;

  /// Library internals; not part of the contract.
  @internal
  final KemKey ephemeral;

  /// Library internals; not part of the contract.
  @internal
  final Uint8List helloBlob;

  /// Committed in the hello; revealed once the welcome opens.
  @internal
  final Uint8List nonce;

  /// The routes the offer still waits on. Library internals; not part of the
  /// contract.
  @internal
  final List<OfferRoute> routes;

  /// The route the member answered on. Library internals; not part of the
  /// contract.
  @internal
  OfferRoute? route;

  /// The server the offer is posted on, or null when this device could not
  /// post it there.
  Uri? get server => switch (routes.whereType<ServerRoute>().firstOrNull) {
    final r? => r.server,
    null => null,
  };

  /// The digits, once the member answered and this device revealed its nonce.
  /// Library internals; not part of the contract.
  @internal
  String? digits;

  /// The sealed reveal, kept so a retry after a lost response sends the same
  /// bytes. Library internals; not part of the contract.
  @internal
  Uint8List? reveal;

  /// The pool and member the answer named, which the welcome must come from.
  /// Library internals; not part of the contract.
  @internal
  AnswerFrom? answerFrom;
}

/// A welcome a member sent to this device. Show the facts below, then call
/// [Kodsync.acceptWelcome] if the person agrees.
class IncomingWelcome {
  IncomingWelcome({
    required this.welcome,
    required this.server,
    required this.replacesPoolKeyword,
    required this.compatibility,
    required this.digits,
    this.folder,
    this.routes = const [],
    this.standIns = const {},
  });

  /// Library internals; not part of the contract.
  @internal
  final Welcome welcome;

  /// The server the pool lives on. Null for a folder or peer pool.
  final Uri? server;

  /// The folder the pool lives in, as this device reaches it. Null for a
  /// hosted pool. Library internals; not part of the contract.
  @internal
  final FolderMode? folder;

  /// Where the pool's files live off the device, as this device reaches
  /// them. Empty for a hosted pool. Library internals; not part of the
  /// contract.
  @internal
  final List<PoolRoute> routes;

  /// This device's own way to some of [routes]. Library internals; not part
  /// of the contract.
  @internal
  final Map<PoolRoute, PoolRoute> standIns;

  /// Where the pool keeps its data.
  PoolMode get mode => welcome.folder == null
      ? PoolMode.hosted
      : welcome.peer
      ? PoolMode.peer
      : PoolMode.folder;

  /// This device's current pool keyword, or null when it is in no pool.
  /// Accepting the welcome leaves that pool and erases the app's synced rows.
  final String? replacesPoolKeyword;

  /// Whether this device may join. Accept only when it is
  /// [Compatibility.ok].
  final Compatibility compatibility;

  /// Six digits as `123 456`, shown next to the member's. The person compares
  /// the two screens and confirms; pass the digits as the person confirmed
  /// them to [Kodsync.acceptWelcome]. Never pass this value back yourself
  /// without that comparison: it is the check against someone who answered
  /// the offer first.
  final String digits;

  /// The pool id, `XXXX-XXXX-XXXX-XXXX` after [formatPoolId].
  String get poolId => welcome.poolId;

  /// The pool keyword, as in [PoolMembership.keyword].
  String get keyword => welcome.keyword;

  /// The protocol version the pool runs.
  int get protocol => welcome.protocol;

  /// The name of the member device that sent the welcome.
  String get invitedByName => welcome.invitedByName;

  /// When the member sent it, in milliseconds since the Unix epoch, by the
  /// member's clock.
  int get invitedAtMs => welcome.invitedAtMs;
}

/// What a member sees of an offer before approving it: the new device's
/// description and whether it may join.
class OfferPreview {
  OfferPreview({
    required this.hello,
    required this.helloBlob,
    required this.keys,
    required this.offerServer,
    required this.folder,
    required this.currentPoolKeyword,
    required this.currentPoolIsThisPool,
    required this.compatibility,
  });

  /// Library internals; not part of the contract.
  @internal
  final Hello hello;

  /// The sealed hello as the server holds it; both sides hash it for the
  /// confirmation digits.
  @internal
  final Uint8List helloBlob;

  /// Library internals; not part of the contract.
  @internal
  final OfferKeys keys;

  /// The server the offer is on. Null for an offer read from the folder.
  final Uri? offerServer;

  /// True when the offer was read from the folder, not the server.
  final bool folder;

  /// The keyword of the pool the new device is in now, if any.
  final String? currentPoolKeyword;

  /// True when the new device is already in the pool of this device.
  final bool currentPoolIsThisPool;

  /// Whether the new device may join.
  final Compatibility compatibility;

  /// The new device's id.
  String get deviceId => hello.device.id;

  /// The new device's name, as its person typed it. Unverified until the
  /// device joins.
  String get name => hello.device.name;

  /// The new device's platform, for example `android`.
  String get platform => hello.device.platform;

  /// The app and version on the new device.
  String get client => hello.device.client;

  /// The Kodsync library version on the new device.
  String get library => hello.device.library;

  /// The oldest protocol the new device reads.
  int get protocolMin => hello.device.protocolMin;

  /// The newest protocol the new device reads.
  int get protocolMax => hello.device.protocolMax;

  /// True when the new device holds synced rows that joining would erase.
  bool get hasData => hello.hasData;

  /// The sealed answer, kept so a retry after a lost response sends the same
  /// bytes. Library internals; not part of the contract.
  @internal
  Uint8List? answer;
}

/// One device of the pool, as [PoolStatus.members] lists it.
class MemberView {
  const MemberView({
    required this.id,
    required this.name,
    required this.platform,
    required this.client,
    required this.library,
    required this.protocolMin,
    required this.protocolMax,
    required this.status,
    required this.joinedOn,
    required this.lastSeenOn,
    required this.joinedProtocol,
    required this.joinedLibrary,
    required this.verified,
    required this.isThisDevice,
    this.isOwner = false,
  });

  /// The device id.
  final String id;

  /// From the sealed member record; null while the device is not verified.
  final String? name;

  /// For example `android`, as the device reported it.
  final String platform;

  /// The app and version on the device, as it reported them.
  final String client;

  /// The Kodsync library version on the device.
  final String library;

  /// The oldest protocol the device reads.
  final int protocolMin;

  /// The newest protocol the device reads.
  final int protocolMax;

  /// `active` or `invited`.
  final String status;

  /// The day the device joined, as `YYYY-MM-DD` in UTC. Null for a folder or
  /// peer pool, which keep no such date.
  final String? joinedOn;

  /// The last day the device synced with the server, as `YYYY-MM-DD` in UTC.
  /// Null for a folder or peer pool.
  final String? lastSeenOn;

  /// The protocol the pool ran when the device joined; null when unknown.
  final int? joinedProtocol;

  /// The library version the device joined with; null when unknown.
  final String? joinedLibrary;

  /// A member record with the same keys vouches for this device.
  final bool verified;

  /// True for the entry that describes this device.
  final bool isThisDevice;

  /// True for the pool's owner, as the verified chain names it.
  final bool isOwner;
}

/// A record whose writer named a chain head this device does not hold: the
/// writer and this device were shown different histories. The record is not
/// applied. Its seal is the pool's, so the writer head is not forged by the
/// server; a fork is reported, never repaired.
class ForkEvidence {
  const ForkEvidence({
    required this.recordId,
    required this.writerDeviceId,
    required this.writerSeq,
    required this.writerHash,
    required this.ourHash,
  });

  /// The record's id as the server stores it.
  final String recordId;

  /// The device that sealed the record.
  final String writerDeviceId;

  /// The writer's head at the time it wrote: its chain sequence and hash.
  final int writerSeq;
  final Uint8List writerHash;

  /// The hash this device holds at [writerSeq], or null when its chain stops
  /// before that sequence even after a fetch.
  final Uint8List? ourHash;
}

class PoolStatus {
  const PoolStatus({
    required this.poolId,
    required this.protocol,
    required this.currentEpoch,
    required this.rotationDue,
    required this.notices,
    required this.recordCount,
    required this.bytes,
    required this.limits,
    required this.members,
    required this.recoveryAttempt,
    required this.singleActiveDevice,
    required this.lastFullSync,
    required this.writesHeld,
    this.refusals = const [],
    this.silentMembers = const [],
    required this.recoveryKitOld,
    required this.recoveryKitSpent,
    this.serverWarnings = const [],
    this.forks = const [],
  });

  /// The pool id.
  final String poolId;

  /// The protocol version the pool runs.
  final int protocol;

  /// The epoch whose key seals new records, from 1.
  final int currentEpoch;

  /// True while a key rotation is due. The owner, or the device the chain
  /// names, does it on its next sync.
  final bool rotationDue;

  /// Folder pools only: refusals from the last folder read this session.
  final List<FolderRefusal> refusals;

  /// Folder pools only: active members with no accepted segment in the last
  /// folder read this session. Compaction skips them, so the owner may remove
  /// a device that will never write.
  final List<String> silentMembers;

  /// What the server asks the app to tell the person, such as an upgrade.
  final List<SyncNotice> notices;

  /// The number of records in the pool. A folder pool counts the records in
  /// the last folder read.
  final int recordCount;

  /// The sealed bytes the pool stores, for a quota display. A folder pool
  /// counts the bytes of the folder read this session.
  final int bytes;

  /// The server's pool limits. Null for a folder pool, which has no server to
  /// set them: its read caps are on the folder's limits instead.
  final PoolLimits? limits;

  /// Every active and invited device.
  final List<MemberView> members;

  /// True when this device owns the pool, as the verified chain names it.
  bool get isOwner => members.any((m) => m.isThisDevice && m.isOwner);

  /// The open recovery, or null. A member never starts one itself, so an
  /// attempt seen here is a use of the kit that this device did not start:
  /// veto it, or replace the kit, at once.
  final RecoveryAttempt? recoveryAttempt;

  /// True when one active device is the whole pool. Losing it then loses the
  /// pool unless the recovery kit works, so the app should say so.
  final bool singleActiveDevice;

  /// When this device last read the pool to its end. Everything it shows may
  /// be older than this: the server can withhold newer data without a trace,
  /// so a device that has not synced for a while cannot tell.
  final DateTime? lastFullSync;

  /// True while a rotation the verified chain says is due has not landed. The
  /// device keeps its new records pending rather than seal them under the old
  /// epoch. The server's flag cannot set it.
  final bool writesHeld;

  /// Server counters that disagree with what this device verified, as in
  /// [SyncReport.serverWarnings].
  final List<String> serverWarnings;

  /// Every fork this device has recorded and not cleared, one per record.
  final List<ForkEvidence> forks;

  /// True when the recovery kit was set more than one year ago. Apps should
  /// ask the person to make a fresh kit with [Kodsync.newRecoveryKit].
  final bool recoveryKitOld;

  /// True when a veto refused the kit or the kit has recovered a device once.
  /// No recovery starts until [Kodsync.confirmRecoveryKit] makes a new kit
  /// live. A device that just recovered holds the new words in
  /// [Kodsync.pendingRecoveryKit].
  final bool recoveryKitSpent;
}

/// What made the read refuse or flag part of the folder. Reported, never
/// thrown: one bad feed does not stop the pool.
enum FolderRefusalKind {
  /// The bytes do not parse, or belong to another app or pool, or hold a
  /// malformed entry. The device is unknown when the bytes do not parse.
  malformed,

  /// The device is not in the chain.
  forged,

  /// The signer is not a key the chain gave the device at that seq.
  badSignature,

  /// The folder copy differs from the archive. The archived copy was used.
  changedSegment,

  /// The device signed two different segments with one seq.
  equivocation,

  /// Seqs are missing, or a segment does not follow the one before it.
  broken,

  /// Two or more valid chain entries competed at one seq. The winner counts.
  fork,

  /// A chain entry reached its seq and failed the chain rules there. Its actor
  /// is the device, and the entry is not part of the chain.
  refusedChainEntry,

  /// The folder listing or a file of the feed is over a size or count cap, or
  /// the sync's byte budget ran out first. The feed is not applied this sync.
  overLimit,

  /// The folder holds no feed while this device's archive does. Nothing is
  /// read or wiped: the folder was emptied, which is not a rollback.
  emptied,

  /// The folder read does not extend the chain this device stored: the folder
  /// shows a shorter chain, or another entry at a seq the stored chain holds.
  /// The stored chain is kept, and nothing is wiped on its account.
  staleChain,
}

/// One refusal from a folder read. [deviceId] is null when the refusal has no
/// device (unparsable bytes, a chain fork). [seq] is null when the refusal
/// covers the whole feed.
class FolderRefusal {
  const FolderRefusal({required this.kind, this.deviceId, this.seq});

  final FolderRefusalKind kind;
  final String? deviceId;
  final int? seq;
}

/// What one [Kodsync.sync] did. Counts are records.
class SyncReport {
  const SyncReport({
    required this.pushed,
    required this.pulled,
    required this.conflicts,
    required this.rotated,
    this.unreadable = 0,
    this.oversized = const [],
    this.changedSegments = const {},
    this.refusals = const [],
    this.recoveryAttempt,
    this.writesHeld = false,
    this.serverWarnings = const [],
    this.forks = const [],
    this.peers = const [],
    this.routes = const [],
  });

  /// Local changes the pool accepted.
  final int pushed;

  /// Remote changes applied to the adapter.
  final int pulled;

  /// Pulled changes that met a pending local change and went to
  /// [SyncAdapter.resolve].
  final int conflicts;

  /// True when this sync rotated the pool key.
  final bool rotated;

  /// Folder segments that differ from this device's archive, by device id and
  /// seq. Their archived copies were used. More than zero means the folder
  /// overwrote or tore a segment; log it.
  final Map<String, List<int>> changedSegments;

  /// Every segment, feed or chain entry the read refused or flagged, except a
  /// rollback, which fails the sync. The app should show them.
  final List<FolderRefusal> refusals;

  /// True when this sync kept its new records pending because the verified
  /// chain says a rotation is due and has not landed. They are pushed once it
  /// completes.
  final bool writesHeld;

  /// Pulled records that did not decrypt or parse, skipped. More than zero
  /// means a faulty client or a server that tampers; log it.
  final int unreadable;

  /// Local rows too large to sync even when compressed. They stay pending.
  final List<({String collection, String id})> oversized;

  /// The open recovery as the server reports it at this sync, or null.
  final RecoveryAttempt? recoveryAttempt;

  /// Server counters that disagree with what this device verified, by name
  /// (`currentEpoch`, `rotationDue`, `recordHead`). Nothing is stored from them
  /// and nothing is refused on `recordHead`; a server that keeps reporting them
  /// is lying or ahead of the records this device can open.
  final List<String> serverWarnings;

  /// Records this sync found written on a chain this device does not hold.
  /// They are not applied; see [ForkEvidence].
  final List<ForkEvidence> forks;

  /// Each other device's peer exchange in this sync, in device id order. Empty
  /// unless the pool is a peer pool.
  final List<PeerRoundOutcome> peers;

  /// Each store route of the pool in this sync: whether it was reached. A
  /// route that failed was skipped; the sync went on through the others and
  /// the device's own replica, and the route catches up on a later sync.
  final List<RouteOutcome> routes;

  /// A copy with [peers] set to the outcomes of one peer round.
  @internal
  SyncReport withPeers(List<PeerRoundOutcome> outcomes) =>
      _copy(outcomes, routes);

  /// A copy with [routes] set to what this sync saw of each route.
  @internal
  SyncReport withRoutes(List<RouteOutcome> outcomes) => _copy(peers, outcomes);

  SyncReport _copy(List<PeerRoundOutcome> p, List<RouteOutcome> r) =>
      SyncReport(
        pushed: pushed,
        pulled: pulled,
        conflicts: conflicts,
        rotated: rotated,
        unreadable: unreadable,
        oversized: oversized,
        changedSegments: changedSegments,
        refusals: refusals,
        recoveryAttempt: recoveryAttempt,
        writesHeld: writesHeld,
        serverWarnings: serverWarnings,
        forks: forks,
        peers: p,
        routes: r,
      );
}

/// One store route in a sync: [error] is null when the route was reached.
class RouteOutcome {
  const RouteOutcome(this.route, {this.error});

  final PoolRoute route;

  /// Why the route was skipped, such as a network error; null on success.
  final Object? error;
}

/// What one peer exchange did: segments received, records applied, and the
/// refusals the verification made, as a folder read reports them.
class PeerSyncReport {
  const PeerSyncReport({
    required this.received,
    required this.applied,
    required this.refusals,
  });

  /// Feed segments taken from the peer.
  final int received;

  /// Records applied from them.
  final int applied;

  /// What verification refused or flagged in the exchange.
  final List<FolderRefusal> refusals;
}

/// One peer exchange in a sync round: the exchange's report, or the error that
/// kept it from one.
class PeerRoundOutcome {
  const PeerRoundOutcome(this.deviceId, {this.report, this.error});

  /// The other device of the exchange.
  final String deviceId;

  /// Null when [error] kept the exchange from finishing.
  final PeerSyncReport? report;

  /// Why the exchange failed, such as a [PeerException]; null on success.
  final Object? error;
}

/// What the member holds after answering an offer. No key has left the
/// device yet: [Kodsync.confirmationDigits] gives the digits once the new
/// device has revealed its nonce, and [Kodsync.admitDevice] sends the pool's
/// keys only after the person confirmed both screens show them.
class OfferApproval {
  OfferApproval({required this.preview, required this.answer});

  /// The offer this approval answers.
  final OfferPreview preview;

  /// Library internals; not part of the contract.
  @internal
  final Uint8List answer;

  /// A folder admission once sealed: the add entry and the welcome naming it,
  /// kept so a retry writes the same bytes. Library internals; not part of the
  /// contract.
  @internal
  ({int seq, Uint8List entry, Uint8List welcome})? folderAdmission;
}

/// Where a pool's sealed data lives. Hosted pools keep it on the server.
/// Folder pools keep it in a folder the person controls. Peer pools keep it in
/// a device-local folder and move it only between devices, over peer sessions.
enum PoolMode { hosted, folder, peer }

/// A place off the device where a pool's files live. A pool lists one or
/// more; each device keeps its own replica and syncs it with every route it
/// reaches, so a route that goes down leaves the others working.
sealed class PoolRoute {
  const PoolRoute();

  /// A Kodsync server, the app's own when [origin] is null.
  const factory PoolRoute.server([Uri? origin]) = ServerPoolRoute;

  /// A shared folder, as the app's [OpenFolder] reaches it from [descriptor].
  const factory PoolRoute.folder(Map<String, Object?> descriptor) =
      FolderPoolRoute;

  /// The members themselves, over TLS, directly or through a relay.
  const factory PoolRoute.peers() = PeersPoolRoute;

  /// The stored form, also what a welcome carries.
  Map<String, Object?> toJson();

  /// Reads [json] back, or throws [FormatException].
  static PoolRoute fromJson(Object? json) {
    if (json is! Map<String, Object?>) {
      throw const FormatException('a route is not an object');
    }
    return switch (json['kind']) {
      'server' => ServerPoolRoute(
        json['origin'] is String
            ? Uri.parse(json['origin']! as String)
            : throw const FormatException('a server route needs its origin'),
      ),
      'folder' => FolderPoolRoute(
        json['descriptor'] is Map<String, Object?>
            ? json['descriptor']! as Map<String, Object?>
            : throw const FormatException('a folder route needs a descriptor'),
      ),
      'peers' => const PeersPoolRoute(),
      _ => throw const FormatException('unknown route kind'),
    };
  }
}

final class ServerPoolRoute extends PoolRoute {
  const ServerPoolRoute([this.origin]);

  /// Null until the pool is made: then the app's server is filled in.
  final Uri? origin;

  @override
  Map<String, Object?> toJson() => {
    'kind': 'server',
    'origin': origin.toString(),
  };

  @override
  bool operator ==(Object other) =>
      other is ServerPoolRoute && other.origin == origin;

  @override
  int get hashCode => origin.hashCode;
}

final class FolderPoolRoute extends PoolRoute {
  const FolderPoolRoute(this.descriptor);

  final Map<String, Object?> descriptor;

  @override
  Map<String, Object?> toJson() => {'kind': 'folder', 'descriptor': descriptor};

  @override
  bool operator ==(Object other) =>
      other is FolderPoolRoute && _sameJson(other.descriptor, descriptor);

  @override
  int get hashCode => Object.hashAllUnordered(descriptor.keys);
}

final class PeersPoolRoute extends PoolRoute {
  const PeersPoolRoute();

  @override
  Map<String, Object?> toJson() => const {'kind': 'peers'};

  @override
  bool operator ==(Object other) => other is PeersPoolRoute;

  @override
  int get hashCode => 0;
}

bool _sameJson(Object? a, Object? b) => switch ((a, b)) {
  (final Map<String, Object?> x, final Map<String, Object?> y) =>
    x.length == y.length &&
        x.keys.every((k) => y.containsKey(k) && _sameJson(x[k], y[k])),
  (final List<Object?> x, final List<Object?> y) =>
    x.length == y.length &&
        [for (var i = 0; i < x.length; i++) i]
            .every((i) => _sameJson(x[i], y[i])),
  _ => a == b,
};

/// The storage a folder or peer pool uses on this device. [store] is the
/// folder; [archive] is this device's durable record of what it has verified,
/// which is what refuses a rolled-back folder after a restart.
class FolderMode {
  const FolderMode({
    required this.store,
    required this.archive,
    this.limits = const FolderLimits(),
  });

  final FolderStore store;
  final FeedArchive archive;

  /// The read caps for each sync. Not persisted: every device applies its own.
  final FolderLimits limits;
}

/// Opens a shared folder from its descriptor: the app's own description of
/// how to reach it, such as a WebDAV address and login. Kodsync does not read
/// the descriptor. It is kept with the pool's keys, so each start opens the
/// folder again, and it travels sealed in the welcome, so a new device reaches
/// the same folder without the person typing it.
typedef OpenFolder = FutureOr<FolderMode> Function(
  Map<String, Object?> descriptor,
);
