/// Base of every error this package throws on purpose. Programmer mistakes
/// are not: they throw the Dart core errors `StateError` (a call before
/// `open`, or a call that needs a state the instance is not in) and
/// `ArgumentError` (a bad argument). [code] names the condition in a short
/// word that apps can branch on. Where the server
/// reports the same condition, the code is the server's code, such as
/// `recovery_waiting`, `kit_spent` or `no_recovery`. Null when the condition
/// has no code.
class KodsyncException implements Exception {
  const KodsyncException(this.message, {this.code});

  final String message;
  final String? code;

  @override
  String toString() => '$runtimeType: $message';
}

class AlreadyInPoolException extends KodsyncException {
  const AlreadyInPoolException()
    : super('This device already belongs to a pool.');
}

class NotInPoolException extends KodsyncException {
  const NotInPoolException() : super('This device is not in a pool.');
}

/// A member removed this device, as a removal entry the chain verifies shows,
/// read from a server or a folder. Pool secrets and sync state are already
/// gone when this is thrown; the app decides what to do with its own data.
class DeviceRemovedException extends KodsyncException {
  const DeviceRemovedException()
    : super('This device was removed from the pool.');
}

/// The owner tried to leave while other devices remain. The owner transfers
/// ownership first; the last device may leave alone.
class OwnerTransferFirstException extends KodsyncException {
  const OwnerTransferFirstException()
    : super('Transfer ownership before leaving: other devices remain.');
}

/// No address of the new device answers a member, or a new device whose offer
/// uses no server has no address to listen on: the two are not on one
/// network, or the new device offered none.
class DeviceUnreachableException extends KodsyncException {
  const DeviceUnreachableException()
    : super(
        'The new device cannot be reached. Put both devices on the same network and try again.',
        code: 'device_unreachable',
      );
}

/// The constructor lacks storage the pool needs: every pool keeps its replica
/// in `deviceFolder`, and a pool that lists a shared folder needs
/// `openFolder` to reach it. Thrown by [Kodsync.open] for the stored pool,
/// and by a create, join or recovery that would need it.
class FolderRequiredException extends KodsyncException {
  const FolderRequiredException()
    : super(
        'This pool needs storage the app did not give: a deviceFolder for its replica, or an openFolder for its shared folder.',
        code: 'folder_required',
      );
}

/// [Kodsync.open] found a stored device key or pool it cannot read, such as
/// one an earlier build wrote or a damaged store. Nothing was changed. Offer a reset:
/// [Kodsync.resetDevice] drops the stored identity and pool, then [Kodsync.open]
/// makes a fresh device that joins again by offer.
class UnreadableStateException extends KodsyncException {
  const UnreadableStateException(String what)
    : super('The stored $what cannot be read.', code: 'unreadable_state');
}

class IncompatibleProtocolException extends KodsyncException {
  const IncompatibleProtocolException({
    required this.poolProtocol,
    required this.deviceMin,
    required this.deviceMax,
  }) : super('Pool protocol is outside the range this device supports.');

  final int? poolProtocol;
  final int deviceMin;
  final int deviceMax;
}

class OfferTakenException extends KodsyncException {
  const OfferTakenException()
    : super('Another device already answered this offer.');
}

class OfferExpiredException extends KodsyncException {
  const OfferExpiredException() : super('The offer expired or does not exist.');
}

/// A QR text that is not a usable offer. [code] says why, so an app can
/// explain it: `not_a_code` (no Kodsync code at all), `unsupported_version`
/// (an older or newer release made it), `other_app` (a Kodsync code for
/// another app), `server_not_allowed`, or `invalid_code` for anything else.
class InvalidCodeException extends KodsyncException {
  const InvalidCodeException([
    super.message = 'The code is not valid.',
    String code = 'invalid_code',
  ]) : super(code: code);
}

/// An offer whose device id belongs to a device already in the pool, with
/// other keys: someone copying a member's identity. Apps warn louder than for
/// a bad QR code.
class ImpostorOfferException extends InvalidCodeException {
  const ImpostorOfferException()
    : super('This offer claims the id of a device already in the pool.');
}

/// The recovery words are well formed but are not this pool's kit.
class WrongRecoveryWordsException extends InvalidCodeException {
  const WrongRecoveryWordsException()
    : super('The words do not match this pool.');
}

/// One record is too big to sync even after compression. Sync goes on
/// without it; split the row or keep it out of sync.
class RecordTooLargeException extends KodsyncException {
  const RecordTooLargeException(this.collection, this.id)
    : super('A record is larger than a route accepts.');

  final String collection;
  final String id;
}

/// Entries that would make one feed segment over its byte or entry cap. Raised
/// before anything is archived or published, so the caller can split the
/// entries or keep the feed as it is.
class SegmentTooLargeException extends KodsyncException {
  const SegmentTooLargeException(super.message);
}

/// Data that did not check out: a seal, auth tag, epoch chain or record id.
/// [code] is `rolled_back` when a route showed less of this device's own feed
/// than it already wrote, and `blob_missing` when a file's chunk is gone; null
/// for every other refusal.
class IntegrityException extends KodsyncException {
  const IntegrityException(super.message, {super.code});
}

/// A pool with peers holds a file on other devices alone, and no member that
/// has it answered. Nothing is wrong with the file: read it again when a
/// device that holds it is online.
class BlobUnavailableException extends KodsyncException {
  const BlobUnavailableException()
    : super(
        'This file is on another device that cannot be reached now. Try again when that device is online.',
        code: 'blob_unavailable',
      );
}

/// The digits the person confirmed are not the ones the welcome shows, so the
/// welcome may come from someone who answered the QR first.
class DigitsMismatchException extends KodsyncException {
  const DigitsMismatchException()
    : super('The digits do not match. Do not accept this device.');
}

/// A non-2xx answer from the server.
class SyncApiException extends KodsyncException {
  const SyncApiException(
    this.status,
    String code,
    String message, [
    this.details = const {},
  ]) : super(message, code: code);

  final int status;
  final Map<String, Object?> details;

  @override
  String get code => super.code!;

  @override
  String toString() => 'SyncApiException($status $code): $message';
}

/// A peer session refused: a non-member, a bad transcript signature, a frame
/// that does not authenticate, a replayed or oversize frame, or a timeout.
/// The session is closed when this is thrown.
class PeerException extends KodsyncException {
  const PeerException(super.message);
}

/// A peer this device could not reach or keep a connection to: refused, timed
/// out, closed, or without an address. It says nothing about the peer's data,
/// so it takes the route down, where a [PeerException] means the peer broke the
/// protocol and reaches the caller as an error.
class PeerUnreachableException extends PeerException {
  const PeerUnreachableException(super.message);
}
