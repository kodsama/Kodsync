/// Base of every error this package throws on purpose. [code] names the
/// condition in a short word that apps can branch on. Where a hosted pool
/// reports the same condition, the code is the hosted code, such as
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

/// The server removed this device. Pool secrets and sync state are already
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

/// A member of a folder or peer pool found no address of the new device that
/// answers: the two are not on one network, or the new device offered none.
class DeviceUnreachableException extends KodsyncException {
  const DeviceUnreachableException()
    : super(
        'The new device cannot be reached. Put both devices on the same network and try again.',
        code: 'device_unreachable',
      );
}

/// The pool keeps its feeds in a folder this instance was not given a way to
/// reach: a peer pool needs the constructor's `deviceFolder`, a folder pool
/// its `openFolder`. Thrown by [Kodsync.open] for the stored pool, and by a
/// create, join or recovery that would need it.
class FolderRequiredException extends KodsyncException {
  const FolderRequiredException()
    : super(
        'This pool keeps its feeds in a folder. Give the Kodsync constructor a deviceFolder for a peer pool, or an openFolder for a folder pool.',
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

class UnknownDeviceException extends KodsyncException {
  const UnknownDeviceException(this.deviceIds)
    : super('The pool lists devices that no member admitted.');

  final List<String> deviceIds;
}

/// The server lists recovery keys that no member vouched for. Rotation
/// stops, so no epoch key is wrapped for them.
class UnknownRecoveryKeyException extends KodsyncException {
  const UnknownRecoveryKeyException()
    : super('The recovery key on the server does not match the pool record.');
}

/// One record is too big to sync even after compression. Sync goes on
/// without it; split the row or keep it out of sync.
class RecordTooLargeException extends KodsyncException {
  const RecordTooLargeException(this.collection, this.id)
    : super('A record is larger than the server accepts.');

  final String collection;
  final String id;
}

/// A seal, auth tag, epoch chain or record id did not check out.
class IntegrityException extends KodsyncException {
  const IntegrityException(super.message);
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
