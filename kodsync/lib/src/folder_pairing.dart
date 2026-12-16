import 'dart:math';
import 'dart:typed_data';

import 'crypto.dart';
import 'errors.dart';
import 'folder_store.dart';
import 'offers.dart';

/// Pairing through a folder. It is the hosted offer (`offers.dart`) with the
/// folder as transport: the new device writes its sealed hello, the member
/// writes the sealed welcome, and the new device writes its sealed nonce once
/// it has confirmed the digits. The secret stays in the QR code.
String helloPath(String offerId) => 'offers/$offerId.hello';
String welcomePath(String offerId) => 'offers/$offerId.welcome';
String revealPath(String offerId) => 'offers/$offerId.reveal';

/// How long an offer stays open. A hosted offer expires on the server; a
/// folder has no server, so each reader enforces this on the hello's own time.
const Duration kInviteWindow = Duration(minutes: 15);

/// How far ahead of this device's clock a hello may be stamped: the clocks of
/// two phones drift by minutes, not by an invite window.
const Duration kHelloSkew = Duration(minutes: 5);

/// New device: writes its hello, once. Returns the bytes, which the digits
/// cover.
Future<Uint8List> publishFolderHello({
  required FolderStore folder,
  required OfferKeys keys,
  required Hello hello,
  required Random random,
}) async {
  final blob = await sealHello(keys: keys, hello: hello, random: random);
  if (!await folder.writeOnce(helloPath(keys.offerId), blob)) {
    throw const OfferTakenException();
  }
  return blob;
}

/// New device: the member's welcome, or null while none is there. An empty
/// file is a write still in progress, as a store claims the name before it
/// renames the whole file over the claim.
Future<Uint8List?> readFolderWelcome({
  required FolderStore folder,
  required OfferKeys keys,
}) async {
  final blob = await folder.read(welcomePath(keys.offerId));
  return blob == null || blob.isEmpty ? null : blob;
}

/// A welcome the new device has opened, with the digits both screens show.
class FolderJoin {
  const FolderJoin({
    required this.welcome,
    required this.welcomeBlob,
    required this.digits,
  });

  final Welcome welcome;
  final Uint8List welcomeBlob;

  /// Shown on both screens; the person compares them before confirming.
  final String digits;
}

/// New device: opens the member's welcome, writes the sealed nonce (after the
/// welcome, as the hosted offer does) and derives the digits from it. The
/// nonce is committed in the hello, so it cannot change after the welcome.
Future<FolderJoin> joinFolderOffer({
  required FolderStore folder,
  required OfferKeys keys,
  required String app,
  required String deviceId,
  required KemKey ephemeral,
  required Uint8List nonce,
  required Uint8List helloBlob,
  required Random random,
}) async {
  final blob = await readFolderWelcome(folder: folder, keys: keys);
  if (blob == null) {
    throw const KodsyncException('no welcome in the folder yet');
  }
  final welcome = await openWelcome(
    keys: keys,
    app: app,
    deviceId: deviceId,
    ephemeral: ephemeral,
    blob: blob,
  );
  final reveal = await sealReveal(
    keys: keys,
    app: app,
    nonce: nonce,
    random: random,
  );
  if (!await folder.writeOnce(revealPath(keys.offerId), reveal)) {
    throw const KodsyncException('the nonce was already revealed');
  }
  return FolderJoin(
    welcome: welcome,
    welcomeBlob: blob,
    digits: await offerDigits(
      keys: keys,
      hello: helloBlob,
      welcome: blob,
      nonce: nonce,
    ),
  );
}

/// Refuses unless the digits the person confirmed are the ones shown. The
/// device is accepted only after this passes.
void confirmFolderJoin({
  required String shownDigits,
  required String confirmedDigits,
}) {
  if (confirmedDigits != shownDigits) {
    throw const DigitsMismatchException();
  }
}

/// Member: the new device's hello, opened with the offer secret. A hello older
/// than [kInviteWindow] is refused, since the folder keeps it until someone
/// deletes it and the device that wrote it has usually given up.
Future<({Hello hello, Uint8List blob})> readFolderHello({
  required FolderStore folder,
  required OfferKeys keys,
  required String app,
  required DateTime now,
}) async {
  final blob = await folder.read(helloPath(keys.offerId));
  if (blob == null) throw const OfferExpiredException();
  final Hello hello;
  try {
    hello = await openHello(keys: keys, app: app, blob: blob);
  } on IntegrityException {
    throw const InvalidCodeException();
  } on FormatException {
    throw const InvalidCodeException();
  }
  if (now.millisecondsSinceEpoch - hello.createdAtMs >
      kInviteWindow.inMilliseconds) {
    throw const OfferExpiredException();
  }
  // A hello stamped ahead of this clock is not one a device wrote just now.
  if (hello.createdAtMs - now.millisecondsSinceEpoch >
      kHelloSkew.inMilliseconds) {
    throw const InvalidCodeException();
  }
  return (hello: hello, blob: blob);
}

/// Removes the offer's three files. A folder pool's members and the storage
/// provider see the removal, as they see every file; the offer id is the only
/// name it needs.
Future<void> deleteFolderOffer({
  required FolderStore folder,
  required OfferKeys keys,
}) async {
  for (final path in [
    helloPath(keys.offerId),
    welcomePath(keys.offerId),
    revealPath(keys.offerId),
  ]) {
    await folder.delete(path);
  }
}

/// Member: writes the welcome for [hello] once. A welcome already there was
/// written by another device, so this member answered too late: it has no
/// welcome of its own to show digits for, and must not show any.
Future<Uint8List> answerFolderHello({
  required FolderStore folder,
  required OfferKeys keys,
  required Welcome welcome,
  required Hello hello,
  required Random random,
}) async {
  final blob = await sealWelcome(
    keys: keys,
    welcome: welcome,
    newDeviceEphPub: hello.ephPub,
    random: random,
  );
  if (!await folder.writeOnce(welcomePath(keys.offerId), blob)) {
    throw const OfferTakenException();
  }
  return blob;
}

/// Member: the digits for the welcome it wrote, once the new device reveals
/// its nonce. Throws [IntegrityException] when the reveal does not match the
/// hello's commitment.
Future<String> memberFolderDigits({
  required FolderStore folder,
  required OfferKeys keys,
  required String app,
  required Hello hello,
  required Uint8List helloBlob,
  required Uint8List ownWelcomeBlob,
}) async {
  final blob = await folder.read(revealPath(keys.offerId));
  if (blob == null) {
    throw const KodsyncException('no reveal in the folder yet');
  }
  final nonce = await openReveal(
    keys: keys,
    app: app,
    blob: blob,
    commit: hello.commit,
  );
  return offerDigits(
    keys: keys,
    hello: helloBlob,
    welcome: ownWelcomeBlob,
    nonce: nonce,
  );
}
