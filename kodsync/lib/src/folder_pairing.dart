import 'dart:math';
import 'dart:typed_data';

import 'codec.dart';
import 'errors.dart';
import 'folder_store.dart';
import 'offers.dart';

/// Pairing through a folder. It is the offer of `offers.dart` with a store
/// route as transport: the new device writes its sealed hello, the member
/// writes its sealed answer, the new device writes its sealed nonce, and only
/// after the person confirmed the digits does the member write the sealed
/// welcome. The secret stays in the QR code.
String helloPath(String offerId) => 'offers/$offerId.hello';
String answerPath(String offerId) => 'offers/$offerId.answer';
String revealPath(String offerId) => 'offers/$offerId.reveal';
String welcomePath(String offerId) => 'offers/$offerId.welcome';

/// How long an offer stays open. A folder has no server to expire an offer, so
/// each reader enforces this on the hello's own time.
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
  await writeFolderHello(folder: folder, keys: keys, blob: blob);
  return blob;
}

/// New device: writes the sealed hello [blob], once. Another hello already
/// at the name throws [OfferTakenException].
Future<void> writeFolderHello({
  required FolderStore folder,
  required OfferKeys keys,
  required Uint8List blob,
}) async {
  if (!await folder.writeOnce(helloPath(keys.offerId), blob)) {
    throw const OfferTakenException();
  }
}

/// The file at [path], or null while none is there. An empty file is a write
/// still in progress, as a store claims the name before it renames the whole
/// file over the claim.
Future<Uint8List?> _readComplete(FolderStore folder, String path) async {
  final blob = await folder.read(path);
  return blob == null || blob.isEmpty ? null : blob;
}

/// Writes [bytes] at [path] once. True when this call wrote them. A file
/// already there with the same bytes is this device's own earlier write, whose
/// result was lost, and gives false; any other content means someone else
/// wrote first, and [otherBytes] is thrown.
Future<bool> writeOnceOrSame(
  FolderStore folder,
  String path,
  Uint8List bytes, {
  KodsyncException otherBytes = const OfferTakenException(),
}) async {
  if (await folder.writeOnce(path, bytes)) return true;
  final held = await folder.read(path);
  if (held == null || !constantTimeEquals(held, bytes)) {
    throw otherBytes;
  }
  return false;
}

/// New device: the member's welcome, or null while none is there.
Future<Uint8List?> readFolderWelcome({
  required FolderStore folder,
  required OfferKeys keys,
}) => _readComplete(folder, welcomePath(keys.offerId));

/// New device: the member's answer, or null while none is there.
Future<Uint8List?> readFolderAnswer({
  required FolderStore folder,
  required OfferKeys keys,
}) => _readComplete(folder, answerPath(keys.offerId));

/// Member: writes [answer] once. A different answer already there came from
/// another member, which took the offer.
Future<void> publishFolderAnswer({
  required FolderStore folder,
  required OfferKeys keys,
  required Uint8List answer,
}) => writeOnceOrSame(folder, answerPath(keys.offerId), answer);

/// Member: the new device's hello, opened with the offer secret. A hello older
/// than [kInviteWindow] is refused, since the folder keeps it until someone
/// deletes it and the device that wrote it has usually given up.
Future<({Hello hello, Uint8List blob})> readFolderHello({
  required FolderStore folder,
  required OfferKeys keys,
  required String app,
  required DateTime now,
}) async {
  // An empty claim is a hello still being written: it is absent, not garbage.
  final blob = await _readComplete(folder, helloPath(keys.offerId));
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

/// Removes the offer's files. A pool's members and the storage
/// provider see the removal, as they see every file; the offer id is the only
/// name it needs.
Future<void> deleteFolderOffer({
  required FolderStore folder,
  required OfferKeys keys,
}) async {
  for (final path in [
    helloPath(keys.offerId),
    answerPath(keys.offerId),
    revealPath(keys.offerId),
    welcomePath(keys.offerId),
  ]) {
    await folder.delete(path);
  }
}

/// Member: writes the sealed [welcome] once, after the person confirmed the
/// digits. A different welcome already there was written by another device.
Future<void> writeFolderWelcome({
  required FolderStore folder,
  required OfferKeys keys,
  required Uint8List welcome,
}) => writeOnceOrSame(folder, welcomePath(keys.offerId), welcome);

/// Member: the digits for its answer, once the new device revealed its
/// nonce, or null while no reveal is there. Throws [IntegrityException] when
/// the reveal does not match the hello's commitment.
Future<String?> memberFolderDigits({
  required FolderStore folder,
  required OfferKeys keys,
  required String app,
  required Hello hello,
  required Uint8List helloBlob,
  required Uint8List answerBlob,
}) async {
  final blob = await _readComplete(folder, revealPath(keys.offerId));
  if (blob == null) return null;
  final nonce = await openReveal(
    keys: keys,
    app: app,
    blob: blob,
    commit: hello.commit,
  );
  return offerDigits(
    keys: keys,
    hello: helloBlob,
    answer: answerBlob,
    nonce: nonce,
  );
}
