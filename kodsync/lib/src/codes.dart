import 'dart:math';
import 'dart:typed_data';

import 'bip39_english.dart';
import 'codec.dart';
import 'config.dart';
import 'crypto.dart';
import 'errors.dart';

const String kCrockford = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const int kPoolIdLength = 16;

/// The offer secret, carried in the QR code only.
const int kOfferSecretBytes = 32;

/// The recovery words: 32 bytes of entropy and 8 checksum bits.
const int kRecoveryEntropyBytes = 32;
const int kRecoveryWords = 24;

String _randomSymbols(Random random, int n) =>
    [for (var i = 0; i < n; i++) kCrockford[random.nextInt(kCrockford.length)]]
        .join();

/// Uppercase, no dashes or spaces, `O` as 0, `I` and `L` as 1. Null when a
/// character is outside the alphabet (`U` included) or the length is wrong.
String? normalizeCrockford(String raw, int length) {
  final cleaned = raw
      .toUpperCase()
      .replaceAll(RegExp(r'[\s-]'), '')
      .replaceAll('O', '0')
      .replaceAll(RegExp('[IL]'), '1');
  if (cleaned.length != length) return null;
  for (final c in cleaned.split('')) {
    if (!kCrockford.contains(c)) return null;
  }
  return cleaned;
}

String _group(String s, int size) =>
    [for (var i = 0; i < s.length; i += size) s.substring(i, i + size)]
        .join('-');

/// A random pool id: 16 Crockford symbols, no dashes.
String newPoolId(Random random) => _randomSymbols(random, kPoolIdLength);

/// `XXXX-XXXX-XXXX-XXXX`.
String formatPoolId(String poolId) => _group(poolId, 4);

/// The pool id in its stored form from what a person typed, or null when it
/// is not a valid id. Accepts lower case, dashes, spaces, and `O`, `I`, `L`
/// for the digits they resemble.
String? normalizePoolId(String raw) => normalizeCrockford(raw, kPoolIdLength);

const String _qrPrefix = 'kodsync:offer?';

/// The most endpoints one offer code names, and the longest one.
const int kQrEndpointsMax = 8;
const int kQrEndpointBytes = 256;

/// SHA-384 of the joiner's ML-DSA-87 certificate key, which a peer offer pins.
const int kQrFingerprintBytes = 48;

/// `kodsync:offer?v=3&app=<app>&s=<b64u secret>[&f=<b64u fingerprint>][&server=<origin>][&e=<host:port>]...`.
/// Each `e` is an address a new device listens on for a peer offer; a peer
/// offer also names `f`, and only a peer offer does.
String buildQrText({
  required String app,
  required Uint8List secret,
  Uri? server,
  Uri? defaultServer,
  List<String> endpoints = const [],
  Uint8List? fingerprint,
}) {
  if (secret.length != kOfferSecretBytes) {
    throw ArgumentError.value(secret.length, 'secret', 'must be 32 bytes');
  }
  if ((fingerprint == null) != endpoints.isEmpty) {
    throw ArgumentError(
      'a fingerprint goes with endpoints, and only with them',
    );
  }
  if (fingerprint != null && fingerprint.length != kQrFingerprintBytes) {
    throw ArgumentError.value(
      fingerprint.length,
      'fingerprint',
      'must be 48 bytes',
    );
  }
  final b = StringBuffer('${_qrPrefix}v=3&app=$app&s=${b64u(secret)}');
  if (fingerprint != null) b.write('&f=${b64u(fingerprint)}');
  if (server != null &&
      (defaultServer == null || originOf(server) != originOf(defaultServer))) {
    b.write('&server=${Uri.encodeQueryComponent(originOf(server))}');
  }
  for (final e in endpoints) {
    b.write('&e=${Uri.encodeQueryComponent(e)}');
  }
  return b.toString();
}

/// The fields of an offer QR text.
class ParsedQr {
  const ParsedQr({
    required this.app,
    required this.secret,
    this.server,
    this.endpoints = const [],
    this.fingerprint,
  });

  /// The app the offer is for.
  final String app;

  /// The 32-byte offer secret.
  final Uint8List secret;

  /// The offer's server when it differs from the app's default; null
  /// otherwise.
  final Uri? server;

  /// The `host:port` addresses the new device listens on. Empty when it
  /// listens nowhere.
  final List<String> endpoints;

  /// The joiner's certificate fingerprint a direct session pins; null when the
  /// code names no address.
  final Uint8List? fingerprint;
}

/// What an offer's QR text says, read with no network call and without its
/// secret, so an app can explain a code it cannot use before it starts a join.
class OfferCode {
  const OfferCode._({
    required this.app,
    required this.server,
    required this.direct,
  });

  /// Reads [text]. Throws [InvalidCodeException], whose `code` names the
  /// reason, for text that is not an offer for [expectedApp].
  factory OfferCode.parse(String text, {required String expectedApp}) {
    final qr = parseQrText(text, expectedApp: expectedApp);
    return OfferCode._(
      app: qr.app,
      server: qr.server,
      direct: qr.endpoints.isNotEmpty,
    );
  }

  /// The app the offer is for.
  final String app;

  /// The server the offer names, or null when it uses the app's default.
  /// Compare it with `SyncConfig.server` to tell a code for another server.
  final Uri? server;

  /// True when the code names addresses of the new device, which a member
  /// dials directly. A code without them reaches only a pool with a server
  /// route, or a folder route the new device wrote to.
  final bool direct;
}

/// Throws [InvalidCodeException] for other apps, other versions or any
/// malformed text.
ParsedQr parseQrText(String text, {required String expectedApp}) {
  final trimmed = text.trim();
  if (!trimmed.startsWith(_qrPrefix)) {
    throw const InvalidCodeException('Not a Kodsync code.', 'not_a_code');
  }
  final query = trimmed.substring(_qrPrefix.length);
  final Map<String, String> q;
  final Map<String, List<String>> queries;
  try {
    q = Uri.splitQueryString(query);
    queries = Uri(query: query).queryParametersAll;
  } on Object {
    throw const InvalidCodeException('Malformed code.');
  }
  // Every key but `e`, which repeats by design, appears once: a reader that
  // keeps the first and one that keeps the last must not read different codes.
  for (final entry in queries.entries) {
    if (entry.key != 'e' && entry.value.length > 1) {
      throw const InvalidCodeException('Malformed code.');
    }
  }
  if (q['v'] != '3') {
    throw const InvalidCodeException(
      'Unsupported version.',
      'unsupported_version',
    );
  }
  if (q['app'] != expectedApp) {
    throw const InvalidCodeException(
      'The code is for another app.',
      'other_app',
    );
  }
  final Uint8List secret;
  try {
    secret = unb64u(q['s'] ?? '');
  } on FormatException {
    throw const InvalidCodeException('Malformed code.');
  }
  if (secret.length != kOfferSecretBytes) {
    throw const InvalidCodeException('Malformed code.');
  }
  final Uint8List? fingerprint;
  final f = q['f'];
  if (f == null) {
    fingerprint = null;
  } else {
    try {
      fingerprint = unb64u(f);
    } on FormatException {
      throw const InvalidCodeException('Malformed code.');
    }
    if (fingerprint.length != kQrFingerprintBytes) {
      throw const InvalidCodeException('Malformed code.');
    }
  }
  final endpoints = <String>[];
  for (final e in queries['e'] ?? const <String>[]) {
    final colon = e.lastIndexOf(':');
    final port = colon < 1 ? null : int.tryParse(e.substring(colon + 1));
    if (port == null ||
        port < 1 ||
        port > 65535 ||
        e.length > kQrEndpointBytes ||
        endpoints.length >= kQrEndpointsMax) {
      throw const InvalidCodeException('Malformed address.');
    }
    endpoints.add(e);
  }
  if ((fingerprint == null) != endpoints.isEmpty) {
    throw const InvalidCodeException('Malformed code.');
  }
  Uri? server;
  final s = q['server'];
  if (s != null) {
    server = Uri.tryParse(s);
    if (server == null) throw const InvalidCodeException('Malformed server.');
    try {
      checkServer(server);
    } on ArgumentError {
      throw const InvalidCodeException(
        'The server is not allowed.',
        'server_not_allowed',
      );
    }
  }
  return ParsedQr(
    app: expectedApp,
    secret: secret,
    server: server,
    endpoints: endpoints,
    fingerprint: fingerprint,
  );
}

const int _wordBits = 11;

/// 32 bytes of entropy as 24 BIP39 words. The checksum is an 8-bit typo check,
/// not a security function: the words carry the entropy, and the standard
/// BIP39 encoding is kept on purpose so other tools read the same words.
Future<List<String>> encodeBip39(Uint8List entropy) async {
  if (entropy.length != kRecoveryEntropyBytes) {
    throw ArgumentError.value(entropy.length, 'entropy', 'must be 32 bytes');
  }
  final checksum = (await sha256(entropy))[0];
  final bits = <int>[
    for (final byte in entropy)
      for (var i = 7; i >= 0; i--) (byte >> i) & 1,
    for (var i = 7; i >= 0; i--) (checksum >> i) & 1,
  ];
  return [
    for (var s = 0; s < bits.length; s += _wordBits)
      kBip39English[bits
          .sublist(s, s + _wordBits)
          .fold<int>(0, (a, b) => (a << 1) | b)],
  ];
}

/// Any case and spacing. Throws [FormatException] for a wrong word count, an
/// unknown word or a checksum mismatch.
Future<Uint8List> decodeBip39(String words) async {
  final list = words
      .trim()
      .toLowerCase()
      .split(RegExp(r'\s+'))
      .where((w) => w.isNotEmpty)
      .toList();
  if (list.length != kRecoveryWords) {
    throw const FormatException('Need 24 words.');
  }
  final bits = <int>[];
  for (final w in list) {
    final index = kBip39English.indexOf(w);
    // The word itself stays out of the message: errors can reach a log.
    if (index < 0) throw const FormatException('Not a recovery word.');
    for (var i = _wordBits - 1; i >= 0; i--) {
      bits.add((index >> i) & 1);
    }
  }
  final entropy = Uint8List(kRecoveryEntropyBytes);
  for (var i = 0; i < kRecoveryEntropyBytes; i++) {
    entropy[i] = bits
        .sublist(i * 8, i * 8 + 8)
        .fold<int>(0, (a, b) => a * 2 + b);
  }
  final checksum = bits
      .sublist(kRecoveryEntropyBytes * 8)
      .fold<int>(0, (a, b) => a * 2 + b);
  if ((await sha256(entropy))[0] != checksum) {
    throw const FormatException('The words do not match (bad checksum).');
  }
  return entropy;
}

/// Two words from the 3 bytes of `derive(PK_1, "keyword", ...)`.
String keywordFromBits(Uint8List k) {
  if (k.length != 3) throw ArgumentError.value(k.length, 'k', 'must be 3');
  final first = (k[0] << 3) | (k[1] >> 5);
  final second = ((k[1] & 0x1f) << 6) | (k[2] >> 2);
  return '${kBip39English[first]} ${kBip39English[second]}';
}
