import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'adapter.dart';
import 'cms.dart';
import 'codec.dart';
import 'codes.dart';
import 'crypto.dart';
import 'errors.dart';
import 'padding.dart';

const int _maxBackupInflated = 256 * 1024 * 1024;

/// The most sealed bytes one backup may hold. It is the padded frame of the
/// largest body, which an incompressible body of [_maxBackupInflated] bytes
/// fills, plus room for the seal. Seal refuses above it, and open reads with
/// it, so a backup that seals opens.
final int kMaxBackupSealed =
    bucketLength(5 + _maxBackupInflated, Sensitivity.normal) + 1024 * 1024;
const int _maxHeaderBytes = 64 * 1024;

/// The prefix is the context of the seal, and a context is length-prefixed
/// with 16 bits.
const int _maxPrefixBytes = 0xffff;
const int _containerVersion = kProtocolVersion;
const String _label = 'backup';
final Uint8List _magic = Uint8List.fromList(utf8.encode('KSBK'));

/// The secret behind a backup: 24 words made for it, or a 64 byte key the app
/// already holds. The words' 256 bits are the key itself: they are random, so
/// no stretching is needed.
class BackupKey {
  BackupKey._(this._entropy, this._bytes, this.words);

  final Uint8List? _entropy;
  final Uint8List? _bytes;

  /// 24 words for a key made from words; null for a key made from bytes.
  final String? words;

  /// 24 fresh words; show them once. [random] is for tests only.
  static Future<BackupKey> generate({@visibleForTesting Random? random}) async {
    final entropy = randomBytes(
      random ?? const OpenSslRandom(),
      kRecoveryEntropyBytes,
    );
    return BackupKey._(entropy, null, (await encodeBip39(entropy)).join(' '));
  }

  /// Throws [FormatException] for a wrong count, unknown word or bad checksum.
  static Future<BackupKey> fromWords(String words) async {
    final entropy = await decodeBip39(words);
    return BackupKey._(entropy, null, (await encodeBip39(entropy)).join(' '));
  }

  static BackupKey fromBytes(Uint8List key) {
    if (key.length != kKeyBytes) {
      throw ArgumentError.value(key.length, 'key', 'must be 64 bytes');
    }
    return BackupKey._(null, Uint8List.fromList(key), null);
  }

  bool _disposed = false;

  /// The symmetric key the container seals under.
  Uint8List get material {
    if (_disposed) throw StateError('the backup key was disposed');
    return _entropy ?? _bytes!;
  }

  /// Wipes the key bytes from memory. The [words] string stays: Dart strings
  /// cannot be wiped, so the app drops its own copy of the words when it is
  /// done with them.
  void dispose() {
    final entropy = _entropy;
    if (entropy != null) entropy.fillRange(0, entropy.length, 0);
    final bytes = _bytes;
    if (bytes != null) bytes.fillRange(0, bytes.length, 0);
    _disposed = true;
  }
}

class BackupHeader {
  const BackupHeader({
    required this.protocol,
    required this.library,
    required this.app,
    required this.client,
    required this.schema,
    required this.createdAtMs,
    required this.device,
    this.poolId,
    this.poolKeyword,
    this.format = _containerVersion,
  });

  factory BackupHeader.fromJson(Map<String, Object?> j) {
    final pool = j['pool'] as Map<String, Object?>?;
    return BackupHeader(
      format: j['format']! as int,
      protocol: j['protocol']! as int,
      library: j['library']! as String,
      app: j['app']! as String,
      client: j['client']! as String,
      schema: j['schema']! as int,
      createdAtMs: j['createdAtMs']! as int,
      poolId: pool?['id'] as String?,
      poolKeyword: pool?['keyword'] as String?,
      device: j['device']! as String,
    );
  }

  final int format;
  final int protocol;
  final String library;
  final String app;
  final String client;
  final int schema;
  final int createdAtMs;
  final String? poolId;
  final String? poolKeyword;
  final String device;

  Map<String, Object?> toJson() => {
    'format': format,
    'protocol': protocol,
    'library': library,
    'app': app,
    'client': client,
    'schema': schema,
    'createdAtMs': createdAtMs,
    'pool': poolId == null ? null : {'id': poolId, 'keyword': poolKeyword},
    'device': device,
  };
}

abstract final class SyncBackup {
  static Future<Uint8List> seal({
    required Uint8List body,
    required BackupKey key,
    required BackupHeader header,
    @visibleForTesting Random? random,
  }) async {
    // Open refuses an inflated body past this cap, so a compressible body
    // that passes seal would be a backup that cannot be restored.
    if (body.length > _maxBackupInflated) {
      throw ArgumentError.value(body.length, 'body', 'backup too large');
    }
    final headerBytes = utf8.encode(jsonEncode(header.toJson()));
    final deflated = deflateRaw(body);
    final compress = deflated.length < body.length;
    final plain = framePadded(
      cat([u8(compress ? 1 : 0), compress ? deflated : body]),
      Sensitivity.normal,
    );
    final prefix = cat([
      _magic,
      u8(_containerVersion),
      u32(headerBytes.length),
      headerBytes,
    ]);
    if (prefix.length > _maxPrefixBytes) {
      throw ArgumentError.value(prefix.length, 'header', 'too long');
    }
    final sealed = await sealSym(
      key: key.material,
      label: _label,
      context: prefix,
      plain: plain,
      random: random ?? const OpenSslRandom(),
    );
    // Unreachable: the body bound above keeps every sealed backup under the cap.
    // coverage:ignore-start
    if (sealed.length > kMaxBackupSealed) {
      throw ArgumentError.value(body.length, 'body', 'backup too large');
    }
    // coverage:ignore-end
    return cat([prefix, sealed]);
  }

  /// Reads the header without a key. Throws [FormatException] when [bytes]
  /// is not a backup.
  static BackupHeader readHeader(Uint8List bytes) => _split(bytes).header;

  /// Throws [IntegrityException] for a wrong key or a changed byte.
  static Future<Uint8List> open(Uint8List bytes, BackupKey key) async {
    final parts = _splitForOpen(bytes);
    final opened = await openSym(
      key: key.material,
      label: _label,
      context: parts.prefix,
      sealed: parts.sealed,
      maxLength: kMaxBackupSealed,
    );
    // The AEAD has passed, so a bad frame is a fault in the sealed data.
    final Uint8List framed;
    try {
      framed = unframePadded(opened);
    } on FormatException catch (e) {
      throw IntegrityException('malformed backup frame: ${e.message}');
    }
    if (framed.isEmpty) throw const IntegrityException('empty backup');
    final body = Uint8List.sublistView(framed, 1);
    final flags = framed[0];
    if (flags & ~1 != 0) throw const IntegrityException('unknown backup flags');
    return flags & 1 == 1 ? inflateRaw(body, cap: _maxBackupInflated) : body;
  }

  /// [_split] for open: a header that is not a backup is an integrity fault.
  static ({BackupHeader header, Uint8List prefix, Uint8List sealed})
  _splitForOpen(Uint8List bytes) {
    try {
      return _split(bytes);
    } on FormatException catch (e) {
      throw IntegrityException('malformed backup: ${e.message}');
    }
  }

  static ({BackupHeader header, Uint8List prefix, Uint8List sealed}) _split(
    Uint8List bytes,
  ) {
    try {
      final r = ByteReader(bytes);
      if (!constantTimeEquals(r.take(4), _magic)) {
        throw const FormatException('not a Kodsync backup');
      }
      final container = r.readU8();
      if (container != _containerVersion) {
        throw FormatException('unsupported container version $container');
      }
      final length = r.readU32();
      if (length > _maxHeaderBytes) {
        throw const FormatException('header too big');
      }
      final headerBytes = r.take(length);
      final header = BackupHeader.fromJson(
        jsonDecode(utf8.decode(headerBytes)) as Map<String, Object?>,
      );
      if (header.format != _containerVersion) {
        throw FormatException('unsupported backup format ${header.format}');
      }
      final prefixLength = bytes.length - r.remaining;
      if (prefixLength > _maxPrefixBytes) {
        throw const FormatException('header too long');
      }
      return (
        header: header,
        prefix: Uint8List.sublistView(bytes, 0, prefixLength),
        sealed: r.rest(),
      );
    } on TypeError {
      throw const FormatException('malformed backup header');
    }
  }
}
