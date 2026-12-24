import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'adapter.dart';
import 'api.dart';
import 'cms.dart';
import 'codec.dart';
import 'crypto.dart';
import 'errors.dart';
import 'folder_store.dart' show RouteUnavailableException;

/// Plaintext bytes per chunk. Every chunk is padded to this size, the last
/// one included, so the server learns the chunk count and nothing else.
const int kBlobChunkBytes = 4 * 1024 * 1024;

/// What the server holds per chunk: the padded plaintext plus the P3 overhead.
/// The server accepts up to 4 MiB + 4096 bytes per chunk.
const int kBlobSealedBytes = kBlobChunkBytes + kSymOverhead;

/// The most chunks a blob has: 4 GiB.
const int kBlobMaxChunks = 1024;

/// A file stored as sealed chunks. It travels inside a record's sealed body,
/// so the server never sees [key], [length] or [sha512].
class BlobRef {
  BlobRef({
    required this.id,
    required this.key,
    required this.length,
    required this.chunks,
    required this.sha512,
  }) {
    if (id.length != 22 ||
        _canonicalRef(id).length != 16 ||
        key.length != kKeyBytes ||
        sha512.length != 64) {
      throw const IntegrityException('malformed blob reference');
    }
    // Checked before [dataChunks], whose sum overflows for a length near the
    // top of the int range.
    if (chunks < 1 ||
        chunks > kBlobMaxChunks ||
        length < 0 ||
        length > kBlobMaxChunks * kBlobChunkBytes) {
      throw const IntegrityException('malformed blob reference');
    }
    // A reader walks [chunks], so a count beyond the file's size class would
    // make it fetch padding it never needs. Normal and high are the only two.
    final size = dataChunks(length);
    if (chunks != size && chunks != blobChunkCount(length, Sensitivity.high)) {
      throw const IntegrityException('malformed blob reference');
    }
  }

  factory BlobRef.fromJson(Json j) => BlobRef(
    id: _field<String>(j, 'id'),
    key: _canonicalRef(_field<String>(j, 'key')),
    length: _field<int>(j, 'length'),
    chunks: _field<int>(j, 'chunks'),
    sha512: _canonicalRef(_field<String>(j, 'sha512')),
  );

  /// The random 16 bytes, base64url.
  final String id;
  final Uint8List key;
  final int length;

  /// Stored chunks, padding included.
  final int chunks;
  final Uint8List sha512;

  Json toJson() => {
    'id': id,
    'key': b64u(key),
    'length': length,
    'chunks': chunks,
    'sha512': b64u(sha512),
  };
}

/// Decodes a reference's base64url field. Any spelling [unb64u] refuses is a
/// malformed reference, not a codec error.
Uint8List _canonicalRef(String text) {
  try {
    return unb64u(text);
  } on FormatException {
    throw const IntegrityException('malformed blob reference');
  }
}

/// A field of a blob reference's JSON, which a sealed record may carry in any
/// shape. A wrong type is a malformed reference, not a type error.
T _field<T>(Json j, String name) {
  final v = j[name];
  if (v is T) return v;
  throw const IntegrityException('malformed blob reference');
}

/// Chunks a [length]-byte file needs. An empty file needs one.
int dataChunks(int length) =>
    max(1, (length + kBlobChunkBytes - 1) ~/ kBlobChunkBytes);

/// Chunks stored for a file. `high` rounds up to a power of two with padding
/// chunks, so the count reveals only a coarse size class.
int blobChunkCount(int length, Sensitivity sensitivity) {
  if (length < 0 || dataChunks(length) > kBlobMaxChunks) {
    throw ArgumentError.value(length, 'length', 'a blob is at most 4 GiB');
  }
  var n = dataChunks(length);
  if (sensitivity == Sensitivity.high) {
    var p = 1;
    while (p < n) {
      p <<= 1;
    }
    n = p;
  }
  return n;
}

const String _chunkLabel = 'blob-chunk';

/// The context one chunk is sealed under. Binding the app, pool, blob id,
/// index and count keeps a chunk from being moved, reordered or truncated
/// unseen.
Uint8List _chunkContext({
  required String app,
  required String poolId,
  required String blobId,
  required int index,
  required int count,
}) => cat([lpStr(app), lpStr(poolId), unb64u(blobId), u32(index), u32(count)]);

/// Seals one chunk of [data] (at most [kBlobChunkBytes]), padded to full size.
Future<Uint8List> sealBlobChunk({
  required Uint8List blobKey,
  required String app,
  required String poolId,
  required String blobId,
  required int index,
  required int count,
  required Uint8List data,
  required Random random,
}) async {
  final plain = Uint8List(kBlobChunkBytes)..setRange(0, data.length, data);
  return sealSym(
    key: blobKey,
    label: _chunkLabel,
    context: _chunkContext(
      app: app,
      poolId: poolId,
      blobId: blobId,
      index: index,
      count: count,
    ),
    plain: plain,
    random: random,
  );
}

/// Opens one stored chunk and returns its bytes, padding included. Throws
/// [IntegrityException] for a wrong size, a wrong index or count, or a tag
/// that does not verify.
Future<Uint8List> openBlobChunk({
  required BlobRef ref,
  required String app,
  required String poolId,
  required int index,
  required Uint8List sealed,
}) async {
  if (sealed.length != kBlobSealedBytes) {
    throw const IntegrityException('blob chunk has the wrong size');
  }
  return openSym(
    key: ref.key,
    label: _chunkLabel,
    context: _chunkContext(
      app: app,
      poolId: poolId,
      blobId: ref.id,
      index: index,
      count: ref.chunks,
    ),
    sealed: sealed,
  );
}

/// Whether a failed upload request is worth sending again: the connection
/// dropped, the server failed, or it asked us to slow down.
bool isRetryable(Object error) =>
    error is http.ClientException ||
    error is RouteUnavailableException ||
    (error is SyncApiException &&
        (error.status >= 500 ||
            error.code == 'server_busy' ||
            error.code == 'rate_limited'));

/// The bytes of chunk [index] in a file of [length] bytes.
int chunkLength(int index, int length) {
  final start = index * kBlobChunkBytes;
  return min(kBlobChunkBytes, length - start);
}
