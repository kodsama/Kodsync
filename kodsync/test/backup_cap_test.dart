import 'package:kodsync/src/adapter.dart' show Sensitivity;
import 'package:kodsync/src/backup.dart';
import 'package:kodsync/src/padding.dart';
import 'package:test/test.dart';

void main() {
  test(
    'the sealed limit leaves room for the padded frame of the largest body',
    () {
      const largestBody = 256 * 1024 * 1024;
      final frame = bucketLength(5 + largestBody, Sensitivity.normal);
      expect(kMaxBackupSealed, greaterThan(frame + 64 * 1024));
    },
  );
}
