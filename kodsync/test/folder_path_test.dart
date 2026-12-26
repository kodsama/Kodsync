import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart';
import 'package:test/test.dart';

void main() {
  test('a path with a control character in one segment is refused', () {
    // Dart cuts a path at NUL, so a name with one would claim the file before it.
    for (final bad in [
      'feeds/dev/0.seg\x00junk',
      'feeds/dev\x0a/0.seg',
      'feeds/dev/0.seg\x7f',
      'feeds/dev/0\\1.seg',
    ]) {
      expect(
        () => checkFolderPath(bad),
        throwsA(isA<KodsyncException>()),
        reason: bad,
      );
    }
  });

  test('a plain folder path is accepted', () {
    expect(() => checkFolderPath('feeds/dev-1/0.seg'), returnsNormally);
  });

  test('a control character is refused in an entry name, as in a path', () {
    expect(isSafeEntryName('dev\x00junk'), isFalse);
    expect(isSafeEntryName('dev-1'), isTrue);
  });
}
