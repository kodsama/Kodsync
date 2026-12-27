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

  test(
    'a segment Win32 would trim or open as a device is refused on every OS',
    () {
      // Win32 strips trailing dots and spaces, so `.. ` names the parent directory
      // there, and a colon opens an alternate stream or a drive.
      for (final bad in [
        'wraps/.. /.. /x',
        'wraps/.../x',
        'feeds/dev./0.seg',
        'feeds/dev /0.seg',
        'feeds/dev:stream/0.seg',
        'feeds/C:x/0.seg',
        'feeds/CON/0.seg',
        'feeds/nul.txt/0.seg',
        'feeds/Aux.seg/0.seg',
        'feeds/com1/0.seg',
        'feeds/LPT9.tar.gz/0.seg',
        'feeds/con .txt/0.seg',
        'feeds/com\u00b9/0.seg',
      ]) {
        expect(
          () => checkFolderPath(bad),
          throwsA(isA<KodsyncException>()),
          reason: bad,
        );
      }
    },
  );

  test(
    'a name that only starts with a reserved word is still a plain name',
    () {
      expect(() => checkFolderPath('feeds/console-1/0.seg'), returnsNormally);
      expect(() => checkFolderPath('feeds/nullable/0.seg'), returnsNormally);
      expect(() => checkFolderPath('feeds/dev.1/0.seg'), returnsNormally);
      expect(isSafeEntryName('com10'), isTrue);
      expect(isSafeEntryName('CON'), isFalse);
      expect(isSafeEntryName('dev.'), isFalse);
      expect(isSafeEntryName('dev:1'), isFalse);
    },
  );
}
