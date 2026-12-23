import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

void main() {
  test('a server route in a record or welcome is https with no path', () {
    expect(
      PoolRoute.fromJson({'kind': 'server', 'origin': 'https://sync.test'}),
      PoolRoute.server(Uri.parse('https://sync.test')),
    );
    for (final origin in [
      'http://127.0.0.1:8080',
      'http://sync.test',
      'https://sync.test/under/a/path',
      'https://[::1',
      42,
      null,
    ]) {
      expect(
        () => PoolRoute.fromJson({'kind': 'server', 'origin': origin}),
        throwsFormatException,
        reason: '$origin',
      );
    }
  });
}
