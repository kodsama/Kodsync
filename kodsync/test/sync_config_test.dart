import 'package:kodsync/kodsync.dart';
import 'package:test/test.dart';

SyncConfig _config({
  String appId = 'notes',
  String server = 'https://sync.test',
  String client = 'notes/1.0',
  String platform = 'android',
  String deviceName = 'Pixel',
}) => SyncConfig(
  appId: appId,
  server: Uri.parse(server),
  client: client,
  platform: platform,
  deviceName: deviceName,
);

SyncConfig _configWaiting(Duration requestTimeout) => SyncConfig(
  appId: 'notes',
  server: Uri.parse('https://sync.test'),
  client: 'notes/1.0',
  platform: 'android',
  deviceName: 'Pixel',
  requestTimeout: requestTimeout,
);

void main() {
  test('a valid config constructs', () {
    expect(_config, returnsNormally);
    expect(_config(platform: 'a' * 32, client: 'c' * 64), isA<SyncConfig>());
    expect(_config(deviceName: 'd' * 64), isA<SyncConfig>());
  });

  test('a call waits 15 seconds for the server unless the app says '
      'otherwise', () {
    expect(_config().requestTimeout, const Duration(seconds: 15));
    expect(
      _configWaiting(const Duration(seconds: 5)).requestTimeout,
      const Duration(seconds: 5),
    );
  });

  void refuses(String field, SyncConfig Function() make) {
    expect(
      make,
      throwsA(isA<ArgumentError>().having((e) => e.name, 'name', field)),
    );
  }

  test('each field the server would refuse is refused at construction', () {
    refuses('appId', () => _config(appId: 'Bad App'));
    refuses('server', () => _config(server: 'http://sync.example.com'));
    refuses('server', () => _config(server: 'http://127.0.0.1:8080'));
    refuses('platform', () => _config(platform: 'Android'));
    refuses('platform', () => _config(platform: ''));
    refuses('platform', () => _config(platform: 'a' * 33));
    refuses('client', () => _config(client: ''));
    refuses('client', () => _config(client: 'c' * 65));
    refuses('client', () => _config(client: 'café'));
    refuses('deviceName', () => _config(deviceName: ''));
    refuses('deviceName', () => _config(deviceName: '   '));
    refuses('deviceName', () => _config(deviceName: 'd' * 65));
    refuses('requestTimeout', () => _configWaiting(Duration.zero));
    refuses(
      'requestTimeout',
      () => _configWaiting(const Duration(seconds: -1)),
    );
  });
}
