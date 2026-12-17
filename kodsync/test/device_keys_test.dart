import 'dart:convert';

import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

void main() {
  group('device keys are drawn from the RBG and stored as seeds', () {
    late FakeServer server;
    late Env env;

    setUp(() {
      server = FakeServer();
      env = Env(Uri.parse('https://sync.test'), server.client);
    });

    Future<Map<String, Object?>> stored(TestDevice d) async {
      final raw = await d.secrets.read('kodsync.notes.device');
      return jsonDecode(utf8.decode(raw!)) as Map<String, Object?>;
    }

    test('the device identity is the key of the stored seeds', () async {
      final a = await TestDevice.create(env, 'A');
      final json = await stored(a);
      final signSeed = unb64u(json['signSeed']! as String);
      final kemSeed = unb64u(json['kemSeed']! as String);

      expect(signSeed, hasLength(kSignSeedBytes));
      expect(kemSeed, hasLength(kKemSeedBytes));
      expect(SignKey.fromSeed(signSeed).publicKey, a.sync.device.signPub);
      expect(KemKey.fromSeed(kemSeed).publicKey, a.sync.device.boxPub);
      expect(json.containsKey('suite'), isFalse);
      expect(json.containsKey('boxSeed'), isFalse);
    });

    test('two devices draw different seeds', () async {
      final a = await TestDevice.create(env, 'A');
      final b = await TestDevice.create(env, 'B');
      final ja = await stored(a);
      final jb = await stored(b);
      expect(ja['signSeed'], isNot(jb['signSeed']));
      expect(ja['kemSeed'], isNot(jb['kemSeed']));
    });

    test('a restart keeps the identity from the stored seeds alone', () async {
      final a = await TestDevice.create(env, 'A');
      final id = a.sync.device.id;
      final signPub = a.sync.device.signPub;
      final again = await a.restart(env);
      expect(again.sync.device.id, id);
      expect(again.sync.device.signPub, signPub);
    });
  });
}
