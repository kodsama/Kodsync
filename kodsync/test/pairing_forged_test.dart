import 'dart:math';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

/// Replaces the hello the server holds for [offer] with one that says [id]
/// and [protocolMax], sealed under the offer's own keys like a real hello.
Future<void> _forgeHello(
  FakeServer server,
  JoinOffer offer,
  Hello original, {
  String? id,
  int? protocolMax,
}) async {
  final d = original.device;
  final hello = Hello(
    app: original.app,
    device: DeviceDescriptor(
      id: id ?? d.id,
      signPub: d.signPub,
      boxPub: d.boxPub,
      name: d.name,
      platform: d.platform,
      client: d.client,
      library: d.library,
      protocolMin: d.protocolMin,
      protocolMax: protocolMax ?? d.protocolMax,
    ),
    ephPub: original.ephPub,
    poolId: original.poolId,
    poolKeyword: original.poolKeyword,
    hasData: original.hasData,
    createdAtMs: original.createdAtMs,
    commit: original.commit,
  );
  final blob = await sealHello(
    keys: offer.keys,
    hello: hello,
    random: Random(7),
  );
  final old = server.offers[offer.offerId]!;
  server.offers[offer.offerId] = FakeOffer(old.app, b64u(blob), old.owner);
}

void main() {
  late FakeServer server;
  late Env env;
  late TestDevice a;

  setUp(() async {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
    a = await TestDevice.create(env, 'A');
    await a.sync.createPool();
  });

  test('a hello claiming a member id with other keys is an impostor', () async {
    final b = await TestDevice.create(env, 'B');
    final offer = await b.sync.openOffer(adapter: b.adapter);
    final genuine = await a.sync.readOffer(offer.qrText);
    await _forgeHello(server, offer, genuine.hello, id: a.sync.device.id);
    final preview = await a.sync.readOffer(offer.qrText);

    await expectLater(
      a.sync.approveOffer(preview),
      throwsA(isA<ImpostorOfferException>()),
    );
    expect(server.offers[offer.offerId]!.welcome, isNull);
  });
}
