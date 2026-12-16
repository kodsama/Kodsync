// What the pairing views show of the hello and welcome behind them.
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/members.dart';
import 'package:kodsync/src/offers.dart';
import 'package:kodsync/src/wrap.dart';
import 'package:kodsync/src/api.dart';
import 'package:test/test.dart';

void main() {
  test('an incoming welcome shows the pool and who invited', () {
    final view = IncomingWelcome(
      welcome: Welcome(
        app: 'notes',
        server: '',
        poolId: 'ABCDEFGH23456789',
        protocol: 1,
        keyword: 'amber butterfly',
        currentEpoch: 1,
        epochs: {
          1: EpochKey(
            epoch: 1,
            key: Uint8List(64),
            auth: Uint8List(64),
            naming: Uint8List(64),
          ),
        },
        chainSeq: 1,
        chainHash: Uint8List(64),
        deviceId: 'newdevice000000000000A',
        invitedById: 'inviter',
        invitedByName: 'Alex',
        invitedAtMs: 1234,
      ),
      server: null,
      replacesPoolKeyword: null,
      compatibility: Compatibility.ok,
      digits: '123 456',
    );
    expect(view.poolId, 'ABCDEFGH23456789');
    expect(view.invitedAtMs, 1234);
    expect(view.protocol, 1);
  });

  test('an offer preview shows the device that asked', () async {
    final preview = OfferPreview(
      hello: Hello(
        app: 'notes',
        device: DeviceDescriptor(
          id: 'newdevice000000000000A',
          signPub: Uint8List(kSignPubBytes),
          boxPub: Uint8List(kKemPubBytes),
          name: 'Pixel',
          platform: 'android',
          client: 'notes/1.0.0',
          library: '2.3.4',
          protocolMin: 1,
          protocolMax: 1,
        ),
        ephPub: Uint8List(kKemPubBytes),
        poolId: null,
        poolKeyword: null,
        hasData: false,
        createdAtMs: 1,
        commit: Uint8List(kHashBytes),
      ),
      helloBlob: Uint8List(1),
      keys: await OfferKeys.fromSecret('notes', Uint8List(32)),
      offerServer: null,
      folder: true,
      currentPoolKeyword: null,
      currentPoolIsThisPool: false,
      compatibility: Compatibility.ok,
    );
    expect(preview.client, 'notes/1.0.0');
    expect(preview.library, '2.3.4');
  });

  test('a welcome poll is ready only once it carries a welcome', () {
    expect(const WelcomePoll.waiting(expiresAt: 1).welcome, isNull);
    final ready = WelcomePoll.ready(
      poolId: 'p',
      welcome: Uint8List(1),
      inviteExpiresAt: 2,
    );
    expect(ready.welcome, isNotNull);
  });
}
