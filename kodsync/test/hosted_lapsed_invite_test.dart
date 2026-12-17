import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_pairing.dart' show kInviteWindow;
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/folder_group.dart' show heldEpochs;
import 'support/scenarios.dart';
import 'support/admit.dart';

/// Wall time moved forward by the test. The fake server reads wall time with
/// the same offset, so the devices and the server agree on when an invite lapsed.
class _Clock {
  Duration _offset = Duration.zero;
  DateTime call() => DateTime.now().toUtc().add(_offset);
  void advance(Duration by) => _offset += by;
}

/// Admits [name] to the pool [owner] leads. [accept] false leaves the joiner
/// without its welcome, as a joiner that typed the wrong digits or closed.
Future<({TestDevice device, OfferApproval approval, JoinOffer offer})> _offer(
  Env env,
  TestDevice owner,
  String name,
  _Clock time,
) async {
  final device = await TestDevice.create(env, name, clock: time.call);
  final offer = await device.sync.openOffer(adapter: device.adapter);
  final approval = await owner.sync.approveOffer(
    await owner.sync.readOffer(offer.qrText),
  );
  return (device: device, approval: approval, offer: offer);
}

Future<TestDevice> _join(
  Env env,
  TestDevice owner,
  String name,
  _Clock time,
) async {
  final o = await _offer(env, owner, name, time);
  final (incoming, _) = await admitOffer(
    owner.sync,
    o.approval,
    o.device.sync,
    o.offer,
  );
  await o.device.sync.acceptWelcome(
    incoming!,
    digits: incoming.digits,
    adapter: o.device.adapter,
  );
  return o.device;
}

void main() {
  late FakeServer server;
  late Env env;
  late _Clock time;
  late TestDevice owner;

  setUp(() async {
    server = FakeServer();
    env = Env(Uri.parse('https://sync.test'), server.client);
    time = _Clock();
    owner = await TestDevice.create(env, 'O', clock: time.call);
    await owner.sync.createPool();
  });

  void passTime(Duration by) {
    time.advance(by);
    server.advanceClock(by);
    server.sweepInvites();
  }

  test('an invite the server expires is removed by the owner and the epoch rotates', () async {
    final member = await _join(env, owner, 'M', time);
    // J is admitted but never accepts its welcome.
    final j = await _offer(env, owner, 'J', time);
    await admitOffer(owner.sync, j.approval, j.device.sync, j.offer);

    passTime(kInviteWindow + const Duration(seconds: 1));

    await owner.sync.sync(owner.adapter);
    expect((await owner.sync.status()).currentEpoch, 2);

    await member.sync.sync(member.adapter);
    await owner.sync.sync(owner.adapter);
    await member.sync.sync(member.adapter);
    expect(await heldEpochs(member.secrets, 'notes'), {2});
  });

  test('a device that signed a chain entry is kept when the server drops it, and the owner warns', () async {
    final member = await _join(env, owner, 'M', time);
    await member.sync.rotateDeviceKeys();
    await owner.sync.sync(owner.adapter);
    final poolId = (await owner.sync.status()).poolId;
    final epochBefore = (await owner.sync.status()).currentEpoch;
    server.pools[poolId]!.devices.remove(member.sync.device.id);

    passTime(kInviteWindow + const Duration(minutes: 1));
    final report = await owner.sync.sync(owner.adapter);

    expect(report.serverWarnings, contains('unlistedDevice'));
    expect((await owner.sync.status()).currentEpoch, epochBefore);
  });

  test('a device that accepted its welcome and went offline is kept past the window', () async {
    await _join(env, owner, 'J', time);
    final epochBefore = (await owner.sync.status()).currentEpoch;

    passTime(kInviteWindow + const Duration(minutes: 1));
    final report = await owner.sync.sync(owner.adapter);

    expect(report.serverWarnings, isNot(contains('unlistedDevice')));
    expect((await owner.sync.status()).currentEpoch, epochBefore);
  });

  test('a device that joined is never removed by the rule', () async {
    final joined = await _join(env, owner, 'J', time);
    passTime(kInviteWindow + const Duration(minutes: 1));

    await owner.sync.sync(owner.adapter);

    expect((await owner.sync.status()).currentEpoch, 1);
    await joined.sync.sync(joined.adapter);
    expect(await joined.sync.status(), isNotNull);
  });

  test('a join proven just before the window is kept', () async {
    final o = await _offer(env, owner, 'J', time);
    final (incoming, _) = await admitOffer(
      owner.sync,
      o.approval,
      o.device.sync,
      o.offer,
    );
    // The fake server's clock is real time plus the skew, so a loaded machine
    // spends real seconds between these calls; 30 s keeps the join inside.
    passTime(kInviteWindow - const Duration(seconds: 30));
    await o.device.sync.acceptWelcome(
      incoming!,
      digits: incoming.digits,
      adapter: o.device.adapter,
    );
    passTime(const Duration(seconds: 31));

    await owner.sync.sync(owner.adapter);

    expect((await owner.sync.status()).currentEpoch, 1);
  });
}
