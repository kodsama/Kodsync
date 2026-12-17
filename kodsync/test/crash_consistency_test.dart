import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/testing.dart';
import 'package:test/test.dart';

import 'support/scenarios.dart';

class _Crash implements Exception {
  const _Crash();
}

/// A store that dies at a chosen write, either before the write lands or just
/// after it. Reads and deletes always work, as after a restart.
class CrashingSecrets implements SecretStore {
  final MemorySecretStore _inner = MemorySecretStore();
  int _writes = 0;
  int? _crashAt;
  bool _after = false;

  /// Writes seen since the last [arm].
  int get writes => _writes;

  /// Whether the armed write died. The library may swallow the throw (a kit
  /// upload failure is caught), so the test reads this, not the exception.
  bool fired = false;

  /// Dies at the [n]th write from now, before it lands, or after it when
  /// [after] is set.
  void arm(int n, {required bool after}) {
    _writes = 0;
    fired = false;
    _crashAt = n;
    _after = after;
  }

  void disarm() => _crashAt = null;

  @override
  Future<Uint8List?> read(String key) => _inner.read(key);

  @override
  Future<void> delete(String key) => _inner.delete(key);

  @override
  Future<void> write(String key, Uint8List value) async {
    _writes++;
    final dies = _writes == _crashAt;
    if (dies) fired = true;
    if (dies && !_after) throw const _Crash();
    await _inner.write(key, value);
    if (dies) throw const _Crash();
  }
}

/// Every crash point is a write the kit replacement makes.
List<int> _crashPoints(int total) => [for (var n = 1; n <= total; n++) n];

/// Runs the replacement once with no crash and returns how many writes it
/// made.
Future<int> _countKitWrites() async {
  final server = FakeServer();
  final env = Env(Uri.parse('https://sync.test'), server.client);
  final secrets = CrashingSecrets();
  final a = await TestDevice.create(env, 'A', secrets: secrets);
  await a.sync.createPool();
  await a.sync.sync(a.adapter);
  secrets.arm(1 << 30, after: false);
  await a.sync.newRecoveryKit();
  await a.sync.confirmRecoveryKit();
  return secrets.writes;
}

void main() {
  group('a replacement recovery kit survives a crash at any write', () {
    test('after a restart one kit the chain accepts is usable', () async {
      final total = await _countKitWrites();
      expect(total, greaterThan(0));
      for (final n in _crashPoints(total)) {
        for (final after in [false, true]) {
          final server = FakeServer();
          final env = Env(Uri.parse('https://sync.test'), server.client);
          final secrets = CrashingSecrets();
          final a = await TestDevice.create(env, 'A', secrets: secrets);
          final oldKit = await a.sync.createPool();
          await a.sync.sync(a.adapter);

          // The words are shown to the person between the two calls, so
          // the app holds them before the server is asked to take them.
          String? newWords;
          secrets.arm(n, after: after);
          try {
            newWords = (await a.sync.newRecoveryKit()).wordsText;
            await a.sync.confirmRecoveryKit();
          } on _Crash {
            // The process dies here; the restart below is the only survivor.
          }
          secrets.disarm();
          expect(
            secrets.fired,
            isTrue,
            reason: 'write $n (after: $after) not hit',
          );

          final again = await a.restart(env);
          final pending = await again.sync.pendingRecoveryKit();
          if (pending != null) {
            await again.sync.confirmRecoveryKit();
            expect(
              await again.sync.checkRecoveryWords(pending.wordsText),
              isTrue,
              reason: 'write $n (after: $after): pending kit not confirmable',
            );
          } else {
            final oldOk = await again.sync.checkRecoveryWords(oldKit.wordsText);
            final newOk =
                newWords != null &&
                await again.sync.checkRecoveryWords(newWords);
            expect(
              oldOk || newOk,
              isTrue,
              reason: 'write $n (after: $after): no usable kit after restart',
            );
          }
          await again.sync.sync(again.adapter);
        }
      }
    });
  });
}
