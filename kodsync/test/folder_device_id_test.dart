import 'dart:math';
import 'dart:typed_data';

import 'package:kodsync/src/codec.dart';
import 'package:kodsync/src/crypto.dart';
import 'package:kodsync/src/members.dart';
import 'package:test/test.dart';

void main() {
  final random = Random.secure();

  test('an id the app gives a device is valid', () {
    for (var i = 0; i < 50; i++) {
      expect(
        isValidDeviceId(
          b64u(
            Uint8List.fromList(List.generate(16, (_) => random.nextInt(256))),
          ),
        ),
        isTrue,
      );
    }
  });

  test('ids that would be unsafe as folder names are refused', () {
    for (final bad in [
      '',
      'BOB',
      'x y',
      '../../../../etc/passwd',
      'a' * 21,
      'a' * 23,
      'AAAAAAAAAAAAAAAAAAAAAB', // a non-canonical trailing character
      'AAAAAAAAAAAAAAAAAAAA/A',
      'AAAAAAAAAAAAAAAAAAAA=A',
    ]) {
      expect(isValidDeviceId(bad), isFalse, reason: bad);
    }
  });

  test('a descriptor with a bad id does not parse', () {
    final good = b64u(Uint8List(16));
    Map<String, Object?> json(String id) => {
      'id': id,
      'signPub': b64u(Uint8List(kSignPubBytes)..[0] = 1),
      'boxPub': b64u(Uint8List(kKemPubBytes)..[0] = 1),
      'name': 'n',
      'platform': 'p',
      'client': 'c',
      'library': 'l',
      'protocols': [1, 1],
    };
    expect(DeviceDescriptor.fromJson(json(good)).id, good);
    expect(
      () => DeviceDescriptor.fromJson(json('x/../../y')),
      throwsFormatException,
    );
  });
}
