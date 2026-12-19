import 'dart:io';
import 'dart:typed_data';

import 'package:kodsync/kodsync.dart';
import 'package:kodsync/src/folder_store.dart' show MemoryFolderStore;
import 'package:kodsync/testing.dart' show MemoryAdapter;
import 'package:test/test.dart';

import 'support/admit.dart';
import 'support/folder_group.dart';

class _Share extends MemoryFolderStore {
  bool down = false;

  void _reach() {
    if (down) throw const SocketException('the share is offline');
  }

  @override
  Future<List<String>> list(String dir) async {
    _reach();
    return super.list(dir);
  }

  @override
  Future<Uint8List?> read(String path) async {
    _reach();
    return super.read(path);
  }

  @override
  Future<bool> writeOnce(String path, Uint8List bytes) async {
    _reach();
    return super.writeOnce(path, bytes);
  }
}

void main() {
  test('a member does not admit a device while a route of the pool cannot be '
      'brought up to date, since that route would never carry the '
      'admission', () async {
    final first = _Share();
    final second = _Share();
    final g = await folderGroup(1, folder: first);
    await g.owner.addRoute(PoolRoute.folder(folderDescriptor(second)));

    final joiner = folderDevice('joiner', 2, folder: first);
    await joiner.open();
    final offer = await joiner.openOffer(adapter: MemoryAdapter());
    final approval = await g.owner.approveOffer(
      await g.owner.readOffer(offer.qrText),
    );
    await revealOffer(g.owner, approval, joiner, offer);

    second.down = true;
    await expectLater(
      g.owner.admitDevice(approval),
      throwsA(isA<SocketException>()),
    );

    second.down = false;
    await g.owner.admitDevice(approval);
    expect(await joiner.waitForWelcome(offer), isNotNull);
  });
}
