import 'dart:typed_data';

import 'package:kodsync/src/codec.dart' show constantTimeEquals;
import 'package:kodsync/src/peer_session.dart';
import 'package:kodsync/src/tls/identity.dart';

import 'tls_support.dart';

/// A device identity built from a fixed seed, so tests name the same key twice.
TlsIdentity deviceIdentity(int fill) => TlsIdentity.fromSeed(seedOf(fill));

/// A mutual member session between two devices over loopback TCP. The dialer
/// pins the listener's key; the listener admits only the dialer's key.
Future<(PeerSession dialer, PeerSession listener)> memberPair({
  TlsIdentity? dialerIdentity,
  TlsIdentity? listenerIdentity,
}) async {
  final dialerId = dialerIdentity ?? deviceIdentity(1);
  final listenerId = listenerIdentity ?? deviceIdentity(2);
  final (a, b) = await tcpPair();
  final results = await Future.wait<PeerSession>([
    dialMemberTls(a, memberKey: listenerId.publicKey, identity: dialerId).then(
      (tls) => PeerSession(
        tls,
        peerKey: tls.peerPublicKey,
        peerDeviceId: 'listener',
      ),
    ),
    acceptPeerTls(
      b,
      identity: listenerId,
      admit: (key) => constantTimeEquals(key, dialerId.publicKey),
    ).then(
      (tls) =>
          PeerSession(tls, peerKey: tls.peerPublicKey, peerDeviceId: 'dialer'),
    ),
  ]);
  return (results[0], results[1]);
}

/// An offer session over loopback TCP: the joiner presents [joiner] and the
/// member pins [fingerprint] and proves [secret]. Each side reports its
/// session, or null when its handshake was refused.
Future<({PeerSession? joiner, PeerSession? member})> offerPair({
  required TlsIdentity joiner,
  required Uint8List fingerprint,
  required Uint8List secret,
  required Uint8List joinerSecret,
}) async {
  final (member, served) = await tcpPair();
  final results = await Future.wait<PeerSession?>([
    acceptOfferTls(served, identity: joiner, secret: joinerSecret)
        .then<PeerSession?>(
          (tls) => PeerSession(tls, peerKey: tls.peerPublicKey),
        )
        .catchError((Object _) => null),
    dialOfferTls(member, fingerprint: fingerprint, secret: secret)
        .then<PeerSession?>(
          (tls) => PeerSession(tls, peerKey: tls.peerPublicKey),
        )
        .catchError((Object _) => null),
  ]);
  return (joiner: results[0], member: results[1]);
}
