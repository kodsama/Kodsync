import 'dart:convert';
import 'dart:typed_data';

import 'codec.dart';
import 'crypto.dart';

/// Finds this app's devices on the local network, as DNS-SD (Bonjour) does,
/// so devices on one network pair and sync over the peers route with no
/// server. The app implements it with its platform's DNS-SD under one service
/// type of its own, such as `_kodsync-notes._tcp`, and declares that type
/// where the platform asks.
///
/// The instance names are tags: only a device that read the offer's QR code,
/// or a member of the pool, can tell what one stands for. An implementation
/// puts nothing else in the name or the TXT record.
abstract interface class LocalDiscovery {
  /// Advertises [port] on this device under the instance [name] until
  /// [withdraw] names it.
  Future<void> advertise(String name, int port);

  /// Stops advertising [name].
  Future<void> withdraw(String name);

  /// Browses for up to [wait] and returns the `host:port` of each instance
  /// seen, by instance name. An IPv6 host goes in bare, with no brackets.
  Future<Map<String, List<String>>> browse(Duration wait);
}

/// How long a member browses the local network before it dials.
const Duration kLocalBrowseWait = Duration(seconds: 2);

/// The instance name a new device advertises its offer under. It comes from
/// the offer topic, which only the QR code gives.
Future<String> localOfferName(Uint8List offerTopic) =>
    _tag(const [], offerTopic, 'offer');

/// The instance name [deviceId] advertises under in the pool whose rendezvous
/// topic is [topic]. Only members know the topic.
Future<String> localMemberName(Uint8List topic, String deviceId) =>
    _tag(utf8.encode(deviceId), topic, 'member');

Future<String> _tag(List<int> data, Uint8List topic, String label) async =>
    b64u(
      (await sha512([
        ...utf8.encode('kodsync-local-$label'),
        ...topic,
        ...data,
      ])).sublist(0, 16),
    );
