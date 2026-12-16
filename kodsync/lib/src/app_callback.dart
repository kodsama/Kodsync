import 'dart:async';

/// Marks the zone an app callback runs in. A Kodsync call made from there would
/// wait on the queue body that is waiting for it, so [exclusiveCall] refuses it.
final Object _appCallbackKey = Object();

/// Runs [call], an app callback (see `SyncAdapter`), in a zone that marks it.
Future<T> runAppCallback<T>(Future<T> Function() call) =>
    runZoned(call, zoneValues: {_appCallbackKey: true});

/// Whether the current zone is an app callback.
bool inAppCallback() => Zone.current[_appCallbackKey] == true;
