/// The key [deviceId]'s feed has in the archive of pool [poolId].
String archiveKey(String poolId, String deviceId) => '${poolId}_$deviceId';

/// Where [path] of peer pool [poolId] sits in the device folder.
String poolPath(String poolId, String path) => 'pools/$poolId/$path';
