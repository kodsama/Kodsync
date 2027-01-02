// The prebuilt OpenSSL the build hook bundles, pinned by SHA-256. The
// `OpenSSL binaries` workflow (.github/workflows/openssl.yml) builds the files
// with tool/openssl/build.sh, attaches them to the GitHub release named
// [kOpenSslRelease] as `<target>-<file>`, and prints this table in its run
// summary. A target missing here gets no bundled OpenSSL.

/// The GitHub release of this repository that holds the files.
const String kOpenSslRelease = 'openssl-4.1.1-2';

/// Target, as `tool/openssl/build.sh` names it, to the SHA-256 of its file.
const Map<String, String> kOpenSslAssets = {
  'macos-arm64':
      '67ac2f202135adf50ff468b86c1393784fbddb86906a5a0a0a036cb351a22dac',
  'macos-x64':
      'ca74e286ed141be7e7abe2a1c829fa36e01a4f1c360039e79f244266051c8413',
  'ios-arm64':
      'd285d5af3480839f78f12ea8a5c141e876b9bf735f0c76148b214097d24e369f',
  'iossim-arm64':
      'ca119c3c7105237dbd3459e5d0aeed4a69f4621d2879af2c0f08b6f358f01f65',
  'iossim-x64':
      'bc3243e77ffea7531a03757420256640b80fcd20a399ec12b466bc554c4cc847',
  'android-arm64':
      'b71c778c72936113229bb4373bd6d07e1e9226b798213187e959e6aca29a3d55',
  'android-arm':
      'f7cbeed264c5c1fed67893f996f09925fa52a9888bf414b9613ba581e33e451e',
  'android-x64':
      '209733c9b7b90b1ef480efe5be954943137fa626df3189089d1d8146e44df4f4',
  'linux-x64':
      '48afd85558cea6797c83bcee54991577b4679b1670a7f33ae07dfd5f9d68ef56',
  'linux-arm64':
      '43a8fa76ce7d254930fd9dc91079984036e576db2bbbe46244b07b8ddd521949',
  'windows-x64':
      'f7a218d00fcdfd591d926f39b56dba87b1e8d720f9cd5923bc5bed047d7a4652',
};
