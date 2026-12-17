// The prebuilt OpenSSL the build hook bundles, pinned by SHA-256. The
// `OpenSSL binaries` workflow (.github/workflows/openssl.yml) builds the files
// with tool/openssl/build.sh, attaches them to the GitHub release named
// [kOpenSslRelease] as `<target>-<file>`, and prints this table in its run
// summary. A target missing here gets no bundled OpenSSL.

/// The OpenSSL version the files are built from.
const String kOpenSslVersion = '4.1.1';

/// The GitHub release of this repository that holds the files.
const String kOpenSslRelease = 'openssl-4.1.1-1';

/// Target, as `tool/openssl/build.sh` names it, to the SHA-256 of its file.
const Map<String, String> kOpenSslAssets = {
  'macos-arm64':
      'a92b5b594265d026351cd3a6bd39b5d9476304af4973906979686618b268334b',
  'macos-x64':
      '598cdb20e04aacb46d5f3fa855f88439476290a4d8e22b4d8dd634e2377d443b',
  'ios-arm64':
      '7f1a20b3d553653e52b76cf881d7190ab1bf1795048ac16fa57b92cbe7ed86db',
  'iossim-arm64':
      'e49eded40e1a1d3160d627c121edf774ee88456018e15b85009fea70cf9e5b8a',
  'iossim-x64':
      'ed89986510bcdccb555078b99a5666e36f6c971cef6e9dac99df6dbb52bf8206',
  'android-arm64':
      '295aef0170fcb4502587cc8c7a72309d304d77f4f8730d656feaa7dda498d3a7',
  'android-arm':
      'fd791cc546eb67e9d2ffe8d807e3bf61efa2b8c9fa2e2392b04238b2f78ba96e',
  'android-x64':
      '50d6bad3cb7bf1c10e7593613c91e7cbf104dec06f4c8b7be54024cd63cc01fd',
  'linux-x64':
      'c9a3a10516b59864076ee0559178a30abafa9c1bd86d55c3405f5a3e9d2b35e3',
  'linux-arm64':
      '20bf05141b286d49fe6fb11a1e12e360e5936b9ab8b13914b978c9b41062cb25',
  'windows-x64':
      '1a943da0d002b6e5ddb0730f6292964422d776818080a80f049291a4db7148d9',
};
