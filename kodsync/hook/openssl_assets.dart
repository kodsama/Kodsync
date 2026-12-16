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
const Map<String, String> kOpenSslAssets = {};
