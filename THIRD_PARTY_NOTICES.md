# Third-party notices

Kodsync is licensed under AGPL-3.0-only (see `LICENSE`). The material below comes from
other sources and keeps its own terms.

## OpenSSL

The client calls OpenSSL libcrypto and libssl through `dart:ffi`. The package's build hook bundles
OpenSSL 4.1.1 into each app as one library, `libkodsync_openssl`, per target. `tool/openssl/build.sh`
builds it unmodified from the release tarball (Windows through mingw-w64), and the OpenSSL binaries
workflow publishes it as a release of this repository. OpenSSL is under the Apache License 2.0,
<https://www.openssl.org/source/license.html>; an app that ships it carries that license. The
repository carries no OpenSSL source.

## NIST known-answer test vectors

`kodsync/test/vectors/pq.json` holds ML-KEM-1024 and ML-DSA-87 known-answer
vectors. The file lists its sources per algorithm. They come from the NIST ACVP-Server
repository, <https://github.com/usnistgov/ACVP-Server>. NIST publishes them as public domain.
The Dart package (`kodsync/test/pq_test.dart`) checks against them.

## Inter typeface

The Kodsync wordmark is Inter SemiBold, converted to outlined paths (see `docs/brand.md`). Inter
is by Rasmus Andersson and is licensed under the SIL Open Font License 1.1,
<https://github.com/rsms/inter>. No Inter font file is copied into this repository.
