# Security policy

Kodsync is security software: a flaw can expose people's data. Report it privately so a fix can
ship before the details are public.

## Reporting

Use GitHub's private vulnerability reporting:
<https://github.com/kodsama/Kodsync/security/advisories/new> (the repository's Security tab, then
"Report a vulnerability"). Do not open a public issue, pull request or discussion about it.

Include what you found, how to reproduce it, and what an attacker gains. A proof of concept
helps. You will get an answer within seven days, and credit in the release notes if you want it.

## Scope

In scope: the Dart package (`kodsync/`), the server (`server/`), the protocol as written in
`docs/protocol.md`, and the deployment files (`server/Dockerfile`, `server/docker-compose.yml`,
`server/proxy/default.conf.template`).

Known limits are listed in `docs/security.md`; a report that one of them is worse than written
there is welcome.

## Supported versions

| Version | Receives fixes |
| --- | --- |
| `main` | Yes |
| The latest `v*` tag | Yes |
| Older `v*` tags | No |

Each tag names the exact commit its release files are built from. The release workflow
attaches the image archive (`kodsync-server-<tag>.tar.gz`), an SBOM of the Rust dependencies
(`kodsync-server-<tag>.cdx.json`), `SHA512SUMS` and its signature `SHA512SUMS.sig`. Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

## Release signing

`SHA512SUMS` lists the SHA-512 of each release file. `SHA512SUMS.sig` is its ML-DSA-87
signature (FIPS 204). The release workflow checks the signature against
`.github/release-signing.pub.pem` before it publishes. It fails if the key is missing or
does not match, so no unsigned release goes out. It first runs CI on the tag and publishes
only when that run passes on the tagged commit. The image and SBOM are built in a separate
job, so the third-party build tools never run where the signing key is.

The maintainer makes the key pair once, with OpenSSL 3.5 or later. Check with
`openssl version`. macOS's own `openssl` is too old; use Homebrew's `openssl@4`.

```sh
openssl genpkey -algorithm ML-DSA-87 -out release-signing.key
openssl pkey -in release-signing.key -pubout -out release-signing.pub.pem
gh secret set RELEASE_SIGNING_KEY < release-signing.key
mv release-signing.pub.pem .github/release-signing.pub.pem
```

The public key is committed on `main` and `RELEASE_SIGNING_KEY` is set. Keep
`release-signing.key` in a password manager, then delete the local copy with `trash`.
To rotate the key, replace the secret and the public key together. Earlier releases keep
signatures from the old key.

To check a download, get the public key from the tag you downloaded, then verify:

```sh
git show <tag>:.github/release-signing.pub.pem > release-signing.pub.pem
openssl pkeyutl -verify -pubin -inkey release-signing.pub.pem -rawin \
  -in SHA512SUMS -sigfile SHA512SUMS.sig
sha512sum -c SHA512SUMS
```

The first command prints `Signature Verified Successfully`. The second prints `OK` for each
file. On macOS, use `shasum -a 512 -c SHA512SUMS` for the second. The key is only as trusted
as the repository that holds it.

## Automated API pentest

`server/tests/pentest_*.rs` runs on every pull request and on every push to `main`, against
SQLite and Postgres, and weekly. It covers the OWASP API Security Top 10 (2023): object and
function level authorization, token and signature checks, mass assignment,
resource limits, business-flow races, outbound requests, misconfiguration and
malformed input. Its layout and how to run it are in
[`server/README.md`](server/README.md#api-pentest-suite).

It does not cover timing side channels (tested by reading the code, not by
measurement), TLS and the reverse proxy in `server/proxy/default.conf.template`, the Dart client, or
denial of service that needs more traffic than one test process can send.

## Fuzzing

`server/fuzz` holds cargo-fuzz targets for the bytes the server parses from any device: feed
segments, chain entries with their payloads, and base64url fields. CI runs each for a minute on
every pull request and push to `main`, and keeps an input that panics as an artifact. To run one
longer, with a nightly Rust and `cargo install cargo-fuzz`:

```sh
cd server
cargo +nightly fuzz run segment -- -max_total_time=600
```
