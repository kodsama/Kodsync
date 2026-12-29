# Security policy

Kodsync is security software: a flaw can expose people's data. Report it privately so a fix can
ship before the details are public.

## Reporting

Use GitHub's private vulnerability reporting:
<https://github.com/kodsama/Kodsync/security/advisories/new> (the repository's Security tab, then
"Report a vulnerability"). Do not open a public issue, pull request or discussion about it.

Include what you found, how to reproduce it, and what an attacker gains. A proof of concept
helps. You will get an answer within seven days, and credit in the release notes if you want it.

What happens next:

1. Triage: the maintainer reproduces the report and rates its severity with CVSS 4.0, and
   tells you the result. A report that is not a vulnerability is answered with the reason.
2. Fix: the fix is made in the advisory's temporary private fork, with a test that fails
   without it. The target is 30 days from the report for high and critical findings, 90 days for the rest.
   You hear when the target slips, and why.
3. Release: a `v*` tag ships the fix. Its `CHANGELOG.md` section names the flaw under Security.
4. Disclosure: the GitHub security advisory is published with the release and requests a CVE.
   It credits you unless you ask not to be named.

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
(`kodsync-server-<tag>.cdx.json`), `SHA512SUMS`, its signature `SHA512SUMS.sig` and the build provenance bundle
(`kodsync-server-<tag>.intoto.jsonl`; releases up to 1.5.0 have no bundle, and their provenance is
in the repository's attestations only). Changes are listed in [`CHANGELOG.md`](CHANGELOG.md).

## Dependencies

Dependabot proposes version updates weekly, and only once a release is seven days old, so a release
that is yanked or found malicious in that week is not picked up. Security updates are proposed as soon
as an advisory lands. The schedule and the cryptographic groups are in `.github/dependabot.yml`.

## Release signing

`SHA512SUMS` lists the SHA-512 of each release file. `SHA512SUMS.sig` is its ML-DSA-87
signature (FIPS 204). The release workflow checks the signature against the public key before
it publishes, and fails if the key does not match, so no unsigned release goes out.

`RELEASE_SIGNING_KEY` must be a secret of the `release` environment only. A repository
secret of that name is readable by every workflow of the repository, so none may exist. The
environment requires a reviewer's approval before the release job runs, and its deployment
branches are `main` only. Only the Sign step of that job has the secret in its environment. No
other step of the job, and no other job, has it.

A release starts when someone dispatches the release workflow on `main` with the tag as its input:
`gh workflow run release.yml -R kodsama/Kodsync --ref main -f tag=vX.Y.Z`. The input must match
`vX.Y.Z`. The workflow file, the gate and the public key are read from `main`, so a tag cannot change
them. Before anything is built or signed, the workflow checks that the tagged commit is on `main`. It
runs CI on the tag and publishes only when that run passes on the tagged commit.

The image and the SBOM are built in a job that holds neither the key, the write token nor the token
that signs provenance. That job runs the tagged code's build steps and the third-party build tools.

The signature is made in a container of `alpine/openssl`, an OpenSSL 3.5 CLI image named by digest in
`RELEASE_SIGNER_IMAGE` in `release.yml`. The container has no network, a read-only root, no
capabilities and no new privileges. The key arrives on stdin and sits in the container's tmpfs until
the run ends. It is in no argument, environment variable or mount, so `docker inspect` does not show
it. The signer reads no configuration file, runs as the runner's user and sees `SHA512SUMS`
read-only. It can write only an empty directory that receives the signature, and its tmpfs. Before signing, the release job checks each file against `SHA512SUMS`.
The signing step then verifies the new signature with the public key from `main` and checks the files
against `SHA512SUMS` again.

The signature shows that the key was used on `SHA512SUMS`. It does not show that the files came
from the tagged code. The build job builds the image twice from the tag and stops when the two
differ, so one tampered build alone cannot change the archive. The tools that run in that job,
`cargo-cyclonedx` and Docker, could still change both builds, and the provenance names that job as
the one that built the files. A rebuild from the tag, below, is the check that needs no trust in the
runner. The public key is
checked against the fingerprint below. Each release also carries a build provenance attestation
for the image archive, the SBOM and `SHA512SUMS`, signed in a job of its own that runs no build
code. It is published as `kodsync-server-<tag>.intoto.jsonl` and in the repository's
attestations; `gh attestation verify` checks it, and it names the workflow run that built them.

The signer image is updated by hand. Dependabot does not change it: its docker ecosystem reads
Dockerfiles and compose files, not workflow files. To update it, pull the new tag, check that its
OpenSSL is 3.5 or later and that a sign and verify round trip works with a throwaway key, then set
`RELEASE_SIGNER_IMAGE` to the new digest in a commit to `main`, with the tag and OpenSSL version in
the comment. The digest is what the release trusts, so that commit is what gets reviewed.

The maintainer makes the key pair once, with OpenSSL 3.5 or later. Check with
`openssl version`. macOS's own `openssl` is too old; use Homebrew's `openssl@4`.

```sh
openssl genpkey -algorithm ML-DSA-87 -out release-signing.key
openssl pkey -in release-signing.key -pubout -out release-signing.pub.pem
gh secret set RELEASE_SIGNING_KEY --env release < release-signing.key
mv release-signing.pub.pem .github/release-signing.pub.pem
```

The public key is committed on `main` and `RELEASE_SIGNING_KEY` is set in the `release`
environment. Its SHA-256 fingerprint, the hash of the PEM file, is:

```text
84dd74bb84c1f386af2aca6c24ef7ee373e3cab43236c053252dbb098bbfc03e
```

The release workflow repeats that fingerprint and fails when the key on `main` does not match
it. Keep `release-signing.key` in a password manager, then delete the local copy with `trash`.
To rotate the key, replace the secret and the public key together, and change the fingerprint
here and in `.github/workflows/release.yml` in the same commit. Earlier releases keep
signatures from the old key.

To check a download, get the public key from `main` and compare its fingerprint with the one
above, then verify:

```sh
git show origin/main:.github/release-signing.pub.pem > release-signing.pub.pem
echo "84dd74bb84c1f386af2aca6c24ef7ee373e3cab43236c053252dbb098bbfc03e  release-signing.pub.pem" | sha256sum -c -
openssl pkeyutl -verify -pubin -inkey release-signing.pub.pem -rawin \
  -in SHA512SUMS -sigfile SHA512SUMS.sig
sha512sum -c SHA512SUMS
gh attestation verify kodsync-server-<tag>.tar.gz --repo kodsama/Kodsync \
  --signer-workflow kodsama/Kodsync/.github/workflows/release.yml --source-ref refs/heads/main
```

The fingerprint check prints `release-signing.pub.pem: OK`. The signature check prints
`Signature Verified Successfully`. The third command prints `OK` for each file. The attestation
check names the workflow run that built the archive. The two last flags refuse an attestation made
by any other workflow, or by a run from any branch but `main`, since a person with write access can
run an edited workflow from a branch. Releases up to v1.5.0 were made by a tag push: check them with
`--source-ref refs/tags/<tag>`. Add
`--bundle kodsync-server-<tag>.intoto.jsonl` to check it against the bundle from the release
instead of the repository's attestation store. On macOS, use `shasum -a 256 -c -` for the first
check and `shasum -a 512 -c SHA512SUMS` for the third. The key is only as trusted as the
repository that holds it, and the fingerprint above is the anchor that does not come from the tag
you download.

The image build is reproducible, so the archive can also be checked against the source. Rebuild it
from the tag on linux/amd64, dated to the tag's commit, and compare the layers, the creation time and
the config with the released image's:

```sh
git checkout <tag>
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" docker build --build-arg SOURCE_DATE_EPOCH \
  --platform linux/amd64 --tag kodsync:rebuilt server
gunzip --stdout kodsync-server-<tag>.tar.gz | docker load
docker image inspect --format '{{json .RootFS.Layers}} {{.Created}} {{json .Config}}' \
  kodsync:rebuilt kodsync:<tag>
```

The two lines are equal. CI builds the image twice on every run and fails when the two differ, and
it compares the same three fields, not the image ID.

## Bundled OpenSSL

The `OpenSSL binaries` workflow (`.github/workflows/openssl.yml`) builds the OpenSSL that the Dart
package's build hook bundles, one library per target, from OpenSSL's release tarball, with
`tool/openssl/build.sh`. It publishes the files to the GitHub release named in
`kodsync/hook/openssl_assets.dart`. Each library and `SHA256SUMS` has a build provenance
attestation, which names the workflow run that built it. The hook refuses a bundled file whose
SHA-256 is not the one in that file on `main`.

The release pinned now, `openssl-4.1.1-1`, was published before the workflow attested its files, so
it has none: its files are checked by their SHA-256 pins alone. The next OpenSSL release carries
the attestations.

The workflow builds each file once, so the attestation shows where a file came from. It does not
show that a rebuild gives the same bytes. To check a file:

```sh
gh attestation verify linux-x64-libkodsync_openssl.so --repo kodsama/Kodsync \
  --signer-workflow kodsama/Kodsync/.github/workflows/openssl.yml --source-ref refs/heads/main
```

Any library of that release works, and `SHA256SUMS` too. `OPENSSL-LICENSE.txt` is fetched from
OpenSSL's repository at the release's tag, not built, so it has no attestation.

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
segments, chain entries with their payloads, base64url fields, JSON request bodies, the
Authorization and Host headers with the signature field, and the frames a relay pairing copies.
`server/fuzz/corpus` holds a seed corpus for the newer targets, which each run starts from. CI
runs each target for a minute on every pull request and push to `main`, and keeps an input that
panics as an artifact. To run one longer, with a nightly Rust and `cargo install cargo-fuzz`:

```sh
cd server
cargo +nightly fuzz run segment -- -max_total_time=600
```
