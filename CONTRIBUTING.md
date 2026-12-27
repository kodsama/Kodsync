# Contributing

Thanks for helping. Kodsync protects people's data, so changes are held to a high bar.

Everyone here follows the [code of conduct](CODE_OF_CONDUCT.md). How decisions are made is in
[GOVERNANCE.md](GOVERNANCE.md).

1. Sign the [contributor agreement](CLA.md) in your first pull request, as it explains.
2. Open an issue before large changes, and anything touching the protocol or the cryptography:
   `docs/protocol.md` is the contract between every client and server.
3. Every behavior change comes with a test that fails without it. Cryptographic code is checked
   against published test vectors, not only against itself.
4. Before you push, run `tool/check.sh`, or `tool/check.sh --quick` for the server and package gates without Postgres or a running server. It stops at the first failing gate.

5. Update the docs the change affects: the protocol, the OpenAPI document, the integration guide
   and the security notes.

## Development setup

- Rust 1.100.1 with `rustfmt` and `clippy`, and Dart 3.14.4: the versions CI pins in
  `.github/workflows/ci.yml`.
- OpenSSL 3.5 or later, for its ML-DSA and ML-KEM. Point `KODSYNC_OPENSSL_DIR` at the directory
  that holds its `libcrypto` and `libssl`. `tool/check.sh` falls back to Homebrew's `openssl@4`
  on macOS; a bare `dart test` needs the variable, or the TLS and peer tests fail.
- `shellcheck`, and Docker for the Postgres tests (`server/tool/test-postgres.sh`) and the image.
- `tool/check.sh` runs every gate; `tool/coverage.sh` adds the coverage floors.

## Releases

Maintainers cut releases; contributors do not need to. The steps are in
[GOVERNANCE.md](GOVERNANCE.md), "Releases", and [SECURITY.md](SECURITY.md), "Release signing".

## Reporting a bug

Open a [GitHub issue](https://github.com/kodsama/Kodsync/issues) with the Kodsync version, the
platform, what you did, what you expected and what happened. Logs help; take out keys, tokens,
words and anything else secret first. The maintainer answers within 14 days.

Security issues go through [SECURITY.md](SECURITY.md), never a public issue.

## Coding standards

- Dart: `dart format`, and `dart analyze --fatal-infos` with the rules in
  `kodsync/analysis_options.yaml`, which include the `lints` recommended set.
- Rust: `cargo fmt`, and `cargo clippy --all-targets -- -D warnings` with the lints in
  `server/Cargo.toml`. No `unsafe`.
- Shell: `shellcheck` clean.
- Comments say why, not what. Docs and comments are plain English.
- Commit subjects are short imperative sentences, such as "Refuse a segment past its budget".

`tool/check.sh` runs all of these. CI runs them on every pull request, and the required checks
must pass before a pull request merges. The maintainer can still push to `main` directly, so
until a second maintainer joins, that rule rests on the maintainer.

## Tests

Every behavior change, bug fix included, adds or changes a test that fails without it. Line
coverage stays at or above the floors in `tool/coverage-floor.txt`, and the floors only go up.

