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

`tool/check.sh` runs all of these. CI runs them on every pull request, and a pull request merges
only when they pass.

## Tests

Every behavior change, bug fix included, adds or changes a test that fails without it. Line
coverage stays at or above the floors in `tool/coverage-floor.txt`, and the floors only go up.

