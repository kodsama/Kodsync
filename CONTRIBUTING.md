# Contributing

Thanks for helping. Kodsync protects people's data, so changes are held to a high bar.

1. Sign the [contributor agreement](CLA.md) in your first pull request, as it explains.
2. Open an issue before large changes, and anything touching the protocol or the cryptography:
   `docs/protocol.md` is the contract between every client and server.
3. Every behavior change comes with a test that fails without it. Cryptographic code is checked
   against published test vectors, not only against itself.
4. Before you push, run `tool/check.sh`, or `tool/check.sh --quick` for the server and package gates without Postgres or a running server. It stops at the first failing gate.

5. Update the docs the change affects: the protocol, the OpenAPI document, the integration guide
   and the security notes.

Security issues go through [SECURITY.md](SECURITY.md), never a public issue.
