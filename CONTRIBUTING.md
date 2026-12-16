# Contributing

Thanks for helping. Kodsync protects people's data, so changes are held to a high bar.

1. Sign the [contributor agreement](CLA.md) in your first pull request, as it explains.
2. Open an issue before large changes, and anything touching the protocol or the cryptography:
   `docs/protocol.md` is the contract between every client and server.
3. Every behavior change comes with a test that fails without it. Cryptographic code is checked
   against published test vectors, not only against itself.
4. Before you push, run `tool/check.sh` (`--quick` for the fast gates only). It runs every gate and stops at the first failure.

5. Update the docs the change affects: the protocol, the OpenAPI document, the integration guide
   and the security notes.

Security issues go through [SECURITY.md](SECURITY.md), never a public issue.
