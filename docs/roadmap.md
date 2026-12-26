# Roadmap

What the project intends to work on next. It states intent, not dates or promises; the
[changelog](../CHANGELOG.md) records what shipped.

## Next

- Narrow the limits that [modes.md](modes.md#limits) lists for forks: a race between the two
  devices of a two-device pool, and the records of a removed device under a rotation that lost
  its fork when the senior member never held that key.
- Keep the project meeting the OpenSSF Best Practices criteria, and apply for the badge.
- Add a second maintainer, as [GOVERNANCE.md](../GOVERNANCE.md) says under Continuity.
- Make the server image build reproducible, so anyone can rebuild a release and compare it.

## Not planned

- A server that can read pool data. The server stays a blind store.
- Accounts, passwords or any identity beyond device keys and the recovery words.
- Reading pools made by older releases. A release that changes the chain rules says so in the
  changelog, and every device of a pool moves to it together.
