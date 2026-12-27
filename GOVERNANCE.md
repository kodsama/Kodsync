# Governance

## Roles

- **Maintainer**: [@kodsama](https://github.com/kodsama). Reviews and merges changes, cuts
  releases, holds the release signing key, answers security reports, and enforces the
  [code of conduct](CODE_OF_CONDUCT.md). `.github/CODEOWNERS` names the maintainer for every
  path.
- **Contributors**: anyone who opens an issue or a pull request. A contributor signs the
  [contributor agreement](CLA.md) with their first pull request.

## Decisions

The maintainer decides, after discussion in the issue or pull request. A change to the protocol
or the cryptography is discussed in an issue before code is written, as
[CONTRIBUTING.md](CONTRIBUTING.md) says. A decision and its reason are written in the issue,
the pull request or the [changelog](CHANGELOG.md), so they can be found later.

## Releases

A release is a `v*` tag on a commit of `main`, published by a run of the release workflow started
from `main` with the tag as its input. The tag itself is not signed; the release's checksums are,
with ML-DSA-87. The release workflow and the checks it runs are in [SECURITY.md](SECURITY.md),
"Release signing". Each release's notes are its changelog section. Publishing waits for approval
in the `release` environment; while the project has one maintainer, the person who starts the run
also approves it.

## Continuity

The project has one maintainer today. That is a known risk: if the maintainer is unavailable,
nobody else can merge, release or sign. Adding a second maintainer with access to the
repository and the release environment is the plan to close it. Until then, the code, history,
releases and documentation are public under the [license](LICENSE), so anyone can continue the
work in a fork.
