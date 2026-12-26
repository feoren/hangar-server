# Contributing to Hangar Team Server

Thanks for your interest. Bug reports, ideas and pull requests are welcome. Questions about using
Hangar go to the [Hangar discussions](https://github.com/feoren/hangar/discussions); security
vulnerabilities never go into a public issue, see [SECURITY.md](SECURITY.md).

## Before you start

- For larger changes, open an issue first so we can agree on the approach.
- Please write issues and pull requests in English.
- Building, the code layout and the check suite are described in
  [docs/development.md](docs/development.md). The whole check suite must pass before a pull
  request is merged.

## Guidelines

- **Commits:** [Conventional Commits](https://www.conventionalcommits.org) in English
  (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`), one logical change per commit.
- **Tests:** new behavior comes with a test; a bug gets a failing test first, then the fix.
- **`vendor/`:** the protocol and crypto crates there are copies from the
  [Hangar app](https://github.com/feoren/hangar); change them there, not here.
- **Mail texts:** every new text goes into `src/mail/i18n.rs` in all 12 languages.
- **Migrations:** never change a file under `migrations/` that has been released; add a new one.

## Contributor License Agreement (CLA)

Hangar Team Server is source available under the [Elastic License 2.0](LICENSE) and is also offered
under commercial licenses. To keep that possible, every contributor agrees to the
[Contributor License Agreement](CLA.md) once, before their first pull request is merged. You keep
the copyright in your work; you grant the maintainer a license to use it under any terms,
including relicensing the project later.

To agree, add this comment to your pull request:

```text
I have read the Hangar Team Server CLA (version 1.0) and agree to it for this and all my future
contributions.
```

If your employer has rights in your work, make sure you are allowed to contribute it before you
agree. The CLA is still a draft pending legal review; see the note at the top of
[CLA.md](CLA.md).

## Brand

The name "Hangar" and the logos are not covered by the license or the CLA; forks need their own
name and icon. See [TRADEMARKS.md](TRADEMARKS.md).
