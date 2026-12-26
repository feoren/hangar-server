# Development

Code layout, the check pipeline, the app's crates under `vendor/` and open items. For operations
see [operations.md](operations.md), for the routes [http-api.md](http-api.md).

## Layout

```
Cargo.toml, Cargo.lock      one crate, pinned versions
migrations/                 0001_relay.sql (relay), 0002_identity.sql (self-hosting),
                            0003_magic_link_browser.sql (magic link bound to the browser)
                            through 0017_blobs_team_kind_index.sql (pages of `blob.list`
                            on protocol version 4)
src/
  main.rs                   commands: serve, healthcheck, login-link, create-team, invite, teams, license,
                            test-mail, doctor, backup, restore
  lib.rs                    wiring (also for the tests)
  backup.rs, restore.rs     copy of the data directory while the server runs (also automatic), and back
  ops.rs                    automatic backups on time, daily look for a new version
  doctor.rs                 checks an installation from the inside
  config.rs                 environment/.env, validation on startup
  wire.rs                   names from the app's protocol crate (see below)
  signed.rs, ticket.rs, license.rs   signed documents
  relay/                    conn (WebSocket), team (log, sequence, replay, snapshot),
                            reservations ("first wins"), claims (hash comparison), store (SQLite)
  identity/                 auth (tokens, magic link, device flow), teams (invitations, seats,
                            license, tickets), api (account API /api/v1 like the website),
                            account (/account/devices), personal_data (/account: export,
                            deletion), team_pages (/teams), license_page (/account/license),
                            status_page (/status), pages (frame, navigation, language, style)
  mail/                     sending (SMTP/log/none), templates, texts in 12 languages
  http/                     router, security headers, rate limiting
tests/                      relay.rs, notes_keys.rs, possession.rs, decisions.rs, identity.rs,
                            account_api.rs, pages.rs, backup.rs, vectors.rs (integration tests)
testdata/                   test vectors for tickets and licenses
tools/php/verify_vectors.php  cross-check of the vectors with PHP/libsodium
docs/                       formats, protocol, wishes for the protocol crate, security, dependencies
Dockerfile, docker-compose.yml (+ docker-compose.build.yml), .env.example
install.sh                  install script (Docker and native), tests in tests/install/
unraid/                     Unraid template (hangar-server.xml) and its icon
tools/check-versions.sh     default versions in install.sh, docker-compose.yml, Unraid, README and
                            the README screenshots = Cargo.toml
tools/screenshots/          renders the README screenshots of the app's server settings
```

### The app's crates (protocol and crypto)

Two crates belong to the app (MIT) and are kept as **fixed, unmodified copies** under `vendor/`,
included as path dependencies (origin and commit per crate in `ORIGIN.md`; currently the
state with protocol version 4, blob listing and decisions). This way the image builds without access to the app repository or GitHub.

| Crate | Contents | In the relay |
| --- | --- | --- |
| `hangar-team-protocol` (step C) | wire format, keyed hashes, reservation book, claims, event log, retries, hash chain of the log | `src/wire.rs` passes the names through; rules come directly from the crate |
| `hangar-team-crypto` (step E) | device keys, signed membership log (`LogVerifier`), epochs, rotation, key packages, relay checks (`relay::check_wrap`, `relay::check_registered_keys`, `relay::check_blob_delete`), proof of possession (`possession`) | checks every log entry, every rotation, every device removal and every key package before it is stored, every connection proof, and before every intent whether the connection counts as a device of the log |

The relay neither holds nor derives keys; it only checks signatures, permissions and chains. Do
not change anything in `vendor/` by hand. What the crates still lack for the server:
[docs/protocol-wishes.md](protocol-wishes.md).

> **Crypto design not audited.** The E2E scheme (device keys, log, epochs, HPKE, recovery) is a
> custom protocol. It needs an external cryptographic audit before real team data is used (see
> docs/security.md).

#### Updating the crates (by hand)

When the app commits a new state:

1. Look up the commit hash in the app repository (clone of https://github.com/feoren/hangar,
   here next to this repository as `../hangar`):
   `git -C ../hangar log -1 --format=%H -- crates/hangar-team-protocol crates/hangar-team-crypto`
   (mind the branch).
2. Replace both copies, without `Cargo.lock`:
   ```sh
   rm -rf vendor/hangar-team-protocol vendor/hangar-team-crypto
   mkdir -p vendor
   git -C ../hangar archive <hash> crates/hangar-team-protocol crates/hangar-team-crypto | tar -x -C vendor --strip-components=1
   rm -f vendor/*/Cargo.lock
   ```
   Without Git: copy the folders `crates/hangar-team-protocol` and `crates/hangar-team-crypto`
   from the app repository to `vendor/` and delete `Cargo.lock` and `target/` inside them.
3. Enter the hash and date in `vendor/*/ORIGIN.md`.
4. `cargo update -p hangar-team-protocol -p hangar-team-crypto`, then `cargo fmt --check`,
   `cargo clippy --all-targets -- -D warnings`, `cargo test`.
5. Check that the copies are unmodified (`diff -r` against a fresh `git archive`).
6. If tests break: read the change list in the protocol crate's README ("Changelog") and update
   `docs/protocol.md`; then build a new image.

## Building and checking

```sh
cargo build --release --locked
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
php tools/php/verify_vectors.php testdata/tickets.json testdata/licenses.json
```

Rust stable (tested with 1.99.1), edition 2021.

Image: `docker build -t hangar-server .`; for amd64 and arm64:
`docker buildx build --platform linux/amd64,linux/arm64 -t <registry>/hangar-server:<version> --push .`
(static musl binary, distroless, user `nonroot`).

## Releasing

Versions follow the scheme of all Hangar products, `X.Y.Z-BUILD`, for example `0.10.0-106`.
Every part has a meaning and rises only for that reason:

| Part | Rises for |
| --- | --- |
| `X` | fundamental or incompatible changes |
| `Y` | new features |
| `Z` | bug fixes only |
| `BUILD` | every commit: the number of commits up to the released one (`git rev-list --count HEAD`); never reset |

When `X` or `Y` rises, the parts after it up to `Z` go back to 0. A release always raises `X`, `Y`
or `Z`, never `BUILD` alone. Before every release, list the commits since the last tag and pick the
number from them:
`git log --oneline "$(git describe --tags --abbrev=0)..HEAD"`. A breaking change raises `X`, otherwise
one `feat` commit is enough to raise `Y`. Published numbers are never changed.

| Where | Form |
| --- | --- |
| `Cargo.toml`, `Cargo.lock` | `X.Y.Z+BUILD`; SemVer reads a `-` as a pre-release |
| start page, `GET /health`, release title, names of the binaries, README screenshots, bug report template | `X.Y.Z-BUILD` |
| git tag, image tag, `install.sh`, `docker-compose.yml`, Unraid template, README commands | `vX.Y.Z` and `X.Y.Z` |

Releases up to 0.9.0 have no build number.

1. Raise `version` in `Cargo.toml` to `X.Y.Z+BUILD`. `BUILD` counts the release commit itself, so
   before committing it is `$(($(git rev-list --count HEAD) + 1))`. Raise `DEFAULT_VERSION` in
   `install.sh`, `HANGAR_VERSION` in `docker-compose.yml` and the image tags in
   `unraid/hangar-server.xml` and `README.md` to `X.Y.Z`, and the placeholder in
   `.github/ISSUE_TEMPLATE/bug_report.yml` to `X.Y.Z-BUILD` (all checked by
   `tools/check-versions.sh`).
   Then renew the README screenshots, which show the server version:
   `node tools/screenshots/connect.mjs` (needs a checkout of the app with its dependencies as
   `../hangar`, or at `HANGAR_DIR`, and Edge or Chrome). Look at both images; the check fails while
   they show an older version. Commit, run `sh tools/check-versions.sh --release` (it compares
   `BUILD` with the history), push, wait for CI. Every further commit before the tag needs `BUILD`
   (and with it the screenshots and the bug report template) raised again.
2. Tag and push: `git tag v0.8.1 && git push github v0.8.1`.
3. The workflow `Release image` (`.github/workflows/release.yml`) checks that the tag and
   the build number match `Cargo.toml` and the history, builds amd64 and arm64 and pushes
   `ghcr.io/feoren/hangar-server:X.Y.Z`.
   No `latest` tag. From the same build it takes the static binaries and creates the GitHub
   release (in a job of its own, the only one with write access to the repository) with
   `hangar-server-X.Y.Z-BUILD-x86_64-linux-musl`, `hangar-server-X.Y.Z-BUILD-aarch64-linux-musl`,
   `install.sh`, `docker-compose.yml`, `LICENSE`, `THIRD_PARTY_LICENSES.md` and `SHA256SUMS`;
   `releases/latest/download/...` then
   points to them. Image and files carry a signed build provenance (Sigstore); check it with
   `gh attestation verify oci://ghcr.io/feoren/hangar-server:<version> -R feoren/hangar-team-server`
   or `gh attestation verify <file> -R feoren/hangar-team-server`. Releases up to 0.10.0 were built
   before the repository was renamed: check them with `-R feoren/hangar-server`.
4. Only before the first release under a package name (`hangar-server` since 0.5.0): in the
   package settings on GitHub, set the visibility to public so that `docker pull` works without
   signing in.


## Open items

- Docker image: after every new state of the app's crates, renew the copies in `vendor/` (see
  "Updating the crates (by hand)").
- External crypto audit of the E2E scheme (app, step E).
- The official license key is built in as the default, but `LICENSE_PUBLIC_KEYS` can still
  replace it, so self-hosters could issue their own licenses.
- Ownership transfer (self-hosting): needs a new entry kind in the app's membership log first.
- Passkeys and OIDC; merge queue and further steps of G.
- Multiple nodes (Postgres, shared rate limiting).
- arm64 image only described, not built locally.
- Legal review of the license texts, the [CLA](../CLA.md) (draft) and
  [TRADEMARKS.md](../TRADEMARKS.md) (ADR 0005).
