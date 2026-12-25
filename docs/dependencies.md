# Dependencies

Versions are pinned in `Cargo.lock` (`cargo build --locked`). Selection as of: 2026-11-09.
All runtime dependencies are licensed under MIT, Apache-2.0, BSD-3-Clause, ISC, 0BSD or Zlib
(or dual licenses combining them), plus Unicode-3.0 for Unicode data tables (the ICU crates
behind `idna`, and `unicode-normalization` from the protocol crate) and CDLA-Permissive-2.0 for
the CA list in `webpki-roots`. All are permissive and compatible with the server's Elastic
License 2.0; `deny.toml` allows exactly these. Their license texts are collected in
`THIRD_PARTY_LICENSES.md` (`sh tools/licenses.sh`, checked in CI), which ships in the image
under `/licenses` and with every release.

| Crate | Version | License | Purpose and rationale | Alternative |
| --- | --- | --- | --- | --- |
| hangar-team-crypto | copy in `vendor/` (origin in its `ORIGIN.md`) | MIT | Verification of the membership log, rotations, device removals and key packages (step E); owned by the app, no secrets in the relay. Brings in `hpke` 0.15, `chacha20poly1305` 0.11, `ed25519-dalek` 3, `hkdf` 0.13, `getrandom` 0.4, `data-encoding` 2 (all MIT/Apache-2.0 or BSD-3-Clause/MIT) | own verification (a second source for the same rules) |
| hangar-team-protocol | copy in `vendor/` (origin in its `ORIGIN.md`) | MIT | Wire format, keyed hashes, reservation, claims, log, E2E rules; owned by the app (step C), one source for both sides. Pinned via `git`/`rev` instead of `path`, so that uncommitted work in the app's worktree does not change the server | `path` to the worktree (development only) |
| axum | 0.8.9 | MIT | HTTP and WebSocket, required by the plan; tokio project, actively maintained. Feature `multipart` (crate multer, MIT) for the license file on `/account/license`: a form without JavaScript can send a file only this way | actix-web (own runtime), hyper directly (a lot of custom code) |
| hyper, hyper-util | 1.9 / 0.1.20 | MIT | The HTTP server loop (`serve_until`): `axum::serve` builds hyper without a timer, so there is no deadline for request headers (slowloris). Both are already in the tree through axum | `axum::serve` and a reverse proxy that buffers headers |
| tokio | 1.54 | MIT | Runtime, timers, signals; the standard in the Rust ecosystem | smol (smaller ecosystem) |
| sqlx | 0.9.1 | MIT/Apache-2.0 | SQLite (WAL), migrations (`migrate!` embeds `migrations/`); required by the plan; `sqlite-bundled` builds SQLite in (static binary, SQLite 3.54.1 through `libsqlite3-sys` 0.39.1) | rusqlite (synchronous, own pooling) |
| serde, serde_json | 1 | MIT/Apache-2.0 | JSON frames and documents, as in the app | none sensible |
| thiserror | 2 | MIT/Apache-2.0 | Error types, as in the app | by hand |
| ed25519-dalek | 3 | BSD-3-Clause | Verifying tickets and licenses, issuing tickets in self-hosting; `verify_strict`; dalek-cryptography, audited and widely used. The same version as `hangar-team-crypto` | ring (no Ed25519 import of raw keys in all variants), libsodium (C) |
| sha2 0.11, hmac 0.13, subtle 2.6 | | MIT/Apache-2.0 or BSD-3-Clause | Token hashes, HMAC for CSRF and rate limiting keys, constant-time comparison; RustCrypto | ring |
| base64 | 0.23 | MIT/Apache-2.0 | base64url without padding, strict | by hand |
| getrandom | 0.4 | MIT/Apache-2.0 | Randomness directly from the operating system for tokens and keys | rand (larger, unnecessary here) |
| futures-util | 0.3 | MIT/Apache-2.0 | `split` of the WebSocket into reading and writing | already in the tree via axum |
| tracing, tracing-subscriber | 0.1 / 0.3 | MIT | Structured JSON logging, required by the plan | log + env_logger (no JSON) |
| dotenvy | 0.15 | MIT | Reading `.env` (maintained successor of dotenv) | environment variables only |
| reqwest | 0.13 | MIT/Apache-2.0 | Fetching the website's revocation list (official mode), looking for a new version and `doctor`. Without default features, `rustls-no-provider`: no aws-lc-rs (C, cmake) in the static binary, root certificates via `rustls-platform-verifier` (system). No redirects, no proxy, 10 s timeout, 1 MiB size limit in the code; hyper is already in the tree via axum | hyper-util directly (build TLS, timeouts and the redirect ban yourself) |
| rustls | 0.23 | MIT/Apache-2.0/ISC | Installing the `ring` provider for reqwest once per process (`src/tls.rs`); already in the tree via lettre | none |
| lettre | 0.11.24 | MIT | SMTP with TLS (rustls, ring, webpki-roots, no OpenSSL in the static binary), multipart mail | own SMTP client (too much error surface) |

`tower` 0.5 (MIT, without features): `Layer` puts the client address in front of the router per
connection in `serve_until`; already in the tree through axum.

Tests only: `tokio-tungstenite` 0.30 (MIT, WebSocket client),
`tower` 0.5 with `util` (`oneshot` against the router), `http-body-util` 0.1 (MIT).

Deliberately not used: `tower-http` (CORS, headers and limits are a few lines of custom
middleware, and no CORS is needed because the app does not use a browser), `jsonwebtoken` (JWT
brings algorithm selection and headers that are not needed here; the custom format is smaller
and free of `alg` confusion), `openmls` (plan: no MLS in version 1).

Sources and licenses are enforced by `cargo deny check bans licenses sources` (`deny.toml`,
cargo-deny 0.20.2, also in the CI): crates come only from crates.io, and a license outside the
list there fails the check. Besides the licenses above the list allows 0BSD, Zlib, Unicode-3.0
(Unicode tables) and CDLA-Permissive-2.0 (the CA list in `webpki-roots`).

Maintenance: run `cargo update` only selectively, then `cargo test`; check security advisories
with `cargo audit` (cargo-audit 0.22.2) and `cargo deny check` (as of 2026-11-28: no findings).

RUSTSEC-2026-0459 (CVE-2026-119375, bundled SQLite before 3.54.0 with a manipulated `-wal`
file) is fixed since 0.8.1: sqlx 0.9.1 allows `libsqlite3-sys` 0.39.1 with SQLite 3.54.1, and the
CI no longer ignores any advisory.
