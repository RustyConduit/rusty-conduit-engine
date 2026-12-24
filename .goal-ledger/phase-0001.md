# phase-0001 — Move dependencies to current stable versions

- Status: ongoing
- Owner: executor
- Depends on: none
- Goal: Every direct dependency allows its newest stable release and Cargo.lock is fully refreshed.
- Done when: the Verify block exits 0
- Pattern to follow: none

## Context
Only two direct dependencies are a major behind: base64 (0.22 to 0.23) and rustls-platform-verifier (0.6 to 0.7).
Everything else moves with `cargo update` inside its current requirement.
Pre-releases are not wanted: dashmap stays on 6 (7 is a release candidate), rustls stays on 0.23 (0.24 is a dev release).
This library verifies upstream TLS certificates, so certificate checking must be exactly as strict afterwards as before.

## Scope
- In: Cargo.toml, Cargo.lock, src/upstream/http.rs, src/http/mitm_tunnel.rs, src/import/airswitch.rs, src/mitm/ca.rs
- Out: .github/, docs/, DOX.md, README.md, tests/, examples/, the `version` field in Cargo.toml

## Sub-tasks
1. [todo] In Cargo.toml set `base64 = "0.23"` and `rustls-platform-verifier = "0.7"`, then run `cargo update` — done when: `cargo update --dry-run` proposes no change
2. [todo] Fix compile errors these two majors cause, only in the source files listed in Scope, without changing behaviour — done when: `cargo check --all-targets --all-features --locked` exits 0
3. [todo] Read the rustls-platform-verifier 0.7.0 and 0.7.1 and base64 0.23.0 release notes or changelogs (in `~/.cargo/registry/src/` or on GitHub) and write each behaviour change that touches an API this crate calls into `## Evidence` — done when: Evidence has one line per relevant change, or a line saying there is none

## Verify
```sh
cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo clippy --all-targets --no-default-features --locked -- -D warnings && cargo clippy --all-targets --all-features --locked -- -D warnings && cargo test --locked && cargo test --no-default-features --locked && cargo test --all-features --locked && python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- a change to certificate or hostname verification is needed to compile, or the changelog says verification became looser → stop, set Status: needs-human — reason: the exact API and the changelog line
- a test needs its expected value changed to pass → stop, set Status: needs-human — reason: the test name, old value, and new value
- check-pure-rust-crypto.py reports a banned crate → stop, set Status: needs-human — reason: the crate and what pulls it in

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
