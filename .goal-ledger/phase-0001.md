# phase-0001 — Move dependencies to current stable versions

- Status: done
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

Planner decisions after the escalation (2026-12-24, checked against the rustls 0.23.49 source):
the ring provider stays, because aws-lc is banned here and rustls deprecates ring only for lacking post-quantum key exchange;
the verifier's trailing-dot trimming is accepted, because `example.com.` and `example.com` name the same host.

## Scope
- In: Cargo.toml, Cargo.lock, src/upstream/http.rs, src/http/mitm_tunnel.rs, src/import/airswitch.rs, src/mitm/ca.rs, src/mitm/mod.rs
- Out: .github/, docs/, DOX.md, README.md, tests/, examples/, the `version` field in Cargo.toml

## Sub-tasks
1. [done] In Cargo.toml set `base64 = "0.23"` and `rustls-platform-verifier = "0.7"`, then run `cargo update` — done when: `cargo update --dry-run` proposes no change
2. [done] Fix compile errors these two majors cause, only in the source files listed in Scope, without changing behaviour — done when: `cargo check --all-targets --all-features --locked` exits 0
3. [done] Read the rustls-platform-verifier 0.7.0 and 0.7.1 and base64 0.23.0 release notes or changelogs (in `~/.cargo/registry/src/` or on GitHub) and write each behaviour change that touches an API this crate calls into `## Evidence` — done when: Evidence has one line per relevant change, or a line saying there is none
4. [done] Put `#[allow(deprecated)]` on the smallest item possible around the two `rustls::crypto::ring::default_provider()` calls (`crypto_provider` in src/mitm/mod.rs, and the `let provider` statement in `client_config` in src/upstream/http.rs), each with a one-line comment: ring is kept on purpose (pure-Rust crypto, no aws-lc); rustls deprecates it only for lacking post-quantum key exchange — done when: the Verify block exits 0 and no other `allow(deprecated)` exists in src/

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
- sub-task 1: set base64 0.23 and rustls-platform-verifier 0.7, ran cargo update
- sub-task 2: no compile errors, so no source file was changed
- sub-task 3: read the release notes and diffed the verifier source, 0.6.2 against 0.7.1
- Verify: all three clippy commands fail on one rustls deprecation; the fix needs src/mitm/mod.rs, which is out of scope, so no fix-up was tried; escalated
- planner: answered the escalation, added src/mitm/mod.rs to Scope and sub-task 4, returned the phase to todo
- sub-task 4: put a narrow allow(deprecated) with a comment on both ring default_provider() uses

## Evidence
- (append-only: command → observed result)
- `cargo update --dry-run --verbose` → "Locking 0 packages"; base64 0.23.1, rustls-platform-verifier 0.7.1, rustls 0.23.49
- `cargo check --all-targets --all-features --locked` → exit 0, 2 deprecation warnings (src/mitm/mod.rs:29, src/upstream/http.rs:40)
- change, rustls-platform-verifier 0.7.1 (PR 241): `Verifier` now strips one trailing `.` from the server name before the platform check on Windows and Apple, so on Windows `example.com.` matches a certificate for `example.com` where it could fail before. The notes call it a compatibility fix, not looser verification; planner to confirm
- change, rustls-platform-verifier 0.7.0 (PR 213): Windows 7 crash fix; no API change for `Verifier::new` or `with_platform_verifier`
- not relevant, rustls-platform-verifier 0.7.0 (PR 215): retry with extra roots on an untrusted root applies only to `new_with_extra_roots`, which this crate does not call; jni 0.22, CRL fetching and Gradle changes are Android only
- change, base64 0.23.0: no behaviour change noted for `general_purpose::STANDARD` encode/decode; `InvalidLastSymbol` error text changed but this crate discards decode errors; the new SIMD engines are separate types behind the default-on `simd-unsafe` feature
- change, rustls 0.23.48: ring `default_provider()` deprecated; ring now prefers P-384 over X25519 and P-256 for key exchange
- change, rustls 0.23.49: a TLS 1.3 server picks the most secure group the client supports (affects MITM listeners); clients send key shares for the preferred group of each kind
- `cargo fmt --check` → exit 0
- the three clippy commands from Verify → each exit 101, "use of deprecated function `rustls::crypto::ring::default_provider`" at src/mitm/mod.rs:29 and src/upstream/http.rs:40
- the same three clippy commands plus `-A deprecated` (diagnosis only) → each exit 0, so this lint is the only failure
- `cargo test --locked` → exit 0, 243 passed; `--no-default-features` → exit 0, 228 passed; `--all-features` → exit 0, 288 passed, 1 ignored
- `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- `grep -rn 'allow(deprecated)' src` → only src/mitm/mod.rs:29 and src/upstream/http.rs:41
- the full Verify block, run as one chain after sub-task 4 → exit 0; tests 243, 228 and 288 passed (1 ignored), PURE_RUST_CRYPTO_OK
