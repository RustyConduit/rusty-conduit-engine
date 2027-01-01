# phase-0004 — Bound AirSwitch DAG flattening, file reads, log userinfo/perms, and CA zeroization (F-26, F-28, F-29, F-30)

- Status: ongoing
- Owner: executor
- Depends on: none
- Goal: Cap AirSwitch DAG flattening against OOM bombs, bound all config/CA/secret/error-page file reads with `is_file()` + `File::take`, strip URI userinfo from HTTP access logs and create log files with `0o600` on Unix, and zeroize MITM CA key/passphrase buffers.
- Done when: All new unit tests pass, `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK`, and default/`--no-default-features`/`--all-features` clippy and tests exit 0.
- Pattern to follow: `src/cli_support/blocklists.rs:226-254` (`is_file()` + `File::take(MAX + 1)` bounded read) and `src/http/error_page.rs:169-172` (`page_target` stripping `userinfo@`).

## Context
- `src/import/airswitch.rs:845-918` (`Converter::nested`/`flatten`) checks cycles only, with no depth cap or total emitted `FlatRule` cap, allowing a ~2–5 KB acyclic DAG of `SwitchProfile`s to expand into billions of rules (OOM).
- `CaMaterial::load` (`src/mitm/ca.rs:248-253`), `MitmOptions::resolve_passphrase` (`src/mitm/mod.rs:124`), `ProfileConfig::resolve_password` (`src/routing.rs:459-463`), and `ErrorPageTemplate::from_file` (`src/http/error_page.rs:79-81`) perform unbounded `fs::read`/`fs::read_to_string` without `is_file()` checks.
- `src/http/forward.rs:173` and `src/http/mitm_tunnel.rs:956-972` log raw URI authority (including `user:pass@`), and `src/logging.rs:782-788` (`open_append`) creates log files with default umask instead of `0o600` on Unix.
- `zeroize = "1"` is already resolved to `1.9.2` (pure Rust) in `Cargo.lock`; adding `zeroize = "1"` to `Cargo.toml` lets `src/mitm/{ca,mod,signer}.rs` zeroize intermediate CA private key buffers and passphrases without adding any new transitive crate.

## Scope
- In: `Cargo.toml`, `Cargo.lock`, `src/import/airswitch.rs`, `src/mitm/ca.rs`, `src/mitm/mod.rs`, `src/mitm/signer.rs`, `src/http/error_page.rs`, `src/routing.rs`, `src/http/forward.rs`, `src/http/mitm_tunnel.rs`, `src/logging.rs`
- Out: `src/socks/`, `src/upstream/`, `src/router/`, `.github/`, `docs/`

## Sub-tasks
1. [todo] In `src/import/airswitch.rs`, enforce `MAX_NESTING_DEPTH: usize = 32` and `MAX_FLAT_RULES: usize = 50_000` (tracking cumulative emitted rules across recursive `flatten` calls, returning a clear `ImportError` when exceeded) — done when: a unit test with a 25-level diamond DAG (each level referencing the next twice) fails promptly with an error instead of expanding exponentially.
2. [todo] Add a bounded regular-file reader helper (open via `File::open`, verify `file.metadata()?.is_file()`, read via `file.take(max_bytes + 1)`, reject non-regular files and files exceeding `max_bytes`) and wire it into `CaMaterial` file reads (`src/mitm/ca.rs:248-253`, 16 MiB), `MitmOptions::resolve_passphrase` (`src/mitm/mod.rs:124`, 64 KiB), `ProfileConfig::resolve_password` (`src/routing.rs:459-463`, 64 KiB), and `ErrorPageTemplate::from_file` (`src/http/error_page.rs:79-81`, 4 MiB) — done when: unit tests verify oversized files and a directory path are rejected with descriptive errors.
3. [todo] Strip `userinfo@` before logging HTTP request targets in `src/http/forward.rs:173` and `src/http/mitm_tunnel.rs:956-972` (preserving scheme, host, port, and path/query), and set `mode(0o600)` under `#[cfg(unix)]` on newly created log files in `src/logging.rs:782-788` (`open_append`) — done when: unit tests verify `user:pass@` never appears in forward or MITM HTTP access log records and a newly created Unix log file has mode `0o600`.
4. [todo] Add `zeroize = "1"` to `Cargo.toml`, update `Cargo.lock` offline (`cargo check --offline`) so `rusty-conduit-engine` links to the already-locked `zeroize 1.9.2`, and wrap intermediate CA private key byte buffers (`src/mitm/ca.rs`, `src/mitm/signer.rs` `leaf_key.serialize_der()`) and passphrase strings (`src/mitm/mod.rs`, `src/mitm/ca.rs`) in `zeroize::Zeroizing` — done when: `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK` and `mitm::` tests pass.
5. [todo] Run phase verification across all feature matrices — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked -- import:: mitm:: http:: logging:: routing::
cargo test --no-default-features --locked -- mitm:: http:: logging:: routing::
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Adding `zeroize = "1"` triggers any network fetch or changes crate versions in `Cargo.lock` beyond adding `zeroize` to `rusty-conduit-engine`'s dependency list → stop, set Status: needs-human — reason: report the `Cargo.lock` diff.
- `Cargo.toml` modification is blocked because `--locked` fails before updating `Cargo.lock` → update `Cargo.lock` via `cargo update --offline -p rusty-conduit-engine` (or `cargo check --offline`); if offline resolution fails, stop and escalate.

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
