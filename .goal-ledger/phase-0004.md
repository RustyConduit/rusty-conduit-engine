# phase-0004 — Bound AirSwitch DAG flattening, file reads, log userinfo/perms, and CA zeroization (F-26, F-28, F-29, F-30)

- Status: done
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
1. [done] In `src/import/airswitch.rs`, enforce `MAX_NESTING_DEPTH: usize = 32` and `MAX_FLAT_RULES: usize = 50_000` (tracking cumulative emitted rules across recursive `flatten` calls, returning a clear `ImportError` when exceeded) — done when: a unit test with a 25-level diamond DAG (each level referencing the next twice) fails promptly with an error instead of expanding exponentially.
2. [done] Add a bounded regular-file reader helper (open via `File::open`, verify `file.metadata()?.is_file()`, read via `file.take(max_bytes + 1)`, reject non-regular files and files exceeding `max_bytes`) and wire it into `CaMaterial` file reads (`src/mitm/ca.rs:248-253`, 16 MiB), `MitmOptions::resolve_passphrase` (`src/mitm/mod.rs:124`, 64 KiB), `ProfileConfig::resolve_password` (`src/routing.rs:459-463`, 64 KiB), and `ErrorPageTemplate::from_file` (`src/http/error_page.rs:79-81`, 4 MiB) — done when: unit tests verify oversized files and a directory path are rejected with descriptive errors.
3. [done] Strip `userinfo@` before logging HTTP request targets in `src/http/forward.rs:173` and `src/http/mitm_tunnel.rs:956-972` (preserving scheme, host, port, and path/query), and set `mode(0o600)` under `#[cfg(unix)]` on newly created log files in `src/logging.rs:782-788` (`open_append`) — done when: unit tests verify `user:pass@` never appears in forward or MITM HTTP access log records and a newly created Unix log file has mode `0o600`.
4. [done] Add `zeroize = "1"` to `Cargo.toml`, update `Cargo.lock` offline (`cargo check --offline`) so `rusty-conduit-engine` links to the already-locked `zeroize 1.9.2`, and wrap intermediate CA private key byte buffers (`src/mitm/ca.rs`, `src/mitm/signer.rs` `leaf_key.serialize_der()`) and passphrase strings (`src/mitm/mod.rs`, `src/mitm/ca.rs`) in `zeroize::Zeroizing` — done when: `python3 scripts/check-pure-rust-crypto.py` prints `PURE_RUST_CRYPTO_OK` and `mitm::` tests pass.
5. [done] Run phase verification across all feature matrices — done when: every command in `## Verify` exits 0.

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
- sub-task 1: `MAX_NESTING_DEPTH` (32 profiles, the selected one included) checked in `nested`; `MAX_FLAT_RULES` (50,000) counted once per created rule, so it equals the final table size and a rule is not counted again when an outer profile takes it over; new variant `ImportError::TooComplex(String)`. Finding for the planner: `rusty-conduit-gui` (`crates/conduit-core/src/airswitch_import.rs:80`) matches `ImportError` exhaustively, so it needs one more arm when it moves to this engine version
- sub-task 2: `read_file` / `read_text_file` live in `src/routing.rs` next to `trim_newline` (both MITM and routing already share that one; a new module would need `src/lib.rs`, which is not in Scope). The path is also checked before opening, because opening a named pipe blocks. Behavior change for the planner to record: pipes and devices (for example `--mitm-ca-passphrase-file <(pass show ca)` or `/dev/stdin`) are now rejected with "not a regular file", as the phase asks
- sub-task 3: `strip_userinfo` (`src/logging.rs`) used in `forward.rs::handle` and again where `AccessLogger` delivers HTTP records (`finish_http`, for file, stdout, and sink). `mitm_tunnel.rs` needed no code change: `request_target` already drops userinfo; it got a test. The strip in `AccessLogger` was needed for the "done when": a refused `CONNECT user:pass@host:443` is logged raw by `src/http/mod.rs:298` (`mitm=true`) and `src/http/tunnel.rs:41`, which are not in Scope: In. Finding for the planner: the debug-level diagnostic at `src/http/tunnel.rs:43-47` still prints that raw authority
- sub-task 4: `zeroize = "1"` added; `Cargo.lock` gained only the `zeroize` line under `rusty-conduit-engine` (no network, no version change). `read_file` returns a `Zeroizing` buffer allocated once; PEM blocks, DER re-wrapping buffers, decrypted and PKCS#12 key bytes, `CaMaterial::key`, the leaf DER, and the resolved passphrase are `Zeroizing`. Public signatures are unchanged, so `MitmOptions::passphrase` stays a plain `String`. Not wiped, because dependencies own them: the `rcgen::KeyPair` buffers (its `zeroize` feature would add a `Cargo.lock` line under `rcgen`), and the internal copies of `p12-keystore` and the `x509-parser` PEM reader
- sub-task 5: the first run failed the three clippy commands on one lint in the new `mitm_tunnel.rs` test (`field_reassign_with_default`); fixed in place, then every command was run again from the start; no fix-up sub-tasks. DOX docs and `docs/` are unchanged here: `docs/` is out of Scope and phase-0006 owns both

## Evidence
- (append-only: command → observed result)
- sub-task 1: `cargo test --all-features --locked --lib import::` → ok, 29 passed in 0.29 s (new: `exponential_profile_graphs_are_rejected` with the 25-level diamond, `profile_nesting_depth_is_bounded`, `flat_rule_limit_counts_each_final_rule_once`)
- sub-task 2: `cargo test --all-features --locked --lib -- routing:: mitm:: http::error_page` → ok, 59 passed (new: `password_file_must_be_a_small_regular_file`, `passphrase_file_must_be_a_small_regular_file`, `ca_files_must_be_regular_and_bounded`; extended `from_file_reads_the_template`; each checks an oversized file and a directory)
- sub-task 3: `cargo test --all-features --locked --lib -- http:: logging::` → ok, 57 passed (new: `access_records_never_carry_userinfo` in `forward.rs` and in `mitm_tunnel.rs`, `strip_userinfo_touches_only_the_authority`, `userinfo_never_reaches_the_log_or_the_sink`, `new_log_files_are_private_and_existing_ones_keep_their_mode`)
- sub-task 3: scratch copies with one fix reverted at a time → no strip in `AccessLogger`: 3 FAILED, with `left: "user:pass@app.test:443"` for a refused MITM `CONNECT`; `strip_userinfo` disabled: 4 FAILED; mode 0o666: 1 FAILED (0o644 instead of 0o600)
- sub-task 4: `cargo check --offline` → ok; `git diff Cargo.lock` → one added line, ` "zeroize",` in the `rusty-conduit-engine` entry; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- sub-task 4: `cargo test --no-default-features --locked --lib -- mitm::` → ok, 38 passed; with `--all-features`, `mitm:: routing:: http::error_page` → ok, 59 passed (no test observes the wiping itself; the field and return types enforce it)
- verify: `cargo fmt --check` → exit 0
- verify: `cargo clippy --all-targets --locked -- -D warnings`, and the same with `--no-default-features` and `--all-features` → exit 0 each
- verify: `cargo test --all-features --locked -- import:: mitm:: http:: logging:: routing::` → exit 0, 138 passed
- verify: `cargo test --no-default-features --locked -- mitm:: http:: logging:: routing::` → exit 0, 109 passed
- verify: `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- full CI: `cargo test --locked` → 304 passed; `--no-default-features` → 289 passed; `--all-features` → 366 passed; `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked` → exit 0
