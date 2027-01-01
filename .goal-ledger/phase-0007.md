# phase-0007 — Strip userinfo from refused CONNECT debug log (Gate D remediation)

- Status: done
- Owner: planner
- Depends on: phase-0006
- Goal: Ensure refused `CONNECT` requests never emit `user:pass@` userinfo in `DEBUG` diagnostic logs (`src/http/tunnel.rs:43-47`), satisfying the root `DOX.md` "Credentials stay secret" contract.
- Done when: `src/http/tunnel.rs` strips userinfo via `crate::logging::strip_userinfo` before logging, a unit test proves `user:pass@` never reaches diagnostic logs, `M-41` notes the fix, and the full CI verification matrix exits 0.
- Pattern to follow: `src/logging.rs` (`strip_userinfo`)

## Context
- Gate D review confirmed the finding flagged by `phase-0004` and `phase-0006`: `src/http/tunnel.rs:43-47` logs raw `{authority:?}` at `DEBUG` level when `ConnectTarget::parse` rejects a malformed `CONNECT` authority containing `user:pass@`.
- Access records were already scrubbed in `phase-0004` (`AccessLogger::finish_http`); scrubbing this diagnostic log closes the remaining credential leak.

## Scope
- In: `src/http/tunnel.rs`, `docs/DIVERGENCE-LEDGER.md`
- Out: `src/socks/`, `src/upstream/`, `src/mitm/`, `src/router/`, `Cargo.toml`, `.github/`

## Sub-tasks
1. [done] Replace raw `{authority:?}` in `src/http/tunnel.rs:43-47` with `crate::logging::strip_userinfo(&authority)` and add a unit test confirming a refused `CONNECT user:pass@host:443` never writes `user:pass` to diagnostic logs — done when: `cargo test --locked -- http::tunnel::` passes with the new test.
2. [done] Mention the refused-`CONNECT` debug-log scrub in `M-41` of `docs/DIVERGENCE-LEDGER.md` and run the full CI verification suite — done when: every command in `## Verify` exits 0.

## Verify
```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --no-default-features --locked -- -D warnings
cargo test --locked
cargo test --no-default-features --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
python3 scripts/check-pure-rust-crypto.py
```

## Escalate when
- Any existing test expects raw userinfo in debug diagnostic logs → stop, set Status: needs-human — reason: cite the failing test.

## Log
- (append-only, one line per event)
- added by planner during Gate D review to remediate credential leak in `src/http/tunnel.rs:43-47`
- sub-tasks 1-2 done: scrubbed refused `CONNECT` debug log with `strip_userinfo`, added `refused_connect_debug_log_strips_userinfo`, updated `M-41`, and re-ran full CI verification matrix

## Evidence
- (append-only: command → observed result)
- full CI verification (`cargo fmt --check`, clippy default/`--no-default-features`/`--all-features`, `cargo test` default 279+26 / `--no-default-features` 265+25 / `--all-features` 336+31, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked`, `check-pure-rust-crypto.py` `PURE_RUST_CRYPTO_OK`) → exit 0 (`GATE_D_FULL_VERIFY_OK`)
