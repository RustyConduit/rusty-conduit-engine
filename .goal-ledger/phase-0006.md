# phase-0006 — Update Divergence Ledger, DOX contracts, and run full verification

- Status: done
- Owner: executor
- Depends on: phase-0001, phase-0002, phase-0003, phase-0004, phase-0005
- Goal: Record all engine behavior/security changes in `docs/DIVERGENCE-LEDGER.md`, refresh affected DOX local contracts, and verify the entire CI verification matrix passes cleanly.
- Done when: `docs/DIVERGENCE-LEDGER.md` has entries for phases 1–4, affected `DOX.md` files match the updated code, and every verification command from `DOX.md` exits 0.
- Pattern to follow: `docs/DIVERGENCE-LEDGER.md` entries `M-29`..`M-31` (ID, Module, Consumers, Difference, Decision, Landed).

## Context
- `DOX.md` requires every behavior change to be recorded in `docs/DIVERGENCE-LEDGER.md` with a decision (`keep`, `option`, or `fix`) and affected DOX docs (`src/http/DOX.md`, `src/socks/DOX.md`, `src/upstream/DOX.md`, `src/mitm/DOX.md`, `src/router/DOX.md`, root `DOX.md`) to stay accurate after edits.
- Workflow template changes in `phase-0005` explicitly need no divergence-ledger entry per `DOX.md` ("needs no engine release or divergence-ledger entry").
- Do NOT bump `Cargo.toml` version or create any git tag here — releases happen only when explicitly requested by the user.

## Scope
- In: `docs/DIVERGENCE-LEDGER.md`, `DOX.md`, `src/http/DOX.md`, `src/socks/DOX.md`, `src/upstream/DOX.md`, `src/mitm/DOX.md`, `src/router/DOX.md`
- Out: `src/**/*.rs`, `tests/`, `Cargo.toml`, `Cargo.lock`, `.github/`

## Sub-tasks
1. [done] Append new `M-32`.. entries in `docs/DIVERGENCE-LEDGER.md` covering the security/behavior fixes from phases 1–4 (SOCKS domain/port & HTTP `CONNECT` validation including IPv6 zone-ID refusal and port-0 rejection on `CONNECT` only; MITM SNI/Host policy alignment, `AllowInsecureHosts` pinned to `CONNECT` host with resumption disabled on SNI mismatch, and decrypted H1 `header_read_timeout`; `FailoverDialer` abort on `AccessDenied`/`InvalidInput`; `<local>` IPv6 fix + `IpNet::contains`; `WebGuard` fragmentation via `RelayGuard::needs_more` & `PRI ` growing `HTTP_METHOD_PREFIXES` to 10; AirSwitch DAG caps with `ImportError::TooComplex`; bounded regular-file reads rejecting pipes/devices for secret/CA/error-page files; access-log userinfo stripping + Unix `0o600` log creation; CA zeroization), naming the exact modules and tests — done when: every code change from phases 1–4 is documented in `docs/DIVERGENCE-LEDGER.md`.
2. [done] Review and update affected local contracts in `src/http/DOX.md`, `src/socks/DOX.md`, `src/upstream/DOX.md`, `src/mitm/DOX.md`, `src/router/DOX.md`, and root `DOX.md` (specifically: `src/upstream/DOX.md` `FailoverDialer` never fails over on `RouteBlocked`, filter `AccessDenied`, or `InvalidInput`; `src/http/DOX.md` MITM SNI/Host policy check, `AllowInsecureHosts` pinned to `CONNECT` target, & H1 `header_read_timeout`; `src/socks/DOX.md` domain/port validation & multi-chunk `WebGuard` buffering without delaying upstream banners; `src/mitm/DOX.md` bounded reads & zeroization; root `DOX.md` SHA-pinned workflows and uncached CLI release builds) — done when: no DOX contract contradicts phases 1–5.
3. [done] Run the full `DOX.md` verification suite from the project root and record exact results in `## Evidence` — done when: every command in `## Verify` exits 0.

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
- Any verification command in `## Verify` fails because of a code regression from phases 1–4 → stop, set Status: needs-human — reason: paste the exact failing command and error output (do NOT edit `.rs` files outside `Scope: In`).

## Log
- (append-only, one line per event)
- sub-task 1: added `M-32` to `M-42` to `docs/DIVERGENCE-LEDGER.md`: target validation, `AllowInsecureHosts` pin, SNI/authority policy, decrypted header timeout, failover stop, `<local>` and `IpNet`, `WebGuard` fragments, importer caps, bounded file reads, access-log userinfo and file mode, zeroization
- sub-task 1 finding for the planner: `InvalidInput` also covers SOCKS credentials a dialer cannot encode, so such a profile now stops the failover chain (recorded in `M-36`)
- sub-task 2: updated the contracts in root `DOX.md` and in `src/http`, `src/socks`, `src/upstream`, `src/mitm`, `src/router`; no Child DOX Index change was needed
- sub-task 2 finding for the planner: the debug diagnostic at `src/http/tunnel.rs:43-47` still prints a refused `CONNECT` authority with its userinfo (already reported in phase-0004), which the root "Credentials stay secret" contract forbids; `.rs` files are out of Scope here
- sub-task 3: every `## Verify` command exits 0 on the first run; no fix-up sub-tasks

## Evidence
- (append-only: command → observed result)
- sub-task 1: script over the added ledger rows → every row has 6 columns, and every plain backticked identifier exists in `src/`, `tests/`, or `Cargo.toml` (no `MISSING` line)
- sub-task 2: `git diff -- '*DOX.md'` read against the phase 1-5 diffs → no contradiction left except the debug line named in `## Log`; `grep uses: .github/workflows/*.yml` → every action is pinned to a 40-digit SHA, and `rust-cache` in `cli-release.yml` is only in the `verify` job
- verify: `cargo fmt --check` → exit 0
- verify: `cargo clippy --all-targets --locked -- -D warnings` → exit 0
- verify: `cargo clippy --all-targets --no-default-features --locked -- -D warnings` → exit 0
- verify: `cargo test --locked` → exit 0, 278 unit and 26 integration tests passed
- verify: `cargo test --no-default-features --locked` → exit 0, 264 unit and 25 integration tests passed
- verify: `cargo clippy --all-targets --all-features --locked -- -D warnings` → exit 0
- verify: `cargo test --all-features --locked` → exit 0, 335 unit and 31 integration tests passed, 1 doc test ignored
- verify: `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked` → exit 0
- verify: `python3 scripts/check-pure-rust-crypto.py` → exit 0, PURE_RUST_CRYPTO_OK
