# phase-0006 — Update Divergence Ledger, DOX contracts, and run full verification

- Status: ongoing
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
1. [ongoing] Append new `M-32`.. entries in `docs/DIVERGENCE-LEDGER.md` covering the security/behavior fixes from phases 1–4 (SOCKS domain/port & HTTP `CONNECT` validation including IPv6 zone-ID refusal and port-0 rejection on `CONNECT` only; MITM SNI/Host policy alignment, `AllowInsecureHosts` pinned to `CONNECT` host with resumption disabled on SNI mismatch, and decrypted H1 `header_read_timeout`; `FailoverDialer` abort on `AccessDenied`/`InvalidInput`; `<local>` IPv6 fix + `IpNet::contains`; `WebGuard` fragmentation via `RelayGuard::needs_more` & `PRI ` growing `HTTP_METHOD_PREFIXES` to 10; AirSwitch DAG caps with `ImportError::TooComplex`; bounded regular-file reads rejecting pipes/devices for secret/CA/error-page files; access-log userinfo stripping + Unix `0o600` log creation; CA zeroization), naming the exact modules and tests — done when: every code change from phases 1–4 is documented in `docs/DIVERGENCE-LEDGER.md`.
2. [todo] Review and update affected local contracts in `src/http/DOX.md`, `src/socks/DOX.md`, `src/upstream/DOX.md`, `src/mitm/DOX.md`, `src/router/DOX.md`, and root `DOX.md` (specifically: `src/upstream/DOX.md` `FailoverDialer` never fails over on `RouteBlocked`, filter `AccessDenied`, or `InvalidInput`; `src/http/DOX.md` MITM SNI/Host policy check, `AllowInsecureHosts` pinned to `CONNECT` target, & H1 `header_read_timeout`; `src/socks/DOX.md` domain/port validation & multi-chunk `WebGuard` buffering without delaying upstream banners; `src/mitm/DOX.md` bounded reads & zeroization; root `DOX.md` SHA-pinned workflows and uncached CLI release builds) — done when: no DOX contract contradicts phases 1–5.
3. [todo] Run the full `DOX.md` verification suite from the project root and record exact results in `## Evidence` — done when: every command in `## Verify` exits 0.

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

## Evidence
- (append-only: command → observed result)
