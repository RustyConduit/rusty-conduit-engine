# GOAL — Engine Zero-UX-Impact Security Hardening

## Goal
- Goal ID: 20270101-engine-zero-ux-security
- Outcome: Patch all verified zero-UX-impact security vulnerabilities and hardening gaps in `rusty-conduit-engine` (F-14, F-15, F-21, F-22, F-07, F-25, F-26, F-28, F-29, F-30, F-08) with regression tests and updated documentation.
- Done when: All 6 phases pass their checks, `docs/DIVERGENCE-LEDGER.md` and affected DOX docs reflect every change, and the full CI verification suite (default, `--no-default-features`, `--all-features`, `rustdoc`, and `check-pure-rust-crypto.py`) exits 0.
- Goal status: executing
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: none

## Execution
- Execution mode: delegated
- Planner tier: Antigravity (Gemini Neon High)
- Executor tier: herdr-subagent claude (opus, effort=high)
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo clippy --all-targets --no-default-features --locked -- -D warnings && cargo test --locked && cargo test --no-default-features --locked && cargo clippy --all-targets --all-features --locked -- -D warnings && cargo test --all-features --locked && RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20270101-engine-zero-ux-security
- Baseline commit: cb856d178f1ce2fed88f91a29e070591258d8852
- Starting upstream at start: origin/main@cb856d178f1ce2fed88f91a29e070591258d8852
- Work upstream at start: none

## Phases
- [needs-human — reason: sub-task 4 cannot pass as written: both `cargo test ... socks:: upstream::http::` lines in `## Verify` exit 1 with "error: unexpected argument 'upstream::http::' found" because cargo takes one test filter; the same commands with `--` before the filters pass (26 tests each). May the planner correct those two lines to `cargo test --locked -- socks:: upstream::http::` and `cargo test --no-default-features --locked -- socks:: upstream::http::`, and accept the phase?] phase-0001 — Validate SOCKS domains and HTTP CONNECT targets (F-14)
- [todo] phase-0002 — Fix MITM SNI/Host policy confusion and H1 header timeout (F-15, F-25)
- [todo] phase-0003 — Fix FailoverDialer AccessDenied, `<local>` IPv6, IpNet, and WebGuard fragmentation (F-21, F-22, F-07, F-30)
- [todo] phase-0004 — Bound AirSwitch DAG flattening, file reads, log userinfo/perms, and CA zeroization (F-26, F-28, F-29, F-30)
- [todo] phase-0005 — Harden engine and shared CLI GitHub Actions workflows (F-08)
- [todo] phase-0006 — Update Divergence Ledger, DOX contracts, and run full verification

## Handoff
- Current position: phase-0001 needs-human
- Next role: planner
- Next action: resolve phase-0001 blocker
- Last verified evidence: goal-ledger(approve) committed on goal/20270101-engine-zero-ux-security
- Blockers: sub-task 4 cannot pass as written: both `cargo test ... socks:: upstream::http::` lines in `## Verify` exit 1 with "error: unexpected argument 'upstream::http::' found" because cargo takes one test filter; the same commands with `--` before the filters pass (26 tests each). May the planner correct those two lines to `cargo test --locked -- socks:: upstream::http::` and `cargo test --no-default-features --locked -- socks:: upstream::http::`, and accept the phase?

## Review
- Reviewed by: none
- Verification result: none
- Diff reviewed: none
- Findings: none

## Log
- created ledger with 6 phases
- user approved Gates A-C; created isolated branch goal/20270101-engine-zero-ux-security from main@cb856d178f1ce2fed88f91a29e070591258d8852
- began execution; delegated phase-0001 to herdr-subagent claude (opus, effort=high)
- phase-0001 code complete and tested; escalated because two `## Verify` commands are not valid cargo syntax
