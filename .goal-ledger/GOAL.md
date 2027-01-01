# GOAL — Engine Zero-UX-Impact Security Hardening

## Goal
- Goal ID: 20270101-engine-zero-ux-security
- Outcome: Patch all verified zero-UX-impact security vulnerabilities and hardening gaps in `rusty-conduit-engine` (F-14, F-15, F-21, F-22, F-07, F-25, F-26, F-28, F-29, F-30, F-08) with regression tests and updated documentation.
- Done when: All 6 phases pass their checks, `docs/DIVERGENCE-LEDGER.md` and affected DOX docs reflect every change, and the full CI verification suite (default, `--no-default-features`, `--all-features`, `rustdoc`, and `check-pure-rust-crypto.py`) exits 0.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0007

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
- [done] phase-0001 — Validate SOCKS domains and HTTP CONNECT targets (F-14)
- [done] phase-0002 — Fix MITM SNI/Host policy confusion and H1 header timeout (F-15, F-25)
- [done] phase-0003 — Fix FailoverDialer AccessDenied, `<local>` IPv6, IpNet, and WebGuard fragmentation (F-21, F-22, F-07, F-30)
- [done] phase-0004 — Bound AirSwitch DAG flattening, file reads, log userinfo/perms, and CA zeroization (F-26, F-28, F-29, F-30)
- [done] phase-0005 — Harden engine and shared CLI GitHub Actions workflows (F-08)
- [done] phase-0006 — Update Divergence Ledger, DOX contracts, and run full verification
- [done] phase-0007 — Strip userinfo from refused CONNECT debug log (Gate D remediation)

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D full CI matrix passed (336 unit + 31 integration --all-features, 279+26 default, 265+25 --no-default-features, rustdoc -D warnings, PURE_RUST_CRYPTO_OK)
- Blockers: none

## Review
- Reviewed by: Antigravity (Gemini Neon High, planner)
- Verification result: PASS — all 9 CI verification commands exit 0 (336 unit + 31 integration --all-features, 279+26 default, 265+25 --no-default-features, rustdoc -D warnings, PURE_RUST_CRYPTO_OK)
- Diff reviewed: cb856d178f1ce2fed88f91a29e070591258d8852..HEAD (all 40 changed files reviewed in full; zero scope drift)
- Findings: none (Gate D finding in src/http/tunnel.rs:43-47 remediated in phase-0007)

## Log
- created ledger with 6 phases
- user approved Gates A-C; created isolated branch goal/20270101-engine-zero-ux-security from main@cb856d178f1ce2fed88f91a29e070591258d8852
- began execution; delegated phase-0001 to herdr-subagent claude (opus, effort=high)
- phase-0001 code complete and tested; escalated because two `## Verify` commands are not valid cargo syntax
- planner accepted phase-0001 (fixed `--` verify syntax in phases 1, 3, 4; added `InvalidInput` failover guard to phase-0003; approved port-0 rejection on CONNECT only) and delegated phase-0002 to herdr-subagent claude (opus, effort=high)
- phase-0002 done: SNI and decrypted-host policy checks, `AllowInsecureHosts` pinned to the `CONNECT` host, MITM HTTP/1.1 header timeout
- planner accepted phase-0002 and delegated phase-0003 to herdr-subagent claude (opus, effort=high)
- phase-0003 done: failover stops on filter denials and invalid targets, `<local>` skips IPv6 literals, `IpNet::contains` checks mapped IPv6 in both forms, `WebGuard` collects fragmented prefixes
- planner accepted phase-0003 and delegated phase-0004 to herdr-subagent claude (opus, effort=high)
- phase-0004 done: AirSwitch depth and rule caps, bounded regular-file reads, userinfo-free HTTP access records, `0o600` log files, CA key and passphrase zeroization
- planner accepted phase-0004 and delegated phase-0005 to herdr-subagent claude (opus, effort=high)
- phase-0005 done: actions pinned to commit SHAs, least-privilege `ci.yml` and `release.yml` tokens, no build cache for shipped CLI binaries
- planner accepted phase-0005 and delegated phase-0006 to herdr-subagent claude (opus, effort=high)
- phase-0006 done: divergence-ledger entries `M-32` to `M-42`, DOX contracts updated for phases 1-5, full verification suite passes
- Gate D review found raw `user:pass@` logged at DEBUG level in `src/http/tunnel.rs:43-47`; added planner remediation phase-0007
- phase-0007 done; Gate D re-verified clean across full CI matrix; transitioned to awaiting-acceptance
- user accepted finished goal; keeping commits and recording final goal-ledger(complete) commit
