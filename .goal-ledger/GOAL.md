# GOAL — Refresh the engine's dependencies, actions, and release build base

## Goal
- Goal ID: 20261224-dependency-refresh
- Outcome: The engine builds on current stable dependency majors, every workflow uses current action majors, the CLIs' Linux release binaries are built in an Ubuntu 22.04 container instead of the retiring ubuntu-22.04 runners while keeping the glibc 2.35 floor, and the crate is at 0.8.1.
- Done when: the Full verification command exits 0, no workflow names an ubuntu-22.04 runner or an action major that targets Node.js 20, and pull request CI is green without Node.js 20 warnings.
- Goal status: executing
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: none

## Execution
- Execution mode: delegated
- Planner tier: Claude Opus 5.6 (plans, runs phases 0003 and 0004, reviews, accepts for the user)
- Executor tier: claude --model opus --effort medium via the herdr-subagent skill
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo clippy --all-targets --no-default-features --locked -- -D warnings && cargo clippy --all-targets --all-features --locked -- -D warnings && cargo test --locked && cargo test --no-default-features --locked && cargo test --all-features --locked && python3 scripts/check-pure-rust-crypto.py && docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:latest -ignore 'label "[a-z0-9.-]+" is unknown' .github/workflows/ci.yml .github/workflows/cli-ci.yml .github/workflows/cli-release.yml .github/workflows/release.yml

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261224-dependency-refresh
- Baseline commit: aa455963f4af0cd6d8a20cd73e44e75c40434538
- Starting upstream at start: origin/main@aa455963f4af0cd6d8a20cd73e44e75c40434538
- Work upstream at start: none

## Phases
- [needs-human — reason: Verify fails: the three clippy commands (-D warnings) reject rustls::crypto::ring::default_provider(), deprecated since rustls 0.23.48 ("no support for post-quantum algorithms"; lock moved 0.23.46 -> 0.23.49), at src/upstream/http.rs:40 (in scope) and src/mitm/mod.rs:29 (NOT in Scope: In). Question: how should the engine handle it: (a) add src/mitm/mod.rs to scope and put a narrow allow(deprecated) attribute on both ring calls, (b) hold rustls at 0.23.47 in Cargo.lock, or (c) build the CryptoProvider by hand or change provider?] phase-0001 — Move dependencies to current stable versions
- [todo] phase-0002 — Move GitHub Actions to current majors
- [todo] phase-0003 — Build Linux release binaries in an Ubuntu 22.04 container
- [todo] phase-0004 — Bump the crate to 0.8.1 and bring the docs in step

## Handoff
- Current position: phase-0001 needs-human
- Next role: planner
- Next action: resolve phase-0001 blocker
- Last verified evidence: all three cargo test runs, cargo fmt and the crypto check pass; the three clippy runs fail
- Blockers: Verify fails: the three clippy commands (-D warnings) reject rustls::crypto::ring::default_provider(), deprecated since rustls 0.23.48 ("no support for post-quantum algorithms"; lock moved 0.23.46 -> 0.23.49), at src/upstream/http.rs:40 (in scope) and src/mitm/mod.rs:29 (NOT in Scope: In). Question: how should the engine handle it: (a) add src/mitm/mod.rs to scope and put a narrow allow(deprecated) attribute on both ring calls, (b) hold rustls at 0.23.47 in Cargo.lock, or (c) build the CryptoProvider by hand or change provider?

## Review
- Reviewed by: none
- Verification result: none
- Diff reviewed: none
- Findings: none

## Log
- created ledger with 4 phases; replaces the completed ledger 20261130-glibc-floor (kept in Git history)
- user approved Gates A to C on 2026-12-24: all repos upgraded to current versions (LTS where one exists), goal branches, pull requests, merge by the planner once CI and Gate D pass, and one engine release for the consumers
- user decision 2026-12-24: keep the glibc 2.35 floor. GitHub began deprecating the Ubuntu 22.04 runners on 2026-09-17 and stops supporting them on 2027-04-17
- phase-0001 escalated: rustls 0.23.48+ deprecates the ring default provider, and one of its two uses is out of scope
