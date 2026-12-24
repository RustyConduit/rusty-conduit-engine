# GOAL — Refresh the engine's dependencies, actions, and release build base

## Goal
- Goal ID: 20261224-dependency-refresh
- Outcome: The engine builds on current stable dependency majors, every workflow uses current action majors, the CLIs' Linux release binaries are built in an Ubuntu 22.04 container instead of the retiring ubuntu-22.04 runners while keeping the glibc 2.35 floor, and the crate is at 0.8.1.
- Done when: the Full verification command exits 0, no workflow names an ubuntu-22.04 runner or an action major that targets Node.js 20, and pull request CI is green without Node.js 20 warnings.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0004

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
- [done] phase-0001 — Move dependencies to current stable versions
- [done] phase-0002 — Move GitHub Actions to current majors
- [done] phase-0003 — Build Linux release binaries in an Ubuntu 22.04 container
- [done] phase-0004 — Bump the crate to 0.8.1 and bring the docs in step

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Full verification exit 0 on 2026-12-24, 759 tests passed
- Blockers: none

## Review
- Reviewed by: planner (Claude Opus 5.6), 2026-12-24
- Verification result: Full verification exit 0: fmt, clippy for three feature sets, 759 tests passed, PURE_RUST_CRYPTO_OK, actionlint clean
- Diff reviewed: aa45596..HEAD, read in full except Cargo.lock, whose package list was compared; every changed path is in a phase scope
- Findings: none; Windows, Linux, and the amd64 container build are proven by pull request CI, here and in the CLIs

## Log
- created ledger with 4 phases; replaces the completed ledger 20261130-glibc-floor (kept in Git history)
- user approved Gates A to C on 2026-12-24: all repos upgraded to current versions (LTS where one exists), goal branches, pull requests, merge by the planner once CI and Gate D pass, and one engine release for the consumers
- user decision 2026-12-24: keep the glibc 2.35 floor. GitHub began deprecating the Ubuntu 22.04 runners on 2026-09-17 and stops supporting them on 2027-04-17
- phase-0001 escalated: rustls 0.23.48+ deprecates the ring default provider, and one of its two uses is out of scope
- planner answered the phase-0001 escalation: keep the ring provider with a narrow allow(deprecated); accept the verifier change; record both in the divergence ledger in phase-0004
- phase-0001 done: dependencies current, ring deprecation allowed at its two uses, Verify exits 0
- planner verified phase-0001: diff read, clippy ×3 clean, all-features tests 288 passed; delegated phase-0002
- phase-0002 done: eight actions moved to Node.js 24 majors, no breaking change affects these workflows, Verify exits 0
- planner verified phase-0002: only 22 uses: lines changed, actionlint clean; started phase-0003
- planner completed phase-0003
- planner completed phase-0004 and Gate D passed
- accepted under the approval the user gave on 2026-12-24 (merge by the planner once CI and review pass); the squash merge happens only if pull request CI is green
