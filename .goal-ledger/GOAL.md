# GOAL — Subscribed blocklists: engine

## Goal
- Goal ID: 20261225-blocklists
- Outcome: The engine can block destinations from large third-party blocklists (HaGeZi, Steven Black, AdGuard DNS) held in one compact, live-swappable table that several proxies share, with per-proxy list selection, user exceptions, and the name of the list that blocked a host; the CLIs get a shared `--block-list` flag and a loader that re-reads list files when they change.
- Done when: Full verification exits 0, and `cargo run --release --locked --example blocklist_bench -- <files>` on 10 HaGeZi lists plus Steven Black and AdGuard DNS reports about 2 million unique names, at most 30 MB of table data, and at most 1 µs per lookup.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0004

## Execution
- Execution mode: delegated
- Planner tier: Claude Opus 5.6 (Claude Code, primary session)
- Executor tier: claude --model opus --effort medium via the herdr-subagent skill
- Full verification: cargo fmt --check && cargo clippy --all-targets --locked -- -D warnings && cargo clippy --all-targets --no-default-features --locked -- -D warnings && cargo clippy --all-targets --all-features --locked -- -D warnings && cargo test --locked && cargo test --no-default-features --locked && cargo test --all-features --locked && python3 scripts/check-pure-rust-crypto.py

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261225-blocklists
- Baseline commit: ffccdbd337b6aeb188523ededf42c605a6fee5ec
- Starting upstream at start: origin/main@ffccdbd337b6aeb188523ededf42c605a6fee5ec
- Work upstream at start: none

## Phases
- [done] phase-0001 — Blocklist parser and shared table
- [done] phase-0002 — Blocklist policy enforced by the router
- [done] phase-0003 — Shared --block-list flag and list-file loader for the CLIs
- [done] phase-0004 — Benchmark, contract and docs

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Full verification exit 0 (249 / 235 / 303 unit tests: default, no default, all features); real-list benchmark within the limits
- Blockers: none

## Review
- Reviewed by: planner (Claude Opus 5.6)
- Verification result: every Full verification command exits 0; the 10 HaGeZi lists plus Steven Black and AdGuard DNS give 2,055,437 unique names, 24.7 MB of table data, 104 ns per lookup (225 ns over 1,000,000 different hosts, which had 0 differences from a plain set matcher on the 10 HaGeZi lists)
- Diff reviewed: ffccdbd337b6aeb188523ededf42c605a6fee5ec..60d2de6, code, tests and docs read in full
- Findings: none that need work; every changed path is in a phase's scope; Cargo.toml and Cargo.lock are unchanged

## Log
- created ledger with 4 phases
- sibling ledgers with the same Goal ID follow in their own repos, each drafted once the engine API is accepted: rusty-conduit-gui, then rusty-conduit, rusty-conduit-ssh, rusty-conduit-switch, then rusty-conduit-series (docs, update script, examples)
- user decisions (2026-12-25): lists only from GitHub (HaGeZi's 5 Multi and 10 Targeted lists, Steven Black, AdGuard DNS); GUI before the CLIs; the CLIs never download, they read files refreshed by cron or a Docker sidecar; lists apply to Proxies in the GUI's first version, not to a Tunnel's own listener
- planner decisions: lists are a separate layer beside `HostFilter`, not a new variant, so an empty or unloaded list can never turn exceptions into an allowlist; names are stored as 64-bit hashes with per-list marks; a list can only block, never redirect or unblock another list's entry; a list can never block a whole top-level domain; a missing or unreadable list file is reported and blocks nothing, it does not stop startup
- planner measurement: the 12 benchmark lists hold 2,277,515 entries, 2,055,372 unique; removing names below an already blocked parent saves only 2% more and would lose which list blocked a host, so it is not done
- user approved the goal, the isolated branch and execution (Gates A to C) on 2026-12-25: "proceed! feel free to do parallel"; one executor holds this ledger at a time, parallel work happens in the sibling repos
- delegated phase-0001
- phase-0001 done: src/blocklist.rs with parser, table and 15 tests; verify passed
- planner accepted phase-0001: read the full diff, reran its Verify (258 tests with default features, 15 blocklist tests without), no scope drift; confirmed that an adblock rule without `^` is skipped
- delegated phase-0002
- phase-0002 done: BlocklistPolicy enforced in Router::route_with, tests/blocklists.rs added; verify passed after one clippy fix-up
- planner accepted phase-0002: read the full diff, reran fmt, clippy and tests for all three feature sets (267 / 252 / 316 passed, 0 failed), out-of-scope files unchanged; accepted as is: an update does not cut tunnels that are already open
- delegated phase-0003
- phase-0003 done: --block-list flag and BlocklistFiles loader with 10 tests; verify passed after one clippy fix-up
- planner accepted phase-0003: read the full diff, reran fmt, clippy and tests with default and all features (0 failed; 249 / 303 unit tests), out-of-scope files unchanged; accepted choices: an unreadable file is retried on every refresh, pipes and devices are refused
- amended phase-0004 sub-task 3 (todo): row M-31 must say that a CLI taking this version has to wire the flag, because an unwired `--block-list` would be ignored silently
- delegated phase-0004
- phase-0004 done: blocklist_bench example, DOX, ledger row M-31, README and crate doc; verify passed; the benchmark has not been run on the real lists yet
- planner accepted phase-0004: read the full diff and reran its Verify
- Gate D passed; goal is awaiting the user's acceptance
- user accepted the result on 2026-12-25 and chose to squash the goal commits into one
