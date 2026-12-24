# phase-0004 — Bump the crate to 0.8.1 and bring the docs in step

- Status: done
- Owner: planner
- Depends on: phase-0003
- Goal: The tree is ready to be tagged v0.8.1.
- Done when: the Verify block exits 0
- Pattern to follow: none

## Context
Consumers pin the engine by tag, so they need a release to pick up the new dependency majors.
No public API or behaviour changes are intended, so this is a patch release. The tag is pushed only after the merge.

## Scope
- In: docs/DIVERGENCE-LEDGER.md, Cargo.toml, Cargo.lock, README.md, docs/, DOX.md
- Out: src/, tests/, .github/

## Sub-tasks
1. [done] Set `version = "0.8.1"` in Cargo.toml and refresh the crate's own entry in Cargo.lock — done when: `cargo metadata --locked` reports 0.8.1
2. [done] Update the docs that name the current engine version as the one to depend on — done when: no install instruction names v0.8.0
3. [done] Add entry M-29 to docs/DIVERGENCE-LEDGER.md: with rustls 0.23.48 and later the ring provider prefers P-384 over X25519 and P-256, and a TLS 1.3 listener picks the most secure group the client offers; the platform verifier trims one trailing dot from the server name — done when: `grep -q "M-29" docs/DIVERGENCE-LEDGER.md`

## Verify
```sh
cargo metadata --locked --no-deps --format-version 1 | grep -q '"version":"0.8.1"' && cargo test --locked
```

## Escalate when
- the diff since v0.8.0 contains a public API change → stop, set Status: needs-human — reason: the changed item

## Log
- (append-only, one line per event)
- planner: bumped to 0.8.1 and added M-29; no doc names v0.8.0 as the version to install, so sub-task 2 needed no edit

## Evidence
- (append-only: command → observed result)
- `cargo metadata --locked` → 0.8.1; Full verification → exit 0, 759 tests passed over the three feature sets, 0 failed
